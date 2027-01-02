//! Core CLI command tests: status, diag, node, sub, probe, group, preaccel, update, and redaction.

use catcloud_core::config;
use catcloud_core::core_adapter::{
    BinaryResolution, DownloadGuidance, ReloadOutcome, resolve_mihomo_binary,
};
use catcloud_core::models::{
    AppConfig, FallbackPolicy, HostRelayAffinity, MultiGroup, MultiGroupMode, PreAccelConfig,
    PreAccelDispatchStrategy, PreAccelRelay, ProxyNode, RouteTargetMode, SubscriptionKind,
    SubscriptionRecord, SwitchMode,
};
use catcloud_core::platform::default_platform;
use catcloud_core::preaccel::global_tunnel::GlobalPreAccelRuntimeMeta;
use catcloud_core::sanitize::sanitize_log_line;
use catcloud_core::updater::{MAX_ZIP_BYTES, parse_latest_manifest, resolve_asset_sha256};
use catcloud_core::AppPaths;
use chrono::Utc;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use crate::commands::{
    Commands, GroupCreateArgs, GroupMembersArgs, GroupPolicyArgs, NodeCommand, NodeMigrateArgs,
    PreaccelCommand, SubCommand, dispatch,
};
use crate::commands::config_reload::{
    MAX_DIAG_LOG_LINES, build_diag_payload, inspect_active_core_ports,
};
use crate::commands::net_logs::build_net_doctor_payload;
use crate::commands::node_sub::{
    execute_sub_refresh_traffic_with_candidates, execute_sub_refresh_with_candidates,
    execute_sub_update, validate_http_subscription_url,
};
use crate::commands::preaccel::{
    build_global_preaccel_status_payload, merge_host_relay_affinity_for_persist,
    resolve_effective_preaccel_carrier, select_candidate_relays_for_affinity_reprobe,
    select_preaccel_speed_reference_node,
};
use crate::commands::probe_group::{
    build_group_eval_payload, build_probe_run_dry_run_payload,
    build_probe_run_missing_binary_payload, execute_group_create, execute_group_members,
    execute_group_policy, partition_probe_batch_by_affinity, resolve_probe_run_targets,
};
use crate::commands::redact_helpers::{
    finalize_output_value, open_storage, read_file_with_limit, redact_preaccel_config_for_output,
    redact_reload_outcome, redact_subscription_for_readonly,
    sync_active_single_node_after_mutation,
};
use crate::commands::status_docs_update::{
    find_manifest_asset_for_stage, is_cli_tun_privilege_ready, resolve_cli_effective_tun_state,
    resolve_cli_effective_tun_state_with_probe,
};

#[test]
fn sanitize_log_line_redacts_secrets_passwords_tokens_paths_and_ipv6_without_breaking_timestamps() {
    let raw = concat!(
        "2026-11-24T03:20:00Z INFO auth failed ",
        "controller_secret=deadbeef01234567 ",
        "\"password\": \"myS3cr3t!\", ",
        "url=https://sub.example.com/api?token=tok_999888&ok=1 ",
        "Authorization: Bearer eyJhbGci.payload.sig ",
        "path=C:\\Users\\Administrator\\CatCloud\\config.json ",
        "peer=[2001:db8:85a3::8a2e:370:7334]:443 ",
        "src=fe80::1 net=2001:db8::/48 local=::1 ",
        "mod=catcloud_core::config"
    );
    let sanitized = sanitize_log_line(raw);

    assert!(sanitized.contains("2026-11-24T03:20:00Z"));
    assert!(sanitized.contains("mod=catcloud_core::config"));
    assert!(sanitized.contains("ok=1"));
    assert!(sanitized.contains("local=::1"));

    assert!(!sanitized.contains("deadbeef01234567"));
    assert!(!sanitized.contains("myS3cr3t!"));
    assert!(!sanitized.contains("tok_999888"));
    assert!(!sanitized.contains("eyJhbGci.payload.sig"));
    assert!(!sanitized.contains("Administrator"));
    assert!(!sanitized.contains("8a2e:370:7334"));

    assert!(sanitized.contains("controller_secret=<REDACTED>"));
    assert!(sanitized.contains("\"password\": \"<REDACTED>\""));
    assert!(sanitized.contains("token=<REDACTED>&ok=1"));
    assert!(sanitized.contains("Authorization: Bearer <REDACTED>"));
    assert!(sanitized.contains("<USER>"));
    assert!(sanitized.contains("2001:db8::*"));
}

#[tokio::test]
async fn diag_payload_aligns_country_mmdb_and_supports_reveal_secrets() {
    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-diag-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).expect("init temp paths");

    let unused_ctrl_port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("ephemeral port")
        .local_addr()
        .unwrap()
        .port();

    let mut cfg = config::load_or_init(&paths).expect("init config");
    cfg.route_mode = RouteTargetMode::Single;
    cfg.active_group_id = Some("grp-tw".to_string());
    cfg.active_single_node_id = Some("node-tw-01".to_string());
    cfg.controller_port = unused_ctrl_port;
    cfg.system_proxy.enabled = true;
    cfg.tun.enabled = true;
    cfg.rules_override.domestic_direct_enabled = true;
    cfg.rules_override.block_quic_udp_443 = true;
    cfg.preaccel.enabled = true;
    cfg.controller_secret = Some("diag_secret_token_demo".to_string());
    config::save(&paths, &cfg).expect("save config");

    // country-lite.mmdb alone must NOT produce a false green for country_mmdb.
    std::fs::write(paths.runtime_dir.join("country-lite.mmdb"), b"stub-lite").unwrap();
    std::fs::write(paths.runtime_dir.join("geosite.dat"), b"stub-geosite").unwrap();
    let diag_before_mmdb = build_diag_payload(&paths, false)
        .await
        .expect("diag before Country.mmdb");
    assert_eq!(
        diag_before_mmdb["geodata_status"]["country_mmdb"]["exists"],
        json!(false)
    );
    assert_eq!(
        diag_before_mmdb["geodata_status"]["geosite_dat"]["exists"],
        json!(true)
    );

    // Once Country.mmdb is placed, country_mmdb reports exists=true.
    std::fs::write(paths.runtime_dir.join("Country.mmdb"), b"stub-mmdb").unwrap();

    let mut log_content = String::new();
    for idx in 1..=55 {
        log_content.push_str(&format!(
            "2026-11-24T03:00:{:02}Z INFO line={} secret=sec_{idx} token=tok_{idx} ip=203.0.113.{}\n",
            idx % 60,
            idx,
            idx % 200 + 1
        ));
    }
    std::fs::write(paths.logs_dir.join("catcloud.log"), log_content).unwrap();

    let diag = build_diag_payload(&paths, false)
        .await
        .expect("build sanitized diag payload");
    assert_eq!(diag["ok"], json!(true));
    assert_eq!(diag["sanitized"], json!(true));
    assert!(diag.get("controller_secret").is_none());
    assert_eq!(diag["route_mode"], json!("single"));
    assert_eq!(diag["active_group_id"], json!("grp-tw"));
    assert_eq!(diag["active_single_node_id"], json!("node-tw-01"));
    assert_eq!(diag["system_proxy_enabled"], json!(true));
    let expected_tun_ready = is_cli_tun_privilege_ready(
        &default_platform().capabilities(),
        resolve_mihomo_binary(&cfg, &paths, &[], false)
            .ok()
            .and_then(|r| r.path)
            .as_deref(),
    );
    assert_eq!(diag["tun_configured"], json!(true));
    assert_eq!(diag["tun_enabled"], json!(expected_tun_ready));
    assert_eq!(diag["tun_needs_elevation"], json!(!expected_tun_ready));
    assert_eq!(diag["domestic_direct_enabled"], json!(true));
    assert_eq!(diag["block_quic_udp_443"], json!(true));
    assert_eq!(diag["preaccel_enabled"], json!(true));

    assert_eq!(diag["geodata_status"]["country_mmdb"]["exists"], json!(true));
    assert_eq!(diag["geodata_status"]["geosite_dat"]["exists"], json!(true));
    assert_eq!(diag["geodata_status"]["geoip_dat"]["exists"], json!(false));

    let logs = diag["recent_logs"].as_array().expect("recent_logs array");
    assert_eq!(logs.len(), MAX_DIAG_LOG_LINES);
    assert!(logs[0].as_str().unwrap().contains("line=16"));
    assert!(logs[39].as_str().unwrap().contains("line=55"));
    for entry in logs {
        let s = entry.as_str().unwrap();
        assert!(!s.contains("sec_"));
        assert!(!s.contains("tok_"));
        assert!(s.contains("secret=<REDACTED>"));
        assert!(s.contains("token=<REDACTED>"));
        assert!(s.contains("203.0.113.*"));
    }

    let revealed = build_diag_payload(&paths, true)
        .await
        .expect("build revealed diag payload");
    assert_eq!(revealed["sanitized"], json!(false));
    assert_eq!(revealed["controller_secret"], json!("diag_secret_token_demo"));
    assert!(
        revealed["recent_logs"][0]
            .as_str()
            .unwrap()
            .contains("sec_16")
    );

    // When tun.enabled is disabled in config, all three TUN truth fields must be false.
    cfg.tun.enabled = false;
    config::save(&paths, &cfg).expect("save tun disabled config");
    let diag_tun_off = build_diag_payload(&paths, false)
        .await
        .expect("diag with tun off");
    assert_eq!(diag_tun_off["tun_configured"], json!(false));
    assert_eq!(diag_tun_off["tun_enabled"], json!(false));
    assert_eq!(diag_tun_off["tun_needs_elevation"], json!(false));

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn status_and_diag_align_live_tun_state_when_core_running_without_elevation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock controller");
    let mock_port = listener.local_addr().unwrap().port();

    let server_task = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 2048];
            let n = stream.read(&mut req_buf).await.unwrap_or(0);
            let req_str = String::from_utf8_lossy(&req_buf[..n]);
            let body = if req_str.starts_with("GET /version ") {
                r#"{"version":"v1.19.0"}"#
            } else if req_str.starts_with("GET /connections ") {
                r#"{"downloadTotal":0,"uploadTotal":0,"connections":[{"id":"c1","metadata":{"network":"tcp","type":"Tun","sourceIP":"198.18.0.1","destinationIP":"203.0.113.10","sourcePort":"51234","destinationPort":"443","host":"example.com","dnsMode":"fake-ip","processPath":""},"upload":10,"download":20,"start":"2026-11-25T00:00:00Z","chains":["DIRECT"],"rule":"MATCH","rulePayload":""}]}"#
            } else {
                r#"{}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-live-tun-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).expect("init temp paths");
    let mut cfg = config::load_or_init(&paths).expect("init config");
    cfg.controller_port = mock_port;
    cfg.controller_secret = None;
    cfg.tun.enabled = true;
    config::save(&paths, &cfg).expect("save config");

    let mut unprivileged_caps = default_platform().capabilities();
    unprivileged_caps.is_elevated = false;

    let (tun_enabled, tun_needs_elevation, tun_source) =
        resolve_cli_effective_tun_state(&paths, &cfg, &unprivileged_caps, None).await;
    assert!(tun_enabled);
    assert!(!tun_needs_elevation);
    assert_eq!(tun_source, "live_tun_connections");

    let diag = build_diag_payload(&paths, false)
        .await
        .expect("build diag with live core");
    assert_eq!(diag["tun_configured"], json!(true));
    assert_eq!(diag["tun_enabled"], json!(true));
    assert_eq!(diag["tun_needs_elevation"], json!(false));
    assert_eq!(diag["tun_source"], json!("live_tun_connections"));

    server_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn global_preaccel_status_payload_reports_config_and_windivert_readiness() {
    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-global-preaccel-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).expect("init temp paths");

    let mut cfg = config::load_or_init(&paths).expect("init config");
    cfg.preaccel.global_bypass_enabled = true;
    config::save(&paths, &cfg).expect("save config");

    let (payload_before, human_before) = build_global_preaccel_status_payload(&paths)
        .await
        .expect("status before windivert");
    assert_eq!(payload_before["ok"], json!(true));
    assert_eq!(payload_before["global_bypass_enabled"], json!(true));
    assert_eq!(payload_before["global_scope"], json!("proxy_apps_only"));
    assert_eq!(payload_before["windivert_available"], json!(false));
    assert_eq!(payload_before["effective_carrier"], json!("off"));
    assert_eq!(payload_before["standalone_tunnel_running"], json!(false));
    assert_eq!(
        payload_before["standalone_tunnel_suspended_for_tun"],
        json!(false)
    );
    assert!(human_before.contains("enabled=true"));

    std::fs::write(paths.bin_dir.join("WinDivert64.dll"), b"stub-dll").unwrap();
    std::fs::write(paths.bin_dir.join("WinDivert64.sys"), b"stub-sys").unwrap();

    let (payload_after, _) = build_global_preaccel_status_payload(&paths)
        .await
        .expect("status after windivert");
    if !cfg!(all(target_os = "windows", not(target_arch = "aarch64"))) {
        assert_eq!(payload_after["windivert_available"], json!(false));
        assert!(payload_after["windivert_dll"].is_null());
        assert!(payload_after["windivert_sys"].is_null());
    } else {
        assert_eq!(payload_after["windivert_available"], json!(true));
        assert!(payload_after["windivert_dll"].as_str().is_some());
        assert!(payload_after["windivert_sys"].as_str().is_some());
    }

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn node_migrate_supports_directory_display_name_and_unique_subscription_ids() {
    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-migrate-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    let data_dir = temp_root.join("data");
    let src_dir = temp_root.join("third_party");
    let profiles_dir = src_dir.join("profiles");
    std::fs::create_dir_all(&profiles_dir).unwrap();
    std::fs::write(
        profiles_dir.join("sub_a.yaml"),
        "proxies:\n  - name: \"HK Migrate Test 1x\"\n    type: trojan\n    server: 198.51.100.44\n    port: 443\n    password: \"placeholder-pass\"\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("profiles.yaml"),
        "items:\n  - name: \"我的真实订阅\"\n    file: sub_a.yaml\n",
    )
    .unwrap();

    let paths = AppPaths::from_data_dir(data_dir, true).expect("init temp paths");
    for _ in 0..2 {
        dispatch(
            &paths,
            true,
            Commands::Node {
                action: NodeCommand::Migrate(NodeMigrateArgs {
                    scan: false,
                    file: Some(src_dir.clone()),
                    apply: true,
                    include_rules: false,
                }),
            },
        )
        .await
        .expect("apply migration from directory");
    }

    let db = open_storage(&paths).expect("open db");
    let subs = db.list_subscriptions().expect("list subs");
    let nodes = db.list_nodes().expect("list nodes");
    assert_eq!(subs.len(), 2, "repeated --apply must not overwrite previous migrated subscription");
    assert_eq!(nodes.len(), 2, "nodes from both imports must be preserved");
    assert_ne!(subs[0].id, subs[1].id);
    for sub in &subs {
        assert!(sub.id.starts_with("migrated-"));
        assert_eq!(sub.name, "我的真实订阅");
    }

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn update_stage_helpers_enforce_size_cap_and_cross_check_manifest_sha256() {
    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-stage-helpers-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    std::fs::create_dir_all(&temp_root).unwrap();

    let oversized = temp_root.join("oversized.zip");
    let f = std::fs::File::create(&oversized).unwrap();
    f.set_len(MAX_ZIP_BYTES as u64 + 1).unwrap();
    assert!(
        read_file_with_limit(&oversized, MAX_ZIP_BYTES, "update archive").is_err(),
        "archives larger than MAX_ZIP_BYTES must be rejected before reading"
    );

    let good_sha = "a".repeat(64);
    let bad_sha = "b".repeat(64);
    let manifest_bytes = serde_json::to_vec(&json!({
        "version": "0.2.0",
        "platforms": {
            "windows-x86_64-portable": {
                "url": "https://github.com/JuryBu/CatCloud/releases/download/v0.2.0/CatCloud-0.2.0-windows-x64-portable.zip",
                "filename": "CatCloud-0.2.0-windows-x64-portable.zip",
                "sha256": good_sha
            }
        }
    }))
    .unwrap();
    let manifest = parse_latest_manifest(&manifest_bytes).unwrap();
    let asset = find_manifest_asset_for_stage(
        &manifest,
        "CatCloud-0.2.0-windows-x64-portable.zip",
    )
    .expect("asset matched by filename");

    let mut matching_sums = HashMap::new();
    matching_sums.insert(
        "release-assets/CatCloud-0.2.0-windows-x64-portable.zip".to_string(),
        good_sha.clone(),
    );
    assert_eq!(
        resolve_asset_sha256(asset, Some(&matching_sums)).unwrap(),
        good_sha
    );

    let mut mismatched_sums = HashMap::new();
    mismatched_sums.insert(
        "CatCloud-0.2.0-windows-x64-portable.zip".to_string(),
        bad_sha,
    );
    assert!(
        resolve_asset_sha256(asset, Some(&mismatched_sums)).is_err(),
        "mismatched manifest sha256 vs SHA256SUMS must fail"
    );

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn sub_merge_remaps_and_falls_back_active_single_node_id() {
    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-sub-merge-remap-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).expect("init temp paths");
    let db = open_storage(&paths).expect("open db");

    db.upsert_subscription(&SubscriptionRecord {
        id: "sub-src".to_string(),
        name: "Source".to_string(),
        kind: SubscriptionKind::File,
        url_or_cmd: "src.yaml".to_string(),
        ..Default::default()
    })
    .unwrap();
    db.upsert_subscription(&SubscriptionRecord {
        id: "sub-dst".to_string(),
        name: "Target".to_string(),
        kind: SubscriptionKind::File,
        url_or_cmd: "dst.yaml".to_string(),
        ..Default::default()
    })
    .unwrap();

    let shared_raw = json!({
        "name": "JP Shared 1x",
        "type": "trojan",
        "server": "203.0.113.50",
        "port": 443,
        "password": "shared_demo_password"
    });
    db.upsert_node(&ProxyNode {
        id: "node-src-dup".to_string(),
        sub_id: "sub-src".to_string(),
        name: "JP Shared 1x".to_string(),
        protocol: "trojan".to_string(),
        server: "203.0.113.50".to_string(),
        port: 443,
        raw_config: shared_raw.clone(),
        region_code: "JP".to_string(),
        ..ProxyNode::default()
    })
    .unwrap();
    db.upsert_node(&ProxyNode {
        id: "node-dst-keep".to_string(),
        sub_id: "sub-dst".to_string(),
        name: "JP Shared 1x".to_string(),
        protocol: "trojan".to_string(),
        server: "203.0.113.50".to_string(),
        port: 443,
        raw_config: shared_raw,
        region_code: "JP".to_string(),
        ..ProxyNode::default()
    })
    .unwrap();

    let mut cfg = config::load_or_init(&paths).expect("init config");
    cfg.active_single_node_id = Some("node-src-dup".to_string());
    config::save(&paths, &cfg).expect("save config");
    drop(db);

    dispatch(
        &paths,
        true,
        Commands::Sub {
            action: SubCommand::Merge {
                source: "sub-src".to_string(),
                target: "sub-dst".to_string(),
                name: None,
                no_dedup: false,
            },
        },
    )
    .await
    .expect("sub merge must succeed");

    let updated = config::load_or_default(&paths).expect("reload config after merge");
    assert_eq!(
        updated.active_single_node_id.as_deref(),
        Some("node-dst-keep"),
        "sub merge must remap active_single_node_id to deduplicated target node ID"
    );

    // When active_single_node_id points to a deleted node and id_remap is empty,
    // sync_active_single_node_after_mutation must fall back to the first enabled node.
    let mut stale_cfg = updated;
    stale_cfg.active_single_node_id = Some("node-ghost-deleted".to_string());
    config::save(&paths, &stale_cfg).expect("save stale config");
    let db = open_storage(&paths).expect("reopen db");
    let changed = sync_active_single_node_after_mutation(&paths, &db, &HashMap::new())
        .expect("sync fallback");
    assert!(changed);
    let after_fallback = config::load_or_default(&paths).expect("reload config after fallback");
    assert_eq!(
        after_fallback.active_single_node_id.as_deref(),
        Some("node-dst-keep")
    );

    // When all nodes are gone, active_single_node_id must clear to None.
    let _ = db.delete_subscription("sub-dst").unwrap();
    let cleared = sync_active_single_node_after_mutation(&paths, &db, &HashMap::new())
        .expect("sync clear");
    assert!(cleared);
    let after_clear = config::load_or_default(&paths).expect("reload config after clear");
    assert_eq!(after_clear.active_single_node_id, None);

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn probe_run_dry_run_missing_binary_preaccel_bind_and_reload_outcome_are_redacted() {
    use catcloud_core::core_adapter::{BinarySource, ReloadLevel};
    use catcloud_core::models::CoreKind;

    let win_user_root = ["C:", "Users", "DemoAccount"].join("\\");
    let fake_bin = PathBuf::from(format!("{win_user_root}\\CatCloud\\bin\\mihomo.exe"));
    let fake_cand = PathBuf::from(r"D:\PrivateWorkspace\CatCloud\bin\mihomo.exe");
    let plan = json!({
        "tier": "l1",
        "node_count": 1,
        "probe_count": 2
    });
    let probe_ids = vec!["builtin_latency".to_string(), "builtin_google_cn".to_string()];

    let found_res = BinaryResolution {
        found: true,
        path: Some(fake_bin.clone()),
        source: BinarySource::UserDataBin,
        sha256: None,
        checked_candidates: vec![fake_bin.clone(), fake_cand.clone()],
        download_guidance: None,
    };
    let (dry_redacted, _) =
        build_probe_run_dry_run_payload("l1", 1, &probe_ids, &plan, &found_res, false);
    assert_eq!(dry_redacted["sanitized"], json!(true));
    let dry_json = serde_json::to_string(&dry_redacted).unwrap();
    assert!(!dry_json.contains("DemoAccount"));
    assert!(!dry_json.contains("PrivateWorkspace"));
    assert!(dry_json.contains("<USER>"));
    assert!(dry_json.contains("<LOCAL_PATH>"));

    let (dry_revealed, _) =
        build_probe_run_dry_run_payload("l1", 1, &probe_ids, &plan, &found_res, true);
    assert_eq!(dry_revealed["sanitized"], json!(false));
    assert!(
        dry_revealed["binary_path"]
            .as_str()
            .unwrap()
            .contains("DemoAccount")
    );

    let missing_res = BinaryResolution {
        found: false,
        path: None,
        source: BinarySource::NotFound,
        sha256: None,
        checked_candidates: vec![fake_bin.clone(), fake_cand.clone()],
        download_guidance: Some(DownloadGuidance {
            core_kind: CoreKind::Mihomo,
            platform_target: "windows-amd64".to_string(),
            recommended_asset_pattern: "mihomo-windows-amd64*.zip".to_string(),
            official_releases_url: "https://github.com/MetaCubeX/mihomo/releases".to_string(),
            target_install_path: fake_bin.clone(),
            verify_sha256_required: true,
            instructions: format!(
                "Install binary to {win_user_root}\\CatCloud\\bin\\mihomo.exe"
            ),
        }),
    };
    let (missing_out, missing_human) =
        build_probe_run_missing_binary_payload("l1", 1, &probe_ids, &plan, &missing_res, false);
    let missing_json = serde_json::to_string(&missing_out).unwrap();
    assert!(!missing_json.contains("DemoAccount"));
    assert!(!missing_json.contains("PrivateWorkspace"));
    assert!(!missing_human.contains("DemoAccount"));
    assert!(missing_human.contains("<USER>"));

    // PreAccelConfig windivert_dir redaction (preaccel bind)
    let mut preaccel_cfg = PreAccelConfig::default();
    preaccel_cfg.windivert_dir =
        Some(format!("{win_user_root}\\Tools\\WinDivert-2.2"));
    let masked_preaccel = redact_preaccel_config_for_output(&preaccel_cfg);
    let wd = masked_preaccel.windivert_dir.as_deref().unwrap();
    assert!(!wd.contains("DemoAccount"));
    assert!(wd.contains("<USER>"));

    // ReloadOutcome error & warnings redaction (config reload)
    let raw_outcome = ReloadOutcome {
        applied: false,
        level: ReloadLevel::L2HotReload,
        skipped_unchanged: false,
        rejected: true,
        config_hash: None,
        replayed_groups: 0,
        shifted_ports: Vec::new(),
        warnings: vec![format!(
            "warn path={win_user_root}\\CatCloud\\runtime.yaml token=secret_tok_99"
        )],
        error: Some(format!(
            "line1 failed at {win_user_root}\\runtime.yaml\nline2 peer=203.0.113.42 password=pw_demo"
        )),
        applied_at: "2026-11-25T00:00:00Z".to_string(),
    };
    let clean_outcome = redact_reload_outcome(&raw_outcome);
    let clean_err = clean_outcome.error.as_deref().unwrap();
    assert!(!clean_err.contains("DemoAccount"));
    assert!(!clean_err.contains("203.0.113.42"));
    assert!(!clean_err.contains("pw_demo"));
    assert!(clean_err.contains("<USER>"));
    assert!(clean_err.contains("203.0.113.*"));
    assert!(clean_err.contains("password=<REDACTED>"));
    assert!(!clean_outcome.warnings[0].contains("DemoAccount"));
    assert!(!clean_outcome.warnings[0].contains("secret_tok_99"));
}

#[test]
fn preaccel_speed_reference_node_prefers_homepage_skips_udp_and_falls_back_to_single_hop() {
    let mut cfg = AppConfig::default();
    cfg.route_mode = RouteTargetMode::Single;
    cfg.active_single_node_id = Some("n-udp".to_string());

    let udp_node = ProxyNode {
        id: "n-udp".to_string(),
        sub_id: "sub-1".to_string(),
        name: "JP HY2".to_string(),
        protocol: "hysteria2".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        enabled: true,
        ..ProxyNode::default()
    };
    let tcp_node = ProxyNode {
        id: "n-tcp".to_string(),
        sub_id: "sub-1".to_string(),
        name: "SG Trojan".to_string(),
        protocol: "trojan".to_string(),
        server: "198.51.100.20".to_string(),
        port: 8443,
        is_443_native: false,
        enabled: true,
        ..ProxyNode::default()
    };

    // Homepage UDP node is auto-skipped in favor of enabled TCP node.
    let (picked, note) = select_preaccel_speed_reference_node(
        &cfg,
        &[],
        &[udp_node.clone(), tcp_node.clone()],
        None,
        false,
    )
    .expect("auto-select tcp node");
    assert_eq!(picked.as_ref().map(|n| n.id.as_str()), Some("n-tcp"));
    assert!(note.is_some());

    // Explicit UDP node must fail with clear validation error.
    assert!(
        select_preaccel_speed_reference_node(
            &cfg,
            &[],
            &[udp_node.clone(), tcp_node],
            Some("n-udp"),
            false,
        )
        .is_err()
    );

    // When only UDP nodes exist, omit reference node for single-hop direct relay speed test.
    let (single_hop, single_note) =
        select_preaccel_speed_reference_node(&cfg, &[], &[udp_node], None, false)
            .expect("fallback to single-hop");
    assert!(single_hop.is_none());
    assert!(single_note.unwrap().contains("single-hop"));
}

#[test]
fn issue3_group_create_preserves_fields_and_group_members_and_policy_match_rules_work() {
    use catcloud_core::models::{DynamicFilterSpec, TriggerRule};

    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-issue3-group-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).expect("init temp paths");
    let db = open_storage(&paths).expect("open db");

    let original = MultiGroup {
        id: "grp-issue3".to_string(),
        name: "AI Dedicated".to_string(),
        mode: MultiGroupMode::ConditionalPool,
        match_rules: vec!["DOMAIN-SUFFIX,openai.com".to_string()],
        member_node_ids: vec!["n1".to_string(), "n2".to_string()],
        fallback_member_node_ids: Vec::new(),
        dynamic_filter: Some(DynamicFilterSpec {
            region_codes: vec!["JP".to_string(), "SG".to_string()],
            max_multiplier: Some(1.0),
            ..DynamicFilterSpec::default()
        }),
        primary_probe_id: Some("probe-ai".to_string()),
        hard_gates: vec!["google_clean == 1".to_string(), "keepalive_ok == 1".to_string()],
        trigger_rules: vec![TriggerRule {
            expr: "ping_ms > 1500".to_string(),
            consecutive_failures: 3,
            bypass_cooldown_on_disconnect: true,
        }],
        formula_expr: "up_mbps * 40 - ping_ms * 0.1".to_string(),
        fallback_policy: FallbackPolicy::CrossPoolEscalate,
        fallback_pool_id: Some("grp-backup".to_string()),
        escalated_since: None,
        recover_probe_interval_sec: 90,
        switch_mode: SwitchMode::GracefulNewOnly,
        cooldown_sec: 120,
        hysteresis_pct: 35.0,
        active_node_id: Some("n1".to_string()),
        state: catcloud_core::models::MultiGroupState::Healthy,
        independent_routing: true,
    };
    db.upsert_multi_group(&original).unwrap();
    drop(db);

    // 1. Updating existing group via `group create` with only `--nodes` (omitting name/mode/fallback/switch_mode)
    //    must preserve ALL existing fields including `switch_mode` and keep `active_node_id` while still in pool.
    let (upd_out, _) = execute_group_create(
        &paths,
        GroupCreateArgs {
            id: "grp-issue3".to_string(),
            name: None,
            mode: None,
            preset: None,
            formula: None,
            fallback: None,
            switch_mode: None,
            nodes: Some("n1,n3".to_string()),
            fallback_nodes: None,
            clear_fallback_nodes: false,
            independent_routing: None,
            match_rules: None,
            add_match_rule: Vec::new(),
            hard_gate: Vec::new(),
        },
    )
    .expect("partial update existing group");
    assert_eq!(upd_out["created"], json!(false));
    assert_eq!(upd_out["updated"], json!(true));

    let db = open_storage(&paths).expect("reopen db");
    let after = db.get_multi_group("grp-issue3").unwrap().unwrap();
    assert_eq!(after.name, "AI Dedicated");
    assert_eq!(after.mode, MultiGroupMode::ConditionalPool);
    assert_eq!(after.fallback_policy, FallbackPolicy::CrossPoolEscalate);
    assert_eq!(after.switch_mode, SwitchMode::GracefulNewOnly);
    assert_eq!(after.hard_gates, original.hard_gates);
    assert_eq!(after.match_rules, original.match_rules);
    assert_eq!(after.trigger_rules, original.trigger_rules);
    assert_eq!(after.dynamic_filter, original.dynamic_filter);
    assert_eq!(after.primary_probe_id, original.primary_probe_id);
    assert_eq!(after.fallback_pool_id, original.fallback_pool_id);
    assert_eq!(after.independent_routing, true);
    assert_eq!(after.cooldown_sec, 120);
    assert!((after.hysteresis_pct - 35.0).abs() < 1e-6);
    assert_eq!(after.member_node_ids, vec!["n1", "n3"]);
    assert_eq!(after.active_node_id.as_deref(), Some("n1"));
    drop(db);

    // 2. `group members add / remove / set` mutates members safely without touching policy/rules.
    let (add_out, _) = execute_group_members(
        &paths,
        GroupMembersArgs {
            id: "grp-issue3".to_string(),
            action: "add".to_string(),
            nodes: Some("n3,n4".to_string()),
            clear: false,
            fallback: false,
        },
    )
    .expect("members add");
    assert_eq!(add_out["added"], json!(["n4"]));
    assert_eq!(add_out["removed"], json!([]));
    assert_eq!(add_out["member_count"], json!(3));
    assert_eq!(add_out["active_node_id"], json!("n1"));

    let (rem_out, _) = execute_group_members(
        &paths,
        GroupMembersArgs {
            id: "grp-issue3".to_string(),
            action: "remove".to_string(),
            nodes: Some("n1".to_string()),
            clear: false,
            fallback: false,
        },
    )
    .expect("members remove active node");
    assert_eq!(rem_out["removed"], json!(["n1"]));
    assert_eq!(rem_out["member_count"], json!(2));
    assert!(rem_out["active_node_id"].is_null());

    let (set_out, _) = execute_group_members(
        &paths,
        GroupMembersArgs {
            id: "grp-issue3".to_string(),
            action: "set".to_string(),
            nodes: Some("n4,n5".to_string()),
            clear: false,
            fallback: false,
        },
    )
    .expect("members set");
    assert_eq!(set_out["added"], json!(["n5"]));
    assert_eq!(set_out["removed"], json!(["n3"]));
    assert_eq!(set_out["member_count"], json!(2));

    // 3. `group policy` match-rules add / replace / clear.
    let (pol_add, _) = execute_group_policy(
        &paths,
        GroupPolicyArgs {
            group_id: "grp-issue3".to_string(),
            preset: None,
            formula: None,
            fallback: None,
            switch_mode: None,
            hard_gate: Vec::new(),
            match_rules: None,
            add_match_rule: vec!["DOMAIN-SUFFIX,claude.ai".to_string()],
            clear_match_rules: false,
            independent_routing: None,
        },
    )
    .expect("policy add match rule");
    assert_eq!(
        pol_add["group"]["match_rules"],
        json!(["DOMAIN-SUFFIX,openai.com", "DOMAIN-SUFFIX,claude.ai"])
    );

    let (pol_rep, _) = execute_group_policy(
        &paths,
        GroupPolicyArgs {
            group_id: "grp-issue3".to_string(),
            preset: None,
            formula: None,
            fallback: None,
            switch_mode: None,
            hard_gate: Vec::new(),
            match_rules: Some("DOMAIN-SUFFIX,anthropic.com;DOMAIN,chatgpt.com".to_string()),
            add_match_rule: Vec::new(),
            clear_match_rules: false,
            independent_routing: None,
        },
    )
    .expect("policy replace match rules");
    assert_eq!(
        pol_rep["group"]["match_rules"],
        json!(["DOMAIN-SUFFIX,anthropic.com", "DOMAIN,chatgpt.com"])
    );

    let (pol_clr, _) = execute_group_policy(
        &paths,
        GroupPolicyArgs {
            group_id: "grp-issue3".to_string(),
            preset: None,
            formula: None,
            fallback: None,
            switch_mode: None,
            hard_gate: Vec::new(),
            match_rules: None,
            add_match_rule: Vec::new(),
            clear_match_rules: true,
            independent_routing: None,
        },
    )
    .expect("policy clear match rules");
    assert_eq!(pol_clr["group"]["match_rules"], json!([]));

    // Verify policy/switch_mode/hard_gates remained intact throughout all mutations.
    let db = open_storage(&paths).expect("final check db");
    let final_grp = db.get_multi_group("grp-issue3").unwrap().unwrap();
    assert_eq!(final_grp.switch_mode, SwitchMode::GracefulNewOnly);
    assert_eq!(final_grp.hard_gates, original.hard_gates);
    assert_eq!(final_grp.fallback_policy, FallbackPolicy::CrossPoolEscalate);

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn emit_output_post_sanitization_masks_public_and_private_ips_while_preserving_api_openai_com() {
    let raw_sanitized = json!({
        "ok": true,
        "sanitized": true,
        "version": "0.1.0",
        "source_ip": "198.18.0.5",
        "destination_ip": "203.0.113.42",
        "host": "api.openai.com",
        "ip_host": { "host": "198.51.100.77:443" },
        "dns_note": "direct 223.5.5.5 and lan 10.20.30.40 and loopback 127.0.0.1",
        "nested": {
            "host": "github.com",
            "server": "192.168.1.99"
        }
    });
    let cleaned = finalize_output_value(&raw_sanitized);
    assert_eq!(cleaned["source_ip"], json!("198.18.0.*"));
    assert_eq!(cleaned["destination_ip"], json!("203.0.113.*"));
    assert_eq!(cleaned["host"], json!("api.openai.com"));
    assert_eq!(cleaned["nested"]["host"], json!("github.com"));
    assert_eq!(cleaned["ip_host"]["host"], json!("198.51.100.*:443"));
    assert_eq!(cleaned["nested"]["server"], json!("192.168.1.*"));
    let note = cleaned["dns_note"].as_str().unwrap();
    assert!(!note.contains("223.5.5.5"));
    assert!(!note.contains("10.20.30.40"));
    assert!(note.contains("223.5.5.*"));
    assert!(note.contains("10.20.30.*"));
    assert!(note.contains("127.0.0.1"));

    // When `sanitized` is false (`--reveal-secrets`), values must pass through untouched.
    let raw_revealed = json!({
        "ok": true,
        "sanitized": false,
        "source_ip": "198.18.0.5",
        "destination_ip": "203.0.113.42"
    });
    let revealed = finalize_output_value(&raw_revealed);
    assert_eq!(revealed["source_ip"], json!("198.18.0.5"));
    assert_eq!(revealed["destination_ip"], json!("203.0.113.42"));
}

#[tokio::test]
async fn group_eval_diag_and_global_preaccel_surface_observability_snapshots() {
    use catcloud_core::models::ProbeResultRecord;
    use catcloud_core::preaccel::global_tunnel::write_global_preaccel_runtime_meta;
    use catcloud_core::strategy::health_pool::{
        WatchdogDecisionEvent, WatchdogStateSnapshot, write_watchdog_state_snapshot,
    };

    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-stage19-obs-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).expect("init temp paths");

    let db = open_storage(&paths).expect("open db");
    db.upsert_subscription(&SubscriptionRecord {
        id: "sub-obs".to_string(),
        name: "Obs Sub".to_string(),
        kind: SubscriptionKind::File,
        url_or_cmd: "obs.yaml".to_string(),
        ..Default::default()
    })
    .unwrap();
    db.upsert_node(&ProxyNode {
        id: "n-obs-1".to_string(),
        sub_id: "sub-obs".to_string(),
        name: "JP-Obs-1".to_string(),
        protocol: "trojan".to_string(),
        server: "203.0.113.20".to_string(),
        port: 443,
        enabled: true,
        ..ProxyNode::default()
    })
    .unwrap();
    db.insert_probe_result(&ProbeResultRecord {
        node_id: "n-obs-1".to_string(),
        probe_id: "builtin_latency".to_string(),
        tested_at: "2026-11-26T12:00:00Z".to_string(),
        ok: true,
        latency_ms: Some(45.0),
        up_mbps: Some(25.0),
        down_mbps: Some(120.0),
        google_clean: Some(true),
        keepalive_60s_ok: Some(true),
        ..ProbeResultRecord::default()
    })
    .unwrap();
    db.upsert_multi_group(&MultiGroup {
        id: "grp-obs".to_string(),
        name: "Obs Group".to_string(),
        member_node_ids: vec!["n-obs-1".to_string()],
        active_node_id: Some("n-obs-1".to_string()),
        ..MultiGroup::default()
    })
    .unwrap();
    drop(db);

    let mut wd = WatchdogStateSnapshot {
        updated_at: "2026-11-26T12:05:00Z".to_string(),
        ..WatchdogStateSnapshot::default()
    };
    wd.push_event(WatchdogDecisionEvent {
        timestamp: "2026-11-26T12:05:00Z".to_string(),
        group_id: "grp-obs".to_string(),
        group_name: "Obs Group".to_string(),
        trigger_reason: "manual_check".to_string(),
        action: "keep_active".to_string(),
        ..WatchdogDecisionEvent::default()
    });
    write_watchdog_state_snapshot(&paths.root_data_dir, &wd).unwrap();

    let (eval_out, _) = build_group_eval_payload(&paths, "grp-obs").expect("group eval");
    assert_eq!(eval_out["evaluation_mode"], json!("offline_dry_run"));
    assert_eq!(
        eval_out["evaluation"]["gate_passed"][0]["tested_at"],
        json!("2026-11-26T12:00:00.000000Z")
    );
    assert_eq!(
        eval_out["watchdog_snapshot"]["recent_events"][0]["group_id"],
        json!("grp-obs")
    );

    // Verify `config diag` and `net doctor` detect DNS TLS cert verification errors across `.1` + main log.
    std::fs::write(
        paths.logs_dir.join("catcloud.log.1"),
        "2026-11-26T03:44:51+08:00 WARN [DNS] direct-nameserver https://223.5.5.5/dns-query failed: x509: cannot validate certificate for 223.5.5.5 because it doesn't contain any IP SANs\n",
    )
    .unwrap();
    std::fs::write(paths.logs_dir.join("catcloud.log"), "").unwrap();

    let diag = build_diag_payload(&paths, false).await.expect("diag");
    assert_eq!(
        diag["dns_diagnostics"]["status"],
        json!("cert_verification_failed")
    );
    assert_eq!(diag["dns_diagnostics"]["tls_verification_preserved"], json!(true));
    assert!(!diag["warnings"].as_array().unwrap().is_empty());

    let (doctor, _) = build_net_doctor_payload(&paths).await.expect("net doctor");
    let dns_check = doctor["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "dns_tls_health")
        .expect("dns_tls_health check");
    assert_eq!(dns_check["status"], json!("fail"));
    assert_eq!(dns_check["data"]["failure_count"], json!(1));

    // Verify stale `global-preaccel-runtime.json` with a bogus dead PID does not report running=true.
    write_global_preaccel_runtime_meta(
        &paths.root_data_dir,
        &GlobalPreAccelRuntimeMeta {
            pid: Some(u32::MAX - 7),
            process_start_time_unix: Some(1_600_000_000),
            running: true,
            mode: "local_socks5".to_string(),
            effective_carrier: "standalone_socks5".to_string(),
            socks_port: Some(17999),
            updated_at: "2026-11-26T00:00:00Z".to_string(),
            ..GlobalPreAccelRuntimeMeta::default()
        },
    )
    .unwrap();
    let (gp_out, _) = build_global_preaccel_status_payload(&paths)
        .await
        .expect("global status");
    assert_eq!(gp_out["standalone_tunnel_running"], json!(false));
    assert_eq!(gp_out["runtime_meta_stale"], json!(true));
    assert_eq!(gp_out["effective_carrier"], json!("off"));

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn preaccel_global_status_carrier_aligns_with_desktop_for_zero_relays_direct_and_tun() {
    let mut cfg = AppConfig::default();
    cfg.preaccel.enabled = true;
    cfg.preaccel.global_bypass_enabled = false;

    // 1. Zero enabled relays MUST return `off` in both proxy-only and TUN modes.
    assert_eq!(
        resolve_effective_preaccel_carrier(&cfg, false, false, true, false, None, false),
        ("off", false, false, "off")
    );
    assert_eq!(
        resolve_effective_preaccel_carrier(&cfg, false, false, true, true, None, false),
        ("off", false, false, "off")
    );

    // 2. Direct proxy mode MUST return `off` in both proxy-only and TUN modes.
    assert_eq!(
        resolve_effective_preaccel_carrier(&cfg, true, true, true, false, None, false),
        ("off", false, false, "off")
    );
    assert_eq!(
        resolve_effective_preaccel_carrier(&cfg, true, true, true, true, None, false),
        ("off", false, false, "off")
    );

    // 3. Enabled relays + non-direct + live TUN reports `main_core_tun_suspended_standalone`
    //    even when `global_bypass_enabled == false` and `runtime_meta == None` (aligned with Desktop).
    assert_eq!(
        resolve_effective_preaccel_carrier(&cfg, true, false, true, true, None, false),
        (
            "main_core_tun_suspended_standalone",
            false,
            true,
            "suspended_for_tun"
        )
    );

    // 4. Enabled relays + non-direct + running core without TUN reports `main_core_proxy_only`.
    assert_eq!(
        resolve_effective_preaccel_carrier(&cfg, true, false, true, false, None, false),
        ("main_core_proxy_only", false, false, "off")
    );

    // 5. Live standalone tunnel processes report `standalone_windivert` / `standalone_socks5`.
    let wd_meta = GlobalPreAccelRuntimeMeta {
        running: true,
        mode: "windivert".to_string(),
        ..GlobalPreAccelRuntimeMeta::default()
    };
    assert_eq!(
        resolve_effective_preaccel_carrier(&cfg, true, false, false, false, Some(&wd_meta), true),
        ("standalone_windivert", true, false, "windivert")
    );
    let socks_meta = GlobalPreAccelRuntimeMeta {
        running: true,
        mode: "local_socks5".to_string(),
        ..GlobalPreAccelRuntimeMeta::default()
    };
    assert_eq!(
        resolve_effective_preaccel_carrier(&cfg, true, false, false, false, Some(&socks_meta), true),
        ("standalone_socks5", true, false, "local_socks5")
    );
}

#[test]
fn preaccel_speed_reference_node_skips_ipv6_only_for_ipv4_relay_without_breaking_dual_stack() {
    let ipv6_only = ProxyNode {
        id: "n-v6-only".to_string(),
        sub_id: "sub-1".to_string(),
        name: "JP Pure IPv6".to_string(),
        protocol: "vless".to_string(),
        server: "2001:db8:cafe::1".to_string(),
        port: 8443,
        is_443_native: false,
        enabled: true,
        ..ProxyNode::default()
    };
    let dual_stack_named_ipv6 = ProxyNode {
        id: "n-hk-dual".to_string(),
        sub_id: "sub-1".to_string(),
        name: "HK-01-IPv6".to_string(),
        protocol: "trojan".to_string(),
        server: "hk01.example.com".to_string(),
        port: 8443,
        is_443_native: false,
        enabled: true,
        ..ProxyNode::default()
    };
    let mut cfg = AppConfig::default();
    cfg.route_mode = RouteTargetMode::Single;
    cfg.active_single_node_id = Some("n-v6-only".to_string());

    // 1. Homepage IPv6-only node gracefully falls back to dual-stack `HK-01-IPv6` when relay is IPv4-only.
    let (picked, note) = select_preaccel_speed_reference_node(
        &cfg,
        &[],
        &[ipv6_only.clone(), dual_stack_named_ipv6.clone()],
        None,
        false,
    )
    .expect("fallback from IPv6-only homepage node");
    assert_eq!(picked.as_ref().map(|n| n.id.as_str()), Some("n-hk-dual"));
    assert!(note.as_deref().is_some_and(|n| n.contains("IPv6-only")));

    // 2. Dual-stack `HK-01-IPv6` is NOT skipped when selected on homepage.
    cfg.active_single_node_id = Some("n-hk-dual".to_string());
    let (picked_dual, note_dual) = select_preaccel_speed_reference_node(
        &cfg,
        &[],
        &[ipv6_only.clone(), dual_stack_named_ipv6.clone()],
        None,
        false,
    )
    .expect("dual-stack node kept");
    assert_eq!(picked_dual.as_ref().map(|n| n.id.as_str()), Some("n-hk-dual"));
    assert!(note_dual.is_none());

    // 3. When relay supports IPv6, IPv6-only homepage node is kept directly.
    cfg.active_single_node_id = Some("n-v6-only".to_string());
    let (picked_v6, note_v6) = select_preaccel_speed_reference_node(
        &cfg,
        &[],
        &[ipv6_only.clone(), dual_stack_named_ipv6.clone()],
        None,
        true,
    )
    .expect("IPv6-capable relay keeps IPv6-only node");
    assert_eq!(picked_v6.as_ref().map(|n| n.id.as_str()), Some("n-v6-only"));
    assert!(note_v6.is_none());

    // 4. Explicit requested_node_id honors user choice even for IPv6-only node.
    let (picked_explicit, note_explicit) = select_preaccel_speed_reference_node(
        &cfg,
        &[],
        &[ipv6_only.clone(), dual_stack_named_ipv6],
        Some("n-v6-only"),
        false,
    )
    .expect("explicit node honored");
    assert_eq!(picked_explicit.as_ref().map(|n| n.id.as_str()), Some("n-v6-only"));
    assert!(note_explicit.is_none());

    // 5. Only IPv6-only node with IPv4-only relay gracefully falls back to single-hop speed test.
    let (single_hop, single_note) =
        select_preaccel_speed_reference_node(&cfg, &[], &[ipv6_only], None, false)
            .expect("fallback to single-hop when only IPv6-only nodes exist");
    assert!(single_hop.is_none());
    assert!(single_note.as_deref().is_some_and(|n| n.contains("single-hop")));
}

#[tokio::test]
async fn cli_tun_state_does_not_misreport_enabled_when_live_core_reports_tun_disabled() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock controller");
    let mock_port = listener.local_addr().unwrap().port();
    let secret = "test-bp15-secret";

    let server_task = tokio::spawn(async move {
        for _ in 0..16 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 2048];
            let n = stream.read(&mut req_buf).await.unwrap_or(0);
            let req_str = String::from_utf8_lossy(&req_buf[..n]);
            let has_auth = req_str
                .to_ascii_lowercase()
                .contains("authorization: bearer test-bp15-secret");
            let (status_line, body) = if !has_auth {
                ("HTTP/1.1 401 Unauthorized", r#"{"message":"Unauthorized"}"#)
            } else if req_str.starts_with("GET /version ") {
                ("HTTP/1.1 200 OK", r#"{"version":"v1.19.1"}"#)
            } else if req_str.starts_with("GET /configs ") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"tun":{"enable":false},"mixed-port":17890,"port":0,"socks-port":0,"bind-address":"127.0.0.1","allow-lan":false,"mode":"rule"}"#,
                )
            } else if req_str.starts_with("GET /connections ") {
                ("HTTP/1.1 200 OK", r#"{"downloadTotal":0,"uploadTotal":0,"connections":[]}"#)
            } else {
                ("HTTP/1.1 200 OK", r#"{}"#)
            };
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-live-tun-disabled-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).expect("init temp paths");
    let mut cfg = config::load_or_init(&paths).expect("init config");
    cfg.controller_port = mock_port;
    cfg.controller_secret = Some(secret.to_string());
    cfg.tun.enabled = true;
    config::save(&paths, &cfg).expect("save config");

    let mut unpriv_caps = default_platform().capabilities();
    unpriv_caps.is_elevated = false;

    let active_ports = inspect_active_core_ports(&paths, &cfg).await;
    assert!(active_ports.core_running);
    assert_eq!(
        active_ports.live_config.as_ref().map(|lc| lc.tun_enable),
        Some(false)
    );

    let (tun_enabled, tun_needs_elevation, tun_source) =
        resolve_cli_effective_tun_state_with_probe(&cfg, &unpriv_caps, None, &active_ports)
            .await;
    assert!(!tun_enabled, "must NOT misreport tun_enabled=true when live /configs says false");
    assert!(tun_needs_elevation);
    assert_eq!(tun_source, "live_core_tun_disabled_needs_elevation");

    let (doctor, _) = build_net_doctor_payload(&paths).await.expect("net doctor");
    let tun_check = doctor["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "system_proxy_and_tun")
        .expect("system_proxy_and_tun check");
    assert_eq!(tun_check["data"]["tun_enabled"], json!(false));
    assert_ne!(
        tun_check["data"]["tun_runtime_source"],
        json!("live_core_with_tun_config")
    );

    server_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn stage23_cli_sub_remove_syncs_active_single_node_and_signals_live_reload() {
    use catcloud_core::process_guard::{AcquireOutcome, SingleInstanceGuard};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let temp_root = std::env::temp_dir().join(format!(
        "catcloud_cli_s23_subrm_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).unwrap();

    {
        let db = open_storage(&paths).unwrap();
        for (sub_id, node_id, ip) in [
            ("sub-rm-1", "node-rm-1", "198.51.100.31"),
            ("sub-rm-2", "node-rm-2", "198.51.100.32"),
        ] {
            db.upsert_subscription(&SubscriptionRecord {
                id: sub_id.to_string(),
                name: format!("Sub {sub_id}"),
                kind: SubscriptionKind::File,
                url_or_cmd: format!("https://example.invalid/{sub_id}.yaml"),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
            db.upsert_node(&ProxyNode {
                id: node_id.to_string(),
                sub_id: sub_id.to_string(),
                name: format!("Node {node_id}"),
                protocol: "anytls".to_string(),
                server: ip.to_string(),
                port: 443,
                raw_config: json!({
                    "name": format!("Node {node_id}"),
                    "type": "anytls",
                    "server": ip,
                    "port": 443,
                    "password": "demo-password-subrm"
                }),
                region_code: "SG".to_string(),
                multiplier: 1.0,
                is_443_native: true,
                entry_is_cn: None,
                entry_direct_verified: false,
                preaccel_eligible: false,
                preaccel_override: None,
                affinity_relay_ids: Vec::new(),
                chain_dialer: None,
                tags: Vec::new(),
                enabled: true,
            })
            .unwrap();
        }
    }

    let mut cfg = config::load_or_init(&paths).unwrap();
    cfg.active_single_node_id = Some("node-rm-1".to_string());
    config::save(&paths, &cfg).unwrap();

    let mut guard =
        match SingleInstanceGuard::acquire(&paths.root_data_dir, Duration::ZERO).unwrap() {
            AcquireOutcome::Primary(g) => g,
            AcquireOutcome::SecondaryWokePrimary => panic!("expected primary instance"),
        };
    let reload_hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&reload_hits);
    guard
        .start_instance_listeners_with_reload(
            || {},
            || {},
            move || {
                hits_c.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

    // Removing `sub-rm-1` must remap `active_single_node_id` to surviving `node-rm-2` and signal reload.
    dispatch(
        &paths,
        true,
        Commands::Sub {
            action: SubCommand::Remove {
                sub_id: "sub-rm-1".to_string(),
            },
        },
    )
    .await
    .expect("sub remove #1 succeeds");

    let cfg_after_first = config::load_or_init(&paths).unwrap();
    assert_eq!(
        cfg_after_first.active_single_node_id.as_deref(),
        Some("node-rm-2")
    );
    let deadline1 = std::time::Instant::now() + Duration::from_secs(2);
    while reload_hits.load(Ordering::SeqCst) < 1 && std::time::Instant::now() < deadline1 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(reload_hits.load(Ordering::SeqCst) >= 1);

    // Removing the last subscription clears `active_single_node_id` to None and signals reload again.
    dispatch(
        &paths,
        true,
        Commands::Sub {
            action: SubCommand::Remove {
                sub_id: "sub-rm-2".to_string(),
            },
        },
    )
    .await
    .expect("sub remove #2 succeeds");

    let cfg_after_second = config::load_or_init(&paths).unwrap();
    assert_eq!(cfg_after_second.active_single_node_id, None);
    let deadline2 = std::time::Instant::now() + Duration::from_secs(2);
    while reload_hits.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < deadline2 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(reload_hits.load(Ordering::SeqCst) >= 2);

    guard.release();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn stage23_cli_preaccel_bind_rejects_enable_when_zero_enabled_relays() {
    let temp_root = std::env::temp_dir().join(format!(
        "catcloud_cli_s23_preaccel_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).unwrap();

    // Seed only a disabled relay so enabled relay count is 0.
    let mut relay = PreAccelRelay {
        id: "relay-disabled-1".to_string(),
        name: "Aliyun-SH-Disabled".to_string(),
        provider: "aliyun".to_string(),
        region: "CN-SH".to_string(),
        server: "198.51.100.44".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo-password-preaccel".to_string(),
        skip_cert_verify: true,
        enabled: false,
        ..Default::default()
    };
    {
        let db = open_storage(&paths).unwrap();
        db.upsert_preaccel_relay(&relay).unwrap();
    }

    // 1. Attempting to enable preaccel with 0 enabled relays MUST fail with NO_ENABLED_RELAY.
    let err = dispatch(
        &paths,
        true,
        Commands::Preaccel {
            action: PreaccelCommand::Bind {
                enabled: Some(true),
                skip_443_native: None,
                probe_url: None,
                dispatch_strategy: None,
                lb_strategy: None,
            },
        },
    )
    .await
    .expect_err("enabling preaccel without enabled relays must fail");
    assert!(
        err.to_string().contains("NO_ENABLED_RELAY"),
        "expected NO_ENABLED_RELAY in error, got: {err}"
    );
    assert!(
        !config::load_or_init(&paths).unwrap().preaccel.enabled,
        "config.preaccel.enabled must stay false after rejected bind"
    );

    // 2. Disabling or adjusting non-enable flags with 0 enabled relays still succeeds.
    dispatch(
        &paths,
        true,
        Commands::Preaccel {
            action: PreaccelCommand::Bind {
                enabled: Some(false),
                skip_443_native: Some(false),
                probe_url: None,
                dispatch_strategy: None,
                lb_strategy: None,
            },
        },
    )
    .await
    .expect("disabling preaccel with 0 enabled relays must succeed");

    // 3. Once at least one relay is enabled, enabling preaccel succeeds cleanly.
    relay.enabled = true;
    {
        let db = open_storage(&paths).unwrap();
        db.upsert_preaccel_relay(&relay).unwrap();
    }
    dispatch(
        &paths,
        true,
        Commands::Preaccel {
            action: PreaccelCommand::Bind {
                enabled: Some(true),
                skip_443_native: None,
                probe_url: None,
                dispatch_strategy: None,
                lb_strategy: None,
            },
        },
    )
    .await
    .expect("enabling preaccel with >=1 enabled relay must succeed");
    assert!(config::load_or_init(&paths).unwrap().preaccel.enabled);

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn probe_run_group_and_untested_only_resolve_static_dynamic_and_conflicts() {
    use catcloud_core::models::{DynamicFilterSpec, ProbeResultRecord};

    let temp_root = std::env::temp_dir().join(format!(
        "catcloud_cli_probe_group_test_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).unwrap();
    let mut db = open_storage(&paths).unwrap();
    db.upsert_subscription(&SubscriptionRecord {
        id: "sub-1".to_string(),
        name: "Test Sub".to_string(),
        kind: SubscriptionKind::File,
        url_or_cmd: "sub.yaml".to_string(),
        ..Default::default()
    })
    .unwrap();

    let make_node = |id: &str, name: &str, region: &str, enabled: bool| ProxyNode {
        id: id.to_string(),
        sub_id: "sub-1".to_string(),
        name: name.to_string(),
        protocol: "anytls".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        region_code: region.to_string(),
        multiplier: 1.0,
        raw_config: json!({}),
        enabled,
        ..ProxyNode::default()
    };

    db.upsert_node(&make_node("n-jp-1", "JP-01", "JP", true)).unwrap();
    db.upsert_node(&make_node("n-tw-2", "TW-02", "TW", true)).unwrap();
    db.upsert_node(&make_node("n-tw-disabled", "TW-Off", "TW", false)).unwrap();
    db.upsert_node(&make_node("n-us-3", "US-03", "US", true)).unwrap();

    // Seed an existing probe record for n-jp-1 so --untested-only skips it.
    db.insert_probe_results_batch(&[ProbeResultRecord {
        node_id: "n-jp-1".to_string(),
        probe_id: "builtin_latency".to_string(),
        tested_at: Utc::now().to_rfc3339(),
        ok: true,
        latency_ms: Some(58.0),
        jitter_ms: Some(3.2),
        loss_pct: Some(0.0),
        up_mbps: None,
        down_mbps: None,
        cf_loc: None,
        yt_gl: None,
        google_clean: None,
        keepalive_60s_ok: None,
        unlocked_map: HashMap::new(),
        detail: None,
        ip_clean: None,
        ip_risk_level: None,
        ip_asn: None,
        ip_risk_flags: None,
    }])
    .unwrap();

    let static_group = MultiGroup {
        id: "grp-asia".to_string(),
        name: "亚洲主力组".to_string(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec![
            "n-tw-2".to_string(),
            "n-jp-1".to_string(),
            "n-tw-disabled".to_string(),
            "n-missing".to_string(),
            "n-tw-2".to_string(),
        ],
        ..MultiGroup::default()
    };
    db.upsert_multi_group(&static_group).unwrap();

    let dynamic_group = MultiGroup {
        id: "grp-dyn-tw".to_string(),
        name: "台湾动态池".to_string(),
        mode: MultiGroupMode::ConditionalPool,
        member_node_ids: Vec::new(),
        dynamic_filter: Some(DynamicFilterSpec {
            region_codes: vec!["TW".to_string()],
            ..DynamicFilterSpec::default()
        }),
        ..MultiGroup::default()
    };
    db.upsert_multi_group(&dynamic_group).unwrap();

    // 1. --node + --group must fail cleanly.
    let conflict = resolve_probe_run_targets(&db, Some("n-jp-1"), Some("grp-asia"), false)
        .expect_err("node + group must conflict");
    assert!(conflict.to_string().contains("cannot be used together"));

    // 2. Static group by ID preserves member order, deduplicates, drops disabled/missing nodes.
    let by_id = resolve_probe_run_targets(&db, None, Some("grp-asia"), false).unwrap();
    assert_eq!(by_id.group_id.as_deref(), Some("grp-asia"));
    assert_eq!(by_id.group_name.as_deref(), Some("亚洲主力组"));
    let id_list: Vec<&str> = by_id.nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(id_list, vec!["n-tw-2", "n-jp-1"]);
    assert_eq!(by_id.skipped_tested_count, 0);

    // 3. Static group by exact name + --untested-only skips n-jp-1 and keeps n-tw-2.
    let by_name_untested = resolve_probe_run_targets(&db, None, Some("亚洲主力组"), true).unwrap();
    assert_eq!(by_name_untested.group_id.as_deref(), Some("grp-asia"));
    assert!(by_name_untested.untested_only);
    assert_eq!(by_name_untested.skipped_tested_count, 1);
    let untested_ids: Vec<&str> = by_name_untested.nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(untested_ids, vec!["n-tw-2"]);

    // 4. Conditional dynamic pool selects matching enabled nodes only.
    let dyn_res = resolve_probe_run_targets(&db, None, Some("grp-dyn-tw"), false).unwrap();
    assert_eq!(dyn_res.group_id.as_deref(), Some("grp-dyn-tw"));
    let dyn_ids: Vec<&str> = dyn_res.nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(dyn_ids, vec!["n-tw-2"]);

    // 5. Unknown group fails with clear error.
    let missing = resolve_probe_run_targets(&db, None, Some("grp-nonexistent"), false)
        .expect_err("unknown group must error");
    assert!(missing.to_string().contains("not found"));

    // 6. Blank --node "" or --group "" must fail instead of falling back to full-library scan.
    let blank_group = resolve_probe_run_targets(&db, None, Some("   "), false)
        .expect_err("blank --group must error");
    assert!(blank_group.to_string().contains("cannot be empty"));
    let blank_node = resolve_probe_run_targets(&db, Some(""), None, false)
        .expect_err("blank --node must error");
    assert!(blank_node.to_string().contains("cannot be empty"));

    // 7. Static members + dynamic_filter intersects both (matching evaluate_group_candidates),
    //    and non-ConditionalPool group with empty members + dynamic_filter evaluates the filter.
    let hybrid_group = MultiGroup {
        id: "grp-hybrid".to_string(),
        name: "交集测试组".to_string(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["n-jp-1".to_string(), "n-tw-2".to_string()],
        dynamic_filter: Some(DynamicFilterSpec {
            region_codes: vec!["JP".to_string()],
            ..DynamicFilterSpec::default()
        }),
        ..MultiGroup::default()
    };
    db.upsert_multi_group(&hybrid_group).unwrap();
    let hybrid_res = resolve_probe_run_targets(&db, None, Some("grp-hybrid"), false).unwrap();
    let hybrid_ids: Vec<&str> = hybrid_res.nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(hybrid_ids, vec!["n-jp-1"]);

    let sticky_filter_only = MultiGroup {
        id: "grp-sticky-filter".to_string(),
        name: "仅动态过滤粘性组".to_string(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: Vec::new(),
        dynamic_filter: Some(DynamicFilterSpec {
            region_codes: vec!["US".to_string()],
            ..DynamicFilterSpec::default()
        }),
        ..MultiGroup::default()
    };
    db.upsert_multi_group(&sticky_filter_only).unwrap();
    let sticky_res =
        resolve_probe_run_targets(&db, None, Some("grp-sticky-filter"), false).unwrap();
    let sticky_ids: Vec<&str> = sticky_res.nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(sticky_ids, vec!["n-us-3"]);

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn stage34_redact_subscription_includes_traffic_fields_and_redacts_traffic_error() {
    let sub = SubscriptionRecord {
        id: "sub-s34-redact".to_string(),
        name: "Locked Feed".to_string(),
        kind: SubscriptionKind::Url,
        url_or_cmd: "https://acct:pw123@sub.vendor.example/api/v1/abc123def4567890?token=tok_url_99"
            .to_string(),
        traffic_updated_at: Some("2026-12-05T03:00:00Z".to_string()),
        traffic_error: Some(
            "同步失败：https://u:secpw@panel.vendor.example/sub/tok99887766554433?token=tok_err_88&key=k_secret Bearer jwt_demo_val 203.0.113.42"
                .to_string(),
        ),
        nodes_locked: true,
        ..SubscriptionRecord::default()
    };

    let masked = redact_subscription_for_readonly(&sub);
    assert_eq!(
        masked.traffic_updated_at.as_deref(),
        Some("2026-12-05T03:00:00Z")
    );
    assert!(masked.nodes_locked);

    let err_text = masked
        .traffic_error
        .as_deref()
        .expect("traffic_error preserved");
    for leaked in [
        "secpw",
        "tok_err_88",
        "k_secret",
        "tok99887766554433",
        "jwt_demo_val",
        "vendor",
        "203.0.113.42",
    ] {
        assert!(
            !err_text.contains(leaked),
            "traffic_error leaked `{leaked}`: {err_text}"
        );
    }
    assert!(err_text.contains("<REDACTED>"));
    assert!(err_text.contains("203.0.113.*"));

    let serialized = serde_json::to_value(&masked).expect("serialize redacted subscription");
    assert_eq!(
        serialized["traffic_updated_at"],
        json!("2026-12-05T03:00:00Z")
    );
    assert_eq!(serialized["nodes_locked"], json!(true));
    assert!(serialized["traffic_error"].is_string());

    // Middle-segment high-entropy token (Marzban / Sub-Store style) must also be masked.
    let mid_sub = SubscriptionRecord {
        id: "sub-mid-tok".to_string(),
        name: "MidToken".to_string(),
        kind: SubscriptionKind::Url,
        url_or_cmd: "https://panel.example.invalid/sub/aBcDeFgHiJkLmN/clash_meta?name=mysub"
            .to_string(),
        ..SubscriptionRecord::default()
    };
    let mid_masked = redact_subscription_for_readonly(&mid_sub);
    assert_eq!(
        mid_masked.url_or_cmd,
        "https://***.invalid/sub/<REDACTED>/clash_meta?name=<REDACTED>"
    );
    assert!(!mid_masked.url_or_cmd.contains("aBcDeFgHiJkLmN"));
}

#[tokio::test]
async fn stage34_sub_update_preserves_nodes_and_locked_sub_refresh_requires_force() {
    let temp_root = std::env::temp_dir().join(format!(
        "catcloud_cli_s34_sub_update_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).unwrap();

    let yaml_path = temp_root.join("locked_feed.yaml");
    std::fs::write(
        &yaml_path,
        concat!(
            "proxies:\n",
            "  - name: \"SG Updated 1x\"\n",
            "    type: trojan\n",
            "    server: 198.51.100.77\n",
            "    port: 443\n",
            "    password: \"demo-updated-pw\"\n"
        ),
    )
    .unwrap();

    {
        let db = open_storage(&paths).unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-url-upd".to_string(),
            name: "Original URL".to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: "https://old.example.invalid/sub?token=old_tok_1".to_string(),
            etag: Some("\"old-etag\"".to_string()),
            last_error: Some("old err".to_string()),
            traffic_error: Some("old traffic err".to_string()),
            nodes_locked: false,
            ..Default::default()
        })
        .unwrap();
        db.upsert_node(&ProxyNode {
            id: "node-keep-url".to_string(),
            sub_id: "sub-url-upd".to_string(),
            name: "JP Keep 1x".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.10".to_string(),
            port: 443,
            raw_config: json!({
                "name": "JP Keep 1x",
                "type": "trojan",
                "server": "203.0.113.10",
                "port": 443,
                "password": "keep-demo-password"
            }),
            region_code: "JP".to_string(),
            ..ProxyNode::default()
        })
        .unwrap();

        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-file-lock".to_string(),
            name: "Locked File Sub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: yaml_path.to_string_lossy().to_string(),
            nodes_locked: true,
            ..Default::default()
        })
        .unwrap();
        db.upsert_node(&ProxyNode {
            id: "node-keep-file".to_string(),
            sub_id: "sub-file-lock".to_string(),
            name: "TW Original 1x".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.20".to_string(),
            port: 443,
            raw_config: json!({
                "name": "TW Original 1x",
                "type": "trojan",
                "server": "203.0.113.20",
                "port": 443,
                "password": "orig-file-password"
            }),
            region_code: "TW".to_string(),
            ..ProxyNode::default()
        })
        .unwrap();
    }

    // 1. Validation: missing all flags or invalid URL scheme must fail.
    assert!(execute_sub_update(&paths, "sub-url-upd".to_string(), None, None, None).is_err());
    assert!(
        execute_sub_update(
            &paths,
            "sub-url-upd".to_string(),
            None,
            Some("ftp://example.invalid/feed".to_string()),
            None,
        )
        .is_err()
    );
    assert!(validate_http_subscription_url("not-a-url").is_err());
    assert_eq!(
        validate_http_subscription_url(
            "clash://install-config?url=https%3A%2F%2Fnew.example.invalid%2Fsub%3Ftoken%3Dnew_tok&name=Demo"
        )
        .unwrap(),
        "https://new.example.invalid/sub?token=new_tok"
    );

    // 2. `sub update` renames, unwraps/updates URL, locks nodes, clears stale errors, and keeps original nodes intact.
    let (upd_out, upd_human) = execute_sub_update(
        &paths,
        "sub-url-upd".to_string(),
        Some("新名".to_string()),
        Some(
            "clash://install-config?url=https%3A%2F%2Fnew.example.invalid%2Fsub%3Ftoken%3Dnew_tok_99&name=Demo"
                .to_string(),
        ),
        Some(true),
    )
    .expect("sub update must succeed");
    assert_eq!(upd_out["ok"], json!(true));
    assert_eq!(upd_out["url_changed"], json!(true));
    assert_eq!(upd_out["nodes_locked"], json!(true));
    assert_eq!(upd_out["live_reload_signaled"], json!(false));
    assert_eq!(upd_out["subscription"]["name"], json!("新名"));
    assert_eq!(upd_out["subscription"]["nodes_locked"], json!(true));
    assert!(
        !upd_out["subscription"]["url_or_cmd"]
            .as_str()
            .unwrap_or_default()
            .contains("new_tok_99")
    );
    assert!(upd_human.contains("订阅链接已变更"));

    {
        let db = open_storage(&paths).unwrap();
        let saved = db.get_subscription("sub-url-upd").unwrap().unwrap();
        assert_eq!(saved.name, "新名");
        assert_eq!(
            saved.url_or_cmd,
            "https://new.example.invalid/sub?token=new_tok_99"
        );
        assert!(saved.nodes_locked);
        assert!(saved.etag.is_none());
        assert!(saved.last_error.is_none());
        assert!(saved.traffic_error.is_none());

        let nodes = db
            .query_nodes(&catcloud_core::models::NodeFilter {
                sub_ids: Some(vec!["sub-url-upd".to_string()]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].id, "node-keep-url");
        assert_eq!(nodes[0].name, "JP Keep 1x");
    }

    // 3. Locked subscription rejects single `sub refresh --id` without `--force` and preserves nodes.
    let err = execute_sub_refresh_with_candidates(
        &paths,
        None,
        Some("sub-file-lock".to_string()),
        false,
        false,
        &[None],
    )
    .await
    .expect_err("locked subscription refresh without --force must be rejected");
    let err_msg = err.to_string();
    assert!(err_msg.contains("已锁定节点"), "unexpected error: {err_msg}");
    assert!(err_msg.contains("refresh-traffic"), "unexpected error: {err_msg}");
    assert!(err_msg.contains("--force"), "unexpected error: {err_msg}");
    assert!(
        err_msg.contains("--lock-nodes false"),
        "unexpected error: {err_msg}"
    );
    {
        let db = open_storage(&paths).unwrap();
        let nodes = db
            .query_nodes(&catcloud_core::models::NodeFilter {
                sub_ids: Some(vec!["sub-file-lock".to_string()]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].id, "node-keep-file");
    }

    // 4. Single `sub refresh --id --force` explicitly overwrites nodes even while locked.
    let (forced_ok, forced_out, _) = execute_sub_refresh_with_candidates(
        &paths,
        None,
        Some("sub-file-lock".to_string()),
        false,
        true,
        &[None],
    )
    .await
    .expect("forced refresh must succeed");
    assert!(forced_ok);
    assert_eq!(forced_out["forced"], json!(true));
    assert_eq!(forced_out["imported_nodes"], json!(1));
    {
        let db = open_storage(&paths).unwrap();
        let nodes = db
            .query_nodes(&catcloud_core::models::NodeFilter {
                sub_ids: Some(vec!["sub-file-lock".to_string()]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "SG Updated 1x");
    }

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn stage34_refresh_traffic_and_batch_locked_refresh_never_touch_nodes_or_reload() {
    use catcloud_core::process_guard::{AcquireOutcome, SingleInstanceGuard};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    catcloud_core::init_crypto_provider();

    async fn spawn_fixed_http_server(
        response: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock traffic server");
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (format!("http://127.0.0.1:{port}/sub?token=mock_tok_1"), handle)
    }

    let (ok_url, ok_srv) = spawn_fixed_http_server(
        "HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=0; download=0; total=21474836480; expire=0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (err_url, err_srv) = spawn_fixed_http_server(
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;

    let temp_root = std::env::temp_dir().join(format!(
        "catcloud_cli_s34_traffic_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).unwrap();

    let mut guard =
        match SingleInstanceGuard::acquire(&paths.root_data_dir, Duration::ZERO).unwrap() {
            AcquireOutcome::Primary(g) => g,
            AcquireOutcome::SecondaryWokePrimary => panic!("expected primary instance"),
        };
    let reload_hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&reload_hits);
    guard
        .start_instance_listeners_with_reload(
            || {},
            || {},
            move || {
                hits_c.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

    {
        let db = open_storage(&paths).unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-url-ok".to_string(),
            name: "Traffic OK Locked".to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: ok_url.clone(),
            traffic_used_bytes: 5_000_000,
            traffic_total_bytes: 10_000_000,
            expires_at: Some("2026-12-31T00:00:00Z".to_string()),
            traffic_error: Some("stale traffic error".to_string()),
            nodes_locked: true,
            enabled: true,
            ..Default::default()
        })
        .unwrap();
        db.upsert_node(&ProxyNode {
            id: "node-ok-locked".to_string(),
            sub_id: "sub-url-ok".to_string(),
            name: "JP Locked Node".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.31".to_string(),
            port: 443,
            raw_config: json!({
                "name": "JP Locked Node",
                "type": "trojan",
                "server": "203.0.113.31",
                "port": 443,
                "password": "demo-locked-password"
            }),
            region_code: "JP".to_string(),
            ..ProxyNode::default()
        })
        .unwrap();

        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-url-err".to_string(),
            name: "Traffic Fail Feed".to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: err_url.clone(),
            traffic_used_bytes: 1_234_567,
            traffic_total_bytes: 9_999_999,
            expires_at: Some("2027-06-01T00:00:00Z".to_string()),
            traffic_updated_at: Some("2026-12-01T00:00:00Z".to_string()),
            nodes_locked: false,
            enabled: false,
            ..Default::default()
        })
        .unwrap();
        db.upsert_node(&ProxyNode {
            id: "node-err-keep".to_string(),
            sub_id: "sub-url-err".to_string(),
            name: "SG Keep Node".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.32".to_string(),
            port: 443,
            raw_config: json!({
                "name": "SG Keep Node",
                "type": "trojan",
                "server": "203.0.113.32",
                "port": 443,
                "password": "demo-err-password"
            }),
            region_code: "SG".to_string(),
            ..ProxyNode::default()
        })
        .unwrap();

        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-file-locked".to_string(),
            name: "Locked Local File".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "nonexistent-locked.yaml".to_string(),
            nodes_locked: true,
            enabled: true,
            ..Default::default()
        })
        .unwrap();
        db.upsert_node(&ProxyNode {
            id: "node-file-locked".to_string(),
            sub_id: "sub-file-locked".to_string(),
            name: "HK File Locked".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.33".to_string(),
            port: 443,
            raw_config: json!({
                "name": "HK File Locked",
                "type": "trojan",
                "server": "203.0.113.33",
                "port": 443,
                "password": "demo-file-locked-password"
            }),
            region_code: "HK".to_string(),
            ..ProxyNode::default()
        })
        .unwrap();
    }

    // 1. Single `sub refresh-traffic --id sub-url-ok`: updates used=0, total=20GiB, clears old expiry via expire=0, clears traffic_error, keeps nodes.
    let (ok_single, out_single, human_single) = execute_sub_refresh_traffic_with_candidates(
        &paths,
        Some("sub-url-ok".to_string()),
        false,
        &[None],
    )
    .await
    .expect("single refresh-traffic succeeds");
    assert!(ok_single);
    assert_eq!(out_single["updated"], json!(true));
    assert_eq!(out_single["live_reload_signaled"], json!(false));
    assert_eq!(out_single["subscription"]["traffic_used_bytes"], json!(0));
    assert_eq!(
        out_single["subscription"]["traffic_total_bytes"],
        json!(21_474_836_480u64)
    );
    assert!(out_single["subscription"]["expires_at"].is_null());
    assert!(out_single["subscription"]["traffic_updated_at"].is_string());
    assert!(out_single["subscription"]["traffic_error"].is_null());
    assert!(human_single.contains("未改动节点"));

    // 2. Single `sub refresh-traffic --id sub-url-err`: records traffic_error while preserving old traffic, expiry, and nodes.
    let err_single = execute_sub_refresh_traffic_with_candidates(
        &paths,
        Some("sub-url-err".to_string()),
        false,
        &[None],
    )
    .await
    .expect_err("401 refresh-traffic must fail");
    assert!(err_single.to_string().contains("401"));
    {
        let db = open_storage(&paths).unwrap();
        let after_err = db.get_subscription("sub-url-err").unwrap().unwrap();
        assert_eq!(after_err.traffic_used_bytes, 1_234_567);
        assert_eq!(after_err.traffic_total_bytes, 9_999_999);
        assert_eq!(
            after_err.expires_at.as_deref(),
            Some("2027-06-01T00:00:00Z")
        );
        assert_eq!(
            after_err.traffic_updated_at.as_deref(),
            Some("2026-12-01T00:00:00Z")
        );
        assert!(after_err.traffic_error.as_deref().is_some_and(|e| e.contains("401")));
    }

    // 3. Batch `sub refresh-traffic --all`: syncs enabled URL subscriptions, skips non-URL, never touches nodes or reloads.
    let (rt_all_ok, rt_all_out, rt_all_human) =
        execute_sub_refresh_traffic_with_candidates(&paths, None, true, &[None])
            .await
            .expect("batch refresh-traffic --all succeeds");
    assert!(rt_all_ok);
    assert_eq!(rt_all_out["synced"], json!(1));
    assert_eq!(rt_all_out["failed"], json!(0));
    assert_eq!(rt_all_out["skipped"], json!(1));
    assert_eq!(rt_all_out["live_reload_signaled"], json!(false));
    assert!(rt_all_human.contains("成功 1 个"));

    // 4. Batch `sub refresh --all`: locked URL converts to traffic-only, locked non-URL skips, zero node writes, zero reload signals.
    let (batch_ok, batch_out, batch_human) =
        execute_sub_refresh_with_candidates(&paths, None, None, true, false, &[None])
            .await
            .expect("batch refresh with locked subscriptions succeeds");
    assert!(batch_ok);
    assert_eq!(batch_out["refreshed"], json!(0));
    assert_eq!(batch_out["traffic_only_locked"], json!(2));
    assert_eq!(batch_out["failed"], json!(0));
    assert_eq!(batch_out["live_reload_signaled"], json!(false));
    assert!(batch_human.contains("traffic_only_locked=2"));

    // Verify all original nodes remained completely untouched and zero reload signals were fired.
    {
        let db = open_storage(&paths).unwrap();
        let all_nodes = db.list_nodes().unwrap();
        assert_eq!(all_nodes.len(), 3);
        let ids: Vec<&str> = all_nodes.iter().map(|n| n.id.as_str()).collect();
        assert!(ids.contains(&"node-ok-locked"));
        assert!(ids.contains(&"node-err-keep"));
        assert!(ids.contains(&"node-file-locked"));
    }
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(
        reload_hits.load(Ordering::SeqCst),
        0,
        "traffic-only and locked batch refreshes must never trigger live core reload"
    );

    ok_srv.abort();
    err_srv.abort();
    guard.release();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn stage39_cli_preaccel_select_sets_auto_failover_and_avoids_stack_overflow() {
    let temp_root = std::env::temp_dir().join(format!(
        "catcloud_cli_s39_select_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).expect("init temp paths");

    let pick_free_port = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect("ephemeral port")
            .local_addr()
            .unwrap()
            .port()
    };
    let unused_ctrl_port = pick_free_port();
    let unused_mixed_port = pick_free_port();
    let unused_dns_port = pick_free_port();

    let mut cfg = config::load_or_init(&paths).expect("init config");
    cfg.controller_port = unused_ctrl_port;
    cfg.mixed_port = unused_mixed_port;
    cfg.dns_listen_port = unused_dns_port;
    cfg.tun.enabled = false;
    cfg.preaccel.enabled = true;
    cfg.preaccel.auto_failover = false;
    cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::LoadBalance;
    config::save(&paths, &cfg).expect("save config");

    {
        let db = open_storage(&paths).expect("open db");
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-s39".to_string(),
            name: "S39 Sub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "s39.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        db.upsert_node(&ProxyNode {
            id: "n-s39-1".to_string(),
            sub_id: "sub-s39".to_string(),
            name: "JP-S39-01".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.88".to_string(),
            port: 8443,
            raw_config: json!({
                "name": "JP-S39-01",
                "type": "trojan",
                "server": "203.0.113.88",
                "port": 8443,
                "password": "demo-s39-password"
            }),
            region_code: "JP".to_string(),
            enabled: true,
            ..ProxyNode::default()
        })
        .unwrap();
        db.upsert_preaccel_relay(&PreAccelRelay {
            id: "r-1".to_string(),
            name: "Relay-One".to_string(),
            provider: "aliyun".to_string(),
            region: "CN-SH".to_string(),
            server: "198.51.100.11".to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "demo-pw-1".to_string(),
            priority: 1,
            enabled: true,
            ..PreAccelRelay::default()
        })
        .unwrap();
        db.upsert_preaccel_relay(&PreAccelRelay {
            id: "r-2".to_string(),
            name: "Relay-Two".to_string(),
            provider: "tencent".to_string(),
            region: "CN-GZ".to_string(),
            server: "198.51.100.12".to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "demo-pw-2".to_string(),
            priority: 2,
            enabled: true,
            ..PreAccelRelay::default()
        })
        .unwrap();
    }

    // Run `dispatch(PreaccelCommand::Select)` inside a Windows-default 1 MiB stack thread to
    // prove boxed command futures stay well below the 1 MiB stack overflow ceiling.
    let paths_for_thread = paths.clone();
    std::thread::Builder::new()
        .name("s39-1mib-stack-select".to_string())
        .stack_size(1024 * 1024)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build current-thread tokio runtime");
            rt.block_on(async move {
                Box::pin(dispatch(
                    &paths_for_thread,
                    true,
                    Commands::Preaccel {
                        action: PreaccelCommand::Select {
                            relay_id: "r-2".to_string(),
                        },
                    },
                ))
                .await
                .expect("preaccel select must succeed without 1 MiB stack overflow");
            });
        })
        .expect("spawn 1 MiB stack thread")
        .join()
        .expect("1 MiB stack thread must not panic or overflow");

    let updated_cfg = config::load_or_init(&paths).expect("reload config");
    assert_eq!(updated_cfg.preaccel.active_relay_id.as_deref(), Some("r-2"));
    assert_eq!(
        updated_cfg.preaccel.dispatch_strategy,
        PreAccelDispatchStrategy::Fallback
    );
    assert!(
        updated_cfg.preaccel.auto_failover,
        "preaccel select must enable auto_failover matching desktop ctrl.rs"
    );

    let db = open_storage(&paths).expect("reopen db");
    let r2 = db.get_preaccel_relay("r-2").unwrap().unwrap();
    assert_eq!(r2.priority, 1);

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn stage39_cli_affinity_reprobe_filters_before_cap_and_preserves_disabled_relays() {
    let make_relay = |id: &str, ip: &str, priority: i32| PreAccelRelay {
        id: id.to_string(),
        name: id.to_string(),
        server: ip.to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo".to_string(),
        priority,
        enabled: true,
        ..PreAccelRelay::default()
    };

    // 5 distinct physical hosts: first 4 were already tested for target host, 5th is new.
    let enabled_relays = vec![
        make_relay("r1", "198.51.100.1", 1),
        make_relay("r2", "198.51.100.2", 2),
        make_relay("r3", "198.51.100.3", 3),
        make_relay("r4", "198.51.100.4", 4),
        make_relay("r5", "198.51.100.5", 5),
    ];
    let target_hosts = vec!["entry.example.com".to_string()];
    let mut affinities = HashMap::new();
    affinities.insert(
        "entry.example.com".to_string(),
        HostRelayAffinity {
            host_key: "entry.example.com".to_string(),
            relay_ids: vec!["r-disabled-old".to_string(), "r-deleted-gone".to_string()],
            tested_relay_hosts: vec![
                "198.51.100.1".to_string(),
                "198.51.100.2".to_string(),
                "198.51.100.3".to_string(),
                "198.51.100.4".to_string(),
            ],
            updated_at: "2026-12-06T00:00:00Z".to_string(),
        },
    );

    let candidates = select_candidate_relays_for_affinity_reprobe(
        &enabled_relays,
        &target_hosts,
        &affinities,
        false,
    );
    let candidate_ids: Vec<&str> = candidates.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        candidate_ids,
        vec!["r5"],
        "5th physical host must not be starved by earlier 4 already-tested hosts"
    );

    // Persisting affinity preserves still-existing disabled relay IDs, drops deleted IDs,
    // appends newly matched IDs, and unions tested_relay_hosts.
    let all_existing_ids: HashSet<String> = [
        "r1",
        "r2",
        "r3",
        "r4",
        "r5",
        "r-disabled-old",
    ]
    .into_iter()
    .map(ToString::to_string)
    .collect();
    let (merged_ids_match, merged_tested_match) = merge_host_relay_affinity_for_persist(
        affinities.get("entry.example.com"),
        &["r5".to_string()],
        vec!["198.51.100.5".to_string()],
        &all_existing_ids,
    );
    assert_eq!(merged_ids_match, vec!["r-disabled-old", "r5"]);
    assert_eq!(merged_tested_match.len(), 5);
    assert!(merged_tested_match.contains(&"198.51.100.5".to_string()));

    // Even when no new relay passes, temporarily disabled existing affinity ID stays intact.
    let (merged_ids_none, _) = merge_host_relay_affinity_for_persist(
        affinities.get("entry.example.com"),
        &[],
        vec!["198.51.100.5".to_string()],
        &all_existing_ids,
    );
    assert_eq!(merged_ids_none, vec!["r-disabled-old"]);
}

#[test]
fn stage39_cli_probe_batch_pre_routes_affinity_and_run_matched_nodes() {
    let relay_default = PreAccelRelay {
        id: "r-default".to_string(),
        name: "Default".to_string(),
        server: "198.51.100.1".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo".to_string(),
        priority: 1,
        enabled: true,
        supports_ipv6: false,
        ..PreAccelRelay::default()
    };
    let relay_aff = PreAccelRelay {
        id: "r-aff".to_string(),
        name: "Affinity-Relay".to_string(),
        server: "198.51.100.2".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo".to_string(),
        priority: 2,
        enabled: true,
        supports_ipv6: false,
        ..PreAccelRelay::default()
    };
    let relays = vec![relay_default, relay_aff.clone()];

    let node_aff = ProxyNode {
        id: "n-aff".to_string(),
        sub_id: "sub-1".to_string(),
        name: "Aff-Node".to_string(),
        protocol: "trojan".to_string(),
        server: "aff.example.com".to_string(),
        port: 8443,
        entry_direct_verified: true,
        preaccel_eligible: true,
        enabled: true,
        ..ProxyNode::default()
    };
    let node_run_matched = ProxyNode {
        id: "n-run".to_string(),
        sub_id: "sub-1".to_string(),
        name: "Run-Matched-Node".to_string(),
        protocol: "trojan".to_string(),
        server: "run.example.com".to_string(),
        port: 8443,
        entry_direct_verified: true,
        preaccel_eligible: true,
        enabled: true,
        ..ProxyNode::default()
    };
    let node_v6_only = ProxyNode {
        id: "n-v6".to_string(),
        sub_id: "sub-1".to_string(),
        name: "Pure-IPv6".to_string(),
        protocol: "vless".to_string(),
        server: "2001:db8::1".to_string(),
        port: 8443,
        preaccel_eligible: true,
        enabled: true,
        ..ProxyNode::default()
    };
    let node_plain = ProxyNode {
        id: "n-plain".to_string(),
        sub_id: "sub-1".to_string(),
        name: "Plain-Node".to_string(),
        protocol: "trojan".to_string(),
        server: "plain.example.com".to_string(),
        port: 8443,
        preaccel_eligible: true,
        enabled: true,
        ..ProxyNode::default()
    };

    let mut host_affinities = HashMap::new();
    host_affinities.insert(
        "aff.example.com".to_string(),
        HostRelayAffinity {
            host_key: "aff.example.com".to_string(),
            relay_ids: vec!["r-aff".to_string()],
            tested_relay_hosts: vec!["198.51.100.1".to_string(), "198.51.100.2".to_string()],
            updated_at: "2026-12-06T00:00:00Z".to_string(),
        },
    );
    host_affinities.insert(
        "2001:db8::1".to_string(),
        HostRelayAffinity {
            host_key: "2001:db8::1".to_string(),
            relay_ids: vec!["r-aff".to_string()],
            tested_relay_hosts: vec![],
            updated_at: "2026-12-06T00:00:00Z".to_string(),
        },
    );

    let mut run_matched = HashMap::new();
    run_matched.insert("run.example.com".to_string(), relay_aff);

    let (default_batch, affinity_buckets) = partition_probe_batch_by_affinity(
        &[node_aff, node_run_matched, node_v6_only, node_plain],
        true,
        &relays,
        &host_affinities,
        &run_matched,
    );

    let default_ids: Vec<&str> = default_batch.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(default_ids, vec!["n-v6", "n-plain"]);

    assert_eq!(affinity_buckets.len(), 1);
    assert_eq!(affinity_buckets[0].0.id, "r-aff");
    let aff_nodes = &affinity_buckets[0].1;
    let aff_ids: Vec<&str> = aff_nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(aff_ids, vec!["n-aff", "n-run"]);
    for n in aff_nodes {
        assert!(!n.entry_direct_verified);
        assert_eq!(n.preaccel_override, Some(true));
    }
}

#[test]
fn stage40_cli_bounded_log_reader_strips_power_loss_nul_bytes() {
    use crate::commands::redact_helpers::read_bounded_file_lines;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!(
        "catcloud_stage40_cli_nul_{}_{}.log",
        std::process::id(),
        nanos
    ));
    let mut raw = Vec::new();
    raw.extend_from_slice(b"2026-12-07T07:53:09Z [info] [core] truncated before power loss");
    raw.extend(std::iter::repeat_n(0u8, 1257));
    raw.extend_from_slice(b"2026-12-07T08:01:00Z [warning] [tun] after reboot\n");
    std::fs::write(&tmp, &raw).expect("write corrupted cli log");

    let lines = read_bounded_file_lines(&tmp, 64 * 1024);
    let _ = std::fs::remove_file(&tmp);

    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|l| !l.contains('\0')));
    assert_eq!(
        lines[0],
        "2026-12-07T07:53:09Z [info] [core] truncated before power loss"
    );
    assert_eq!(lines[1], "2026-12-07T08:01:00Z [warning] [tun] after reboot");
}

#[test]
fn sub_update_url_upgrades_migrated_to_url_and_group_preset_cheap_first_works() {
    let temp_root = std::env::temp_dir().join(format!(
        "catcloud-cli-v0311-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let paths = AppPaths::from_data_dir(temp_root.clone(), true).expect("init temp paths");
    let db = open_storage(&paths).expect("open db");

    // 1. Seed a migrated subscription + node.
    db.upsert_subscription(&SubscriptionRecord {
        id: "migrated-1".to_string(),
        name: "Migrated Sub".to_string(),
        kind: SubscriptionKind::Migrated,
        url_or_cmd: "C:\\legacy\\verge.yaml".to_string(),
        refresh_interval_sec: 0,
        traffic_used_bytes: 0,
        traffic_total_bytes: 0,
        expires_at: None,
        etag: None,
        last_ok_at: None,
        last_error: None,
        enabled: true,
        traffic_updated_at: None,
        traffic_error: None,
        nodes_locked: false,
    })
    .unwrap();
    drop(db);

    // Invalid https URL must fail cleanly before touching DB.
    assert!(
        execute_sub_update(
            &paths,
            "migrated-1".to_string(),
            None,
            Some("https://bad host/sub".to_string()),
            None,
        )
        .is_err()
    );

    // Valid mihomo:// install-config deep link unwraps and upgrades kind=migrated -> url.
    let (upd_out, upd_human) = execute_sub_update(
        &paths,
        "migrated-1".to_string(),
        None,
        Some("mihomo://install-config?url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3D123".to_string()),
        None,
    )
    .expect("upgrade migrated sub with mihomo:// url");
    assert_eq!(upd_out["kind_upgraded"], json!(true));
    assert_eq!(upd_out["subscription"]["kind"], json!("url"));
    assert!(upd_human.contains("升级为远程订阅"));

    // ProcessAdapter with local controller URL + secret MUST NOT be rejected or promoted to url.
    let db_proc = open_storage(&paths).expect("reopen db");
    db_proc
        .upsert_subscription(&SubscriptionRecord {
            id: "proc-1".to_string(),
            name: "Local Controller".to_string(),
            kind: SubscriptionKind::ProcessAdapter,
            url_or_cmd: "http://127.0.0.1:9090".to_string(),
            refresh_interval_sec: 0,
            traffic_used_bytes: 0,
            traffic_total_bytes: 0,
            expires_at: None,
            etag: None,
            last_ok_at: None,
            last_error: None,
            enabled: true,
            traffic_updated_at: None,
            traffic_error: None,
            nodes_locked: false,
        })
        .unwrap();
    drop(db_proc);
    let (proc_out, _) = execute_sub_update(
        &paths,
        "proc-1".to_string(),
        None,
        Some("http://127.0.0.1:9091|secret=demo".to_string()),
        None,
    )
    .expect("process_adapter controller url update must succeed without upgrading kind");
    assert_eq!(proc_out["kind_upgraded"], json!(false));
    assert_eq!(proc_out["subscription"]["kind"], json!("process_adapter"));

    // 2. Group `--preset cheap_first` on create & policy + reject mutually exclusive `--formula`.
    assert!(
        execute_group_create(
            &paths,
            GroupCreateArgs {
                id: "grp-bad-preset".to_string(),
                name: None,
                mode: None,
                preset: Some("cheap_first".to_string()),
                formula: Some("up_mbps".to_string()),
                fallback: None,
                switch_mode: None,
                nodes: None,
                fallback_nodes: None,
                clear_fallback_nodes: false,
                independent_routing: None,
                match_rules: None,
                add_match_rule: Vec::new(),
                hard_gate: Vec::new(),
            },
        )
        .is_err()
    );

    let (grp_out, _) = execute_group_create(
        &paths,
        GroupCreateArgs {
            id: "grp-cheap".to_string(),
            name: Some("省流组".to_string()),
            mode: None,
            preset: Some("cheap_first".to_string()),
            formula: None,
            fallback: None,
            switch_mode: None,
            nodes: None,
            fallback_nodes: None,
            clear_fallback_nodes: false,
            independent_routing: None,
            match_rules: None,
            add_match_rule: Vec::new(),
            hard_gate: Vec::new(),
        },
    )
    .expect("create cheap_first group");
    assert_eq!(
        grp_out["group"]["formula_expr"],
        json!(catcloud_core::models::DEFAULT_CHEAP_FIRST_FORMULA)
    );

    let (pol_out, _) = execute_group_policy(
        &paths,
        GroupPolicyArgs {
            group_id: "grp-cheap".to_string(),
            preset: Some("max_perf".to_string()),
            formula: None,
            fallback: None,
            switch_mode: None,
            hard_gate: Vec::new(),
            match_rules: None,
            add_match_rule: Vec::new(),
            clear_match_rules: false,
            independent_routing: None,
        },
    )
    .expect("switch preset to max_perf");
    assert_eq!(
        pol_out["group"]["formula_expr"],
        json!(catcloud_core::models::DEFAULT_MAX_PERF_FORMULA)
    );

    let _ = std::fs::remove_dir_all(&temp_root);
}
