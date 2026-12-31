#[allow(unused_imports)]
use super::prelude::*;

use catcloud_core::share_bundle::export_share_bundle_zip_bytes;
use catcloud_core::sync::{
    SyncRole, SyncUri, format_sync_uri, generate_random_key, plaintext_fingerprint,
    seal_with_key, seal_with_password,
};

#[test]
fn redacted_sync_preview_masks_credentials_and_exposes_group_names() {
    let node = ProxyNode {
        id: "n-secret".to_string(),
        sub_id: "sub-1".to_string(),
        name: "SG-01".to_string(),
        protocol: "vless".to_string(),
        server: "edge.demo-vendor.example".to_string(),
        port: 443,
        raw_config: serde_json::json!({
            "name": "SG-01",
            "type": "vless",
            "server": "edge.demo-vendor.example",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000077",
            "password": "plain_secret_password"
        }),
        ..ProxyNode::default()
    };
    let relay = PreAccelRelay {
        id: "r-secret".to_string(),
        name: "CN-Relay".to_string(),
        server: "198.51.100.88".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "relay_secret_value".to_string(),
        ..PreAccelRelay::default()
    };
    let mut group = MultiGroup::default();
    group.id = "grp-ai".to_string();
    group.name = "AI Pool".to_string();
    group.member_node_ids = vec![node.id.clone()];

    let gb = build_share_groups_bundle(&[group], std::slice::from_ref(&node), Some("grp-ai"), Some("group"));
    let req = ShareBundleExportRequest {
        name: "Demo Pack".to_string(),
        description: None,
        nodes: vec![node],
        relays: vec![relay],
    };
    let (zip_bytes, _) =
        export_share_bundle_zip_bytes_with_groups(&req, Some(&gb)).expect("zip with groups");
    let fp = plaintext_fingerprint(&zip_bytes);
    let preview = preview_share_bundle_zip_bytes(&zip_bytes).expect("preview");
    let dto = build_redacted_sync_preview_dto(
        "sync-tok-1".to_string(),
        fp.clone(),
        "sync://pull".to_string(),
        preview,
    );

    assert_eq!(dto.pending_token, "sync-tok-1");
    assert_eq!(dto.fingerprint, fp);
    assert_eq!(dto.group_count, 1);
    assert_eq!(dto.group_names, vec!["AI Pool".to_string()]);
    assert_eq!(dto.preview.nodes[0].server, "***.example");
    assert_eq!(dto.preview.nodes[0].raw_config["uuid"], "<REDACTED>");
    assert_eq!(dto.preview.nodes[0].raw_config["password"], "<REDACTED>");
    assert_eq!(dto.preview.relays[0].server, "198.51.100.*");
    assert_eq!(dto.preview.relays[0].password, "<REDACTED>");
}

#[test]
fn open_ccsync_envelope_supports_file_key_uri_raw_b64_and_password() {
    let node = ProxyNode {
        id: "n-1".to_string(),
        sub_id: "sub-1".to_string(),
        name: "JP-01".to_string(),
        protocol: "vless".to_string(),
        server: "jp.example.invalid".to_string(),
        port: 443,
        raw_config: serde_json::json!({
            "name": "JP-01",
            "type": "vless",
            "server": "jp.example.invalid",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000002"
        }),
        ..ProxyNode::default()
    };
    let req = ShareBundleExportRequest {
        name: "Encrypted Pack".to_string(),
        description: None,
        nodes: vec![node],
        relays: Vec::new(),
    };
    let (zip_bytes, _) = export_share_bundle_zip_bytes(&req).expect("zip");
    let fp = plaintext_fingerprint(&zip_bytes);
    let key = generate_random_key().expect("key");
    let sealed = seal_with_key(&zip_bytes, &key, "").expect("seal");
    let key_uri = format_sync_uri(&SyncUri {
        role: SyncRole::FileKey,
        endpoint: None,
        hosts: Vec::new(),
        port: None,
        sid: None,
        url: None,
        fingerprint: Some(fp),
        key,
    })
    .expect("format uri");

    let opened_uri = open_ccsync_envelope_bytes(&sealed, Some(&key_uri), None)
        .expect("open via file_key uri");
    assert_eq!(opened_uri, zip_bytes);

    let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key);
    let opened_b64 = open_ccsync_envelope_bytes(&sealed, Some(&key_b64), None)
        .expect("open via raw base64url");
    assert_eq!(opened_b64, zip_bytes);

    let sealed_pw = seal_with_password(&zip_bytes, "catcloud-test-pass", "", 2000).expect("pw");
    let opened_pw = open_ccsync_envelope_bytes(&sealed_pw, None, Some("catcloud-test-pass"))
        .expect("open via password");
    assert_eq!(opened_pw, zip_bytes);
}

#[tokio::test]
async fn relay_real_rtt_probe_detects_tls_protocols_and_never_returns_zero() {
    let tls_443 = PreAccelRelay {
        protocol: "anytls".to_string(),
        server: "198.51.100.1".to_string(),
        port: 443,
        sni: Some("ignored-on-443.example.com".to_string()),
        ..Default::default()
    };
    assert!(relay_uses_tls_probe(&tls_443));
    assert!(!relay_is_udp_quic_protocol(&tls_443));
    assert!(!relay_allows_plain_fallback(&tls_443));
    assert_eq!(resolve_relay_probe_sni_or_host(&tls_443), "198.51.100.1");

    let trojan_non443 = PreAccelRelay {
        protocol: "trojan".to_string(),
        server: "198.51.100.1".to_string(),
        port: 8443,
        sni: Some("relay.example.com".to_string()),
        ..Default::default()
    };
    assert!(relay_uses_tls_probe(&trojan_non443));
    assert!(!relay_allows_plain_fallback(&trojan_non443));
    assert_eq!(
        resolve_relay_probe_sni_or_host(&trojan_non443),
        "relay.example.com"
    );

    let ss_443 = PreAccelRelay {
        protocol: "ss".to_string(),
        server: "198.51.100.1".to_string(),
        port: 443,
        ..Default::default()
    };
    assert!(relay_uses_tls_probe(&ss_443));
    assert!(relay_allows_plain_fallback(&ss_443));

    let plain_ss = PreAccelRelay {
        protocol: "ss".to_string(),
        server: "198.51.100.1".to_string(),
        port: 8388,
        ..Default::default()
    };
    assert!(!relay_uses_tls_probe(&plain_ss));

    for udp_proto in ["tuic", "hysteria2", "hy2", "hysteria"] {
        let udp_relay = PreAccelRelay {
            protocol: udp_proto.to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            ..Default::default()
        };
        assert!(
            relay_is_udp_quic_protocol(&udp_relay),
            "{udp_proto} must be classified as UDP/QUIC"
        );
        assert!(
            !relay_uses_tls_probe(&udp_relay),
            "{udp_proto} must never use TCP TLS probe even on port 443"
        );
    }

    let invalid = PreAccelRelay {
        protocol: "anytls".to_string(),
        server: "".to_string(),
        port: 443,
        ..Default::default()
    };
    assert!(measure_relay_real_rtt_ms(&invalid).await.is_err());

    // Local plain TCP listener serves up to 3 independent probe rounds and clamps to >= 0.1ms.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback test listener");
    let port = listener.local_addr().expect("listener addr").port();
    let accept_task = tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..3 {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        })
        .await;
    });

    let local_plain = PreAccelRelay {
        protocol: "ss".to_string(),
        server: "127.0.0.1".to_string(),
        port,
        ..Default::default()
    };
    let rtt = measure_relay_real_rtt_ms(&local_plain)
        .await
        .expect("local plain tcp probe should succeed");
    assert!(rtt >= 0.1, "measured RTT must never be 0ms, got {rtt}");
    let _ = accept_task.await;

    // Local UDP listener simulates up to 3 QUIC Version Negotiation replies for Hysteria2/TUIC.
    let udp_server = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind loopback udp listener");
    let udp_port = udp_server.local_addr().expect("udp addr").port();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..3 {
                match udp_server.recv_from(&mut buf).await {
                    Ok((_, peer)) => {
                        let _ = udp_server.send_to(b"\x80\x00\x00\x00\x00", peer).await;
                    }
                    Err(_) => break,
                }
            }
        })
        .await;
    });
    let local_hy2 = PreAccelRelay {
        protocol: "hysteria2".to_string(),
        server: "127.0.0.1".to_string(),
        port: udp_port,
        ..Default::default()
    };
    let udp_rtt = measure_relay_real_rtt_ms(&local_hy2)
        .await
        .expect("local udp/quic probe should succeed");
    assert!(udp_rtt >= 0.1, "measured UDP RTT must be >= 0.1ms, got {udp_rtt}");
    let _ = udp_task.await;
}

#[test]
fn select_stable_relay_rtt_ms_handles_median_two_sample_min_filtering_and_floor() {
    // 3 samples with cold first-packet spike -> median.
    assert_eq!(select_stable_relay_rtt_ms(&[134.4, 22.9, 42.6]), Some(42.6));
    // 4 samples -> sorted[len / 2].
    assert_eq!(
        select_stable_relay_rtt_ms(&[134.4, 22.9, 42.6, 36.7]),
        Some(42.6)
    );
    // 2 samples -> smaller sample discards single spike.
    assert_eq!(select_stable_relay_rtt_ms(&[127.0, 24.3]), Some(24.3));
    // 1 sample -> rounded to 0.1 ms.
    assert_eq!(select_stable_relay_rtt_ms(&[31.26]), Some(31.3));
    // Empty or all invalid values -> None.
    assert_eq!(select_stable_relay_rtt_ms(&[]), None);
    assert_eq!(
        select_stable_relay_rtt_ms(&[f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -3.5]),
        None
    );
    // Mixed invalid values filtered out cleanly before selection.
    assert_eq!(
        select_stable_relay_rtt_ms(&[f64::NAN, -1.0, 0.0, 127.0, 24.3, f64::INFINITY]),
        Some(24.3)
    );
    // Tiny sub-0.1ms positive values clamp up to 0.1ms floor.
    assert_eq!(select_stable_relay_rtt_ms(&[0.01, 0.02, 0.04]), Some(0.1));
    assert_eq!(select_stable_relay_rtt_ms(&[0.001]), Some(0.1));
}

#[test]
fn preserve_relay_speed_ref_on_edit_keeps_ref_only_when_endpoint_unchanged_and_metrics_present() {
    let prev = PreAccelRelay {
        id: "r-edit".to_string(),
        name: "CN-SH".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        last_up_mbps: Some(82.5),
        last_down_mbps: Some(168.0),
        last_speed_ref_node: Some("TW-Ref-01".to_string()),
        ..Default::default()
    };

    // Priority/toggle edit with unchanged endpoint preserves `last_speed_ref_node`.
    let mut edited = prev.clone();
    edited.priority = 1;
    edited.enabled = false;
    edited.last_speed_ref_node = None;
    preserve_relay_speed_ref_on_edit(&mut edited, Some(&prev));
    assert_eq!(edited.last_speed_ref_node.as_deref(), Some("TW-Ref-01"));

    // Endpoint change clears stale cached probe/speed metrics and ref node (even if caller cloned them).
    let mut changed_endpoint = prev.clone();
    changed_endpoint.server = "203.0.113.20".to_string();
    preserve_relay_speed_ref_on_edit(&mut changed_endpoint, Some(&prev));
    assert_eq!(changed_endpoint.last_probe_ms, None);
    assert_eq!(changed_endpoint.last_up_mbps, None);
    assert_eq!(changed_endpoint.last_down_mbps, None);
    assert_eq!(changed_endpoint.last_mbps, None);
    assert_eq!(changed_endpoint.last_speed_ref_node, None);

    // Cleared speed metrics clears stale ref node (even if caller passed old ref).
    let mut cleared_metrics = prev.clone();
    cleared_metrics.last_up_mbps = None;
    cleared_metrics.last_down_mbps = None;
    cleared_metrics.last_mbps = None;
    preserve_relay_speed_ref_on_edit(&mut cleared_metrics, Some(&prev));
    assert_eq!(cleared_metrics.last_speed_ref_node, None);

    // End-to-end SQLite persistence verification: changing endpoint or clearing metrics must NOT resurrect old ref.
    let db = Storage::open_in_memory().expect("open in-memory storage");
    db.upsert_preaccel_relay(&prev).unwrap();
    db.upsert_preaccel_relay(&edited).unwrap();
    assert_eq!(
        db.get_preaccel_relay("r-edit")
            .unwrap()
            .unwrap()
            .last_speed_ref_node
            .as_deref(),
        Some("TW-Ref-01")
    );
    db.upsert_preaccel_relay(&changed_endpoint).unwrap();
    let stored_changed = db.get_preaccel_relay("r-edit").unwrap().unwrap();
    assert_eq!(stored_changed.server, "203.0.113.20");
    assert_eq!(stored_changed.last_speed_ref_node, None);
    assert_eq!(stored_changed.last_up_mbps, None);
}

#[test]
fn runtime_info_preaccel_active_requires_running_core_or_global_engine() {
    let tmp = std::env::temp_dir().join(format!(
        "catcloud_preaccel_status_test_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let paths = AppPaths::from_data_dir(tmp.clone(), true).expect("resolve test paths");
    let storage = Storage::open_in_memory().expect("open in-memory storage");
    let job_guard = Arc::new(JobGuard::new().expect("job guard"));

    let mut cfg = AppConfig::default();
    cfg.preaccel.enabled = true;

    let state = AppState::new(paths, cfg, storage, job_guard);

    // 1. Core stopped & standalone global engine off -> must NOT falsely report preaccel_active.
    let dto_idle = build_runtime_info_dto(&state).expect("build idle runtime dto");
    assert!(!dto_idle.running);
    assert!(dto_idle.preaccel_enabled);
    assert!(!dto_idle.preaccel_active);
    assert!(!dto_idle.global_preaccel_active);
    assert_eq!(dto_idle.global_preaccel_mode, "off");
    assert_eq!(dto_idle.global_preaccel_socks_port, None);
    assert_eq!(dto_idle.global_preaccel_connections, 0);
    assert_eq!(dto_idle.status, "idle");
    assert_eq!(build_tray_visual_state(&state).health, TrayHealthState::Idle);

    // 2. Core running in idle/mixed-port-only mode (system_proxy=false, tun=false) ->
    //    proxy_active is false, so preaccel_active stays false and tray remains Idle.
    state.update_cached_runtime(CoreRuntimeStatus {
        running: true,
        ..Default::default()
    });
    let dto_idle_core = build_runtime_info_dto(&state).expect("build idle-core runtime dto");
    assert!(dto_idle_core.running);
    assert!(dto_idle_core.preaccel_enabled);
    assert!(!dto_idle_core.preaccel_active);
    assert_eq!(dto_idle_core.status, "idle");
    assert_eq!(build_tray_visual_state(&state).health, TrayHealthState::Idle);

    // 3a. Core running with system proxy enabled & preaccel.enabled == true,
    //     but NO enabled preaccel relays exist -> must NOT falsely report preaccel_active.
    if let Ok(mut guard) = state.config.write() {
        let mut next = (**guard).clone();
        next.system_proxy.enabled = true;
        *guard = Arc::new(next);
    }
    let dto_no_relay = build_runtime_info_dto(&state).expect("build no-relay runtime dto");
    assert!(dto_no_relay.running);
    assert!(dto_no_relay.preaccel_enabled);
    assert!(!dto_no_relay.preaccel_active);
    assert_eq!(dto_no_relay.status, "ok");
    assert_eq!(build_tray_visual_state(&state).health, TrayHealthState::Ok);

    // 3b. Once at least one enabled preaccel relay exists ->
    //     proxy_active is true, preaccel_active is true, status == "preaccel", tray == PreAccel.
    {
        let db = state.storage.lock().expect("lock storage");
        db.upsert_preaccel_relay(&PreAccelRelay {
            id: "relay-test-1".to_string(),
            name: "国内测试中转".to_string(),
            server: "203.0.113.10".to_string(),
            port: 443,
            protocol: "trojan".to_string(),
            password: "secret".to_string(),
            enabled: true,
            ..Default::default()
        })
        .expect("insert enabled preaccel relay");
    }
    let dto_running = build_runtime_info_dto(&state).expect("build running runtime dto");
    assert!(dto_running.running);
    assert!(dto_running.preaccel_enabled);
    assert!(dto_running.preaccel_active);
    assert_eq!(dto_running.status, "preaccel");
    assert_eq!(
        build_tray_visual_state(&state).health,
        TrayHealthState::PreAccel
    );

    // 4. Core running with system proxy enabled & preaccel.enabled == false -> status == "ok".
    if let Ok(mut guard) = state.config.write() {
        let mut next = (**guard).clone();
        next.preaccel.enabled = false;
        *guard = Arc::new(next);
    }
    let dto_ok = build_runtime_info_dto(&state).expect("build ok runtime dto");
    assert!(!dto_ok.preaccel_active);
    assert_eq!(dto_ok.status, "ok");
    assert_eq!(build_tray_visual_state(&state).health, TrayHealthState::Ok);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn relaunch_admin_args_supports_enable_global_preaccel_flag() {
    let raw = vec![
        std::ffi::OsString::from("--data-dir"),
        std::ffi::OsString::from("C:/CatCloud/data"),
    ];
    let args = collect_relaunch_admin_args_with_flags(&raw, None, false, true);
    assert!(args.iter().any(|a| a == "--restarting"));
    assert!(args.iter().any(|a| a == "--enable-global-preaccel"));
    assert!(!args.iter().any(|a| a == "--enable-tun"));
    assert!(args.iter().any(|a| a == "C:/CatCloud/data"));
}

#[test]
fn global_preaccel_settings_helpers_and_ui_dto_roundtrip() {
    assert_eq!(
        parse_global_preaccel_scope("proxy_apps_only").unwrap(),
        GlobalPreAccelScope::ProxyAppsOnly
    );
    assert_eq!(
        parse_global_preaccel_scope("all_non_443_tcp").unwrap(),
        GlobalPreAccelScope::AllNon443Tcp
    );
    assert_eq!(
        parse_global_preaccel_scope("ALL_NON_443_TCP").unwrap(),
        GlobalPreAccelScope::AllNon443Tcp
    );
    assert_eq!(
        parse_global_preaccel_scope("all_non443_tcp").unwrap(),
        GlobalPreAccelScope::AllNon443Tcp
    );
    assert_eq!(
        parse_global_preaccel_scope("ALL_NON443_TCP").unwrap(),
        GlobalPreAccelScope::AllNon443Tcp
    );
    assert!(parse_global_preaccel_scope("invalid_scope").is_err());

    let deduped = normalize_global_target_processes(vec![
        "  mihomo.exe ".to_string(),
        "".to_string(),
        "MIHOMO.EXE".to_string(),
        "scp.exe".to_string(),
    ]);
    assert_eq!(deduped, vec!["mihomo.exe".to_string(), "scp.exe".to_string()]);

    let mut cfg = AppConfig::default();
    cfg.preaccel.enabled = true;
    cfg.preaccel.campus_portal_guard = false;
    cfg.preaccel.global_bypass_enabled = true;
    cfg.preaccel.global_scope = GlobalPreAccelScope::AllNon443Tcp;
    cfg.preaccel.global_target_processes = vec!["xray.exe".to_string()];
    cfg.preaccel.windivert_dir = Some("C:/Custom/WinDivert".to_string());

    let dto = UiAppConfigDto::from(&cfg);
    assert_eq!(dto.preaccel.campus_portal_guard, Some(false));
    assert_eq!(dto.preaccel.global_bypass_enabled, Some(true));
    assert_eq!(
        dto.preaccel.global_scope,
        Some(GlobalPreAccelScope::AllNon443Tcp)
    );
    assert_eq!(
        dto.preaccel.global_target_processes,
        Some(vec!["xray.exe".to_string()])
    );
    assert_eq!(
        dto.preaccel.windivert_dir.as_deref(),
        Some("C:/Custom/WinDivert")
    );

    // Round-trip explicit `campus_portal_guard = Some(false)` onto a default config (which starts `true`).
    let mut roundtrip_cfg = AppConfig::default();
    assert!(roundtrip_cfg.preaccel.campus_portal_guard);
    apply_ui_dto(&mut roundtrip_cfg, &dto);
    assert!(!roundtrip_cfg.preaccel.campus_portal_guard);

    // Explicit empty `windivert_dir = Some("")` clears the configured path to `None`.
    let mut clear_dir_dto = dto.clone();
    clear_dir_dto.preaccel.windivert_dir = Some("".to_string());
    clear_dir_dto.preaccel.campus_portal_guard = Some(true);
    apply_ui_dto(&mut roundtrip_cfg, &clear_dir_dto);
    assert_eq!(roundtrip_cfg.preaccel.windivert_dir, None);
    assert!(roundtrip_cfg.preaccel.campus_portal_guard);

    // Legacy UI payload omitting the optional fields must preserve existing config values.
    let mut legacy_dto = dto;
    legacy_dto.preaccel.campus_portal_guard = None;
    legacy_dto.preaccel.global_bypass_enabled = None;
    legacy_dto.preaccel.global_scope = None;
    legacy_dto.preaccel.global_target_processes = None;
    legacy_dto.preaccel.windivert_dir = None;

    let mut target_cfg = cfg.clone();
    apply_ui_dto(&mut target_cfg, &legacy_dto);
    assert!(!target_cfg.preaccel.campus_portal_guard);
    assert!(target_cfg.preaccel.global_bypass_enabled);
    assert_eq!(
        target_cfg.preaccel.global_scope,
        GlobalPreAccelScope::AllNon443Tcp
    );
    assert_eq!(
        target_cfg.preaccel.global_target_processes,
        vec!["xray.exe".to_string()]
    );
    assert_eq!(
        target_cfg.preaccel.windivert_dir.as_deref(),
        Some("C:/Custom/WinDivert")
    );
}

#[test]
fn reconcile_saved_preaccel_switch_keeps_unified_master_switch_aligned() {
    let mut old = AppConfig::default();
    old.preaccel.enabled = false;
    old.preaccel.global_bypass_enabled = false;

    // Flipping `enabled` ON synchronizes `global_bypass_enabled`.
    let mut next = old.clone();
    next.preaccel.enabled = true;
    reconcile_saved_preaccel_switch(&old, &mut next);
    assert!(next.preaccel.enabled);
    assert!(next.preaccel.global_bypass_enabled);

    // Flipping legacy `global_bypass_enabled` ON while `enabled` unchanged also aligns both.
    let mut legacy_next = old.clone();
    legacy_next.preaccel.global_bypass_enabled = true;
    reconcile_saved_preaccel_switch(&old, &mut legacy_next);
    assert!(legacy_next.preaccel.enabled);
    assert!(legacy_next.preaccel.global_bypass_enabled);

    // Flipping `enabled` OFF from an active state clears both flags together.
    let mut active_old = AppConfig::default();
    active_old.preaccel.sync_unified_enabled(true);
    let mut turned_off = active_old.clone();
    turned_off.preaccel.enabled = false;
    reconcile_saved_preaccel_switch(&active_old, &mut turned_off);
    assert!(!turned_off.preaccel.enabled);
    assert!(!turned_off.preaccel.global_bypass_enabled);
}

#[test]
fn select_target_relays_ordered_preserves_request_order_and_deduplicates() {
    let make_relay = |id: &str, name: &str| PreAccelRelay {
        id: id.to_string(),
        name: name.to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        enabled: true,
        ..Default::default()
    };
    let all = vec![
        make_relay("r1", "Relay-1"),
        make_relay("r2", "Relay-2"),
        make_relay("r3", "Relay-3"),
    ];

    let ordered = select_target_relays_ordered(
        all.clone(),
        Some(vec![
            "r3".to_string(),
            " ".to_string(),
            "r1".to_string(),
            "r3".to_string(),
            "missing".to_string(),
        ]),
    );
    let ids: Vec<&str> = ordered.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, vec!["r3", "r1"]);

    let all_default = select_target_relays_ordered(all, None);
    assert_eq!(all_default.len(), 3);
}

#[test]
fn relay_speed_latency_split_never_pollutes_last_probe_ms_with_two_hop_latency() {
    // Case 1: direct RTT failed (None), prior direct RTT was 35ms, two-hop overseas latency was 258.4ms.
    let (db_update, display_direct, chain_ms) =
        split_relay_direct_and_chain_latency(None, Some(35.0), Some(258.4));
    assert_eq!(db_update, None, "must not overwrite DB last_probe_ms with overseas latency");
    assert_eq!(display_direct, Some(35.0), "must retain prior direct RTT");
    assert_eq!(chain_ms, Some(258), "two-hop latency goes to chain_latency_ms");

    // Case 2: direct RTT failed and no prior RTT -> stays None (never 251ms).
    let (db_update2, display_direct2, chain_ms2) =
        split_relay_direct_and_chain_latency(None, None, Some(251.2));
    assert_eq!(db_update2, None);
    assert_eq!(display_direct2, None);
    assert_eq!(chain_ms2, Some(251));

    // Case 3: direct RTT succeeded (34.66ms) -> updates DB & display direct RTT cleanly.
    let (db_update3, display_direct3, chain_ms3) =
        split_relay_direct_and_chain_latency(Some(34.66), Some(50.0), Some(220.6));
    assert_eq!(db_update3, Some(34.7));
    assert_eq!(display_direct3, Some(34.7));
    assert_eq!(chain_ms3, Some(221));

    let dto = PreAccelRelaySpeedResultDto {
        relay_id: "r-1".to_string(),
        relay_name: "Relay-SH".to_string(),
        ok: true,
        latency_ms: display_direct3,
        chain_latency_ms: chain_ms3,
        up_mbps: Some(88.5),
        down_mbps: Some(172.0),
        direct_up_mbps: Some(156.2),
        direct_down_mbps: Some(312.4),
        mode: "via_node".to_string(),
        reference_node_name: Some("TW 台北 01".to_string()),
        error: None,
        reference_suspect: false,
        reference_suspect_reason: None,
    };
    let serialized = serde_json::to_value(&dto).expect("serialize speed dto");
    assert_eq!(serialized["latency_ms"], 34.7);
    assert_eq!(serialized["chain_latency_ms"], 221);
}

#[test]
fn select_preaccel_relay_preserves_auto_failover_and_switches_lb_to_fallback() {
    let relay_a = PreAccelRelay {
        id: "r-ali".to_string(),
        name: "Aliyun-SH".to_string(),
        provider: "aliyun".to_string(),
        region: "CN-SH".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo-password-1".to_string(),
        skip_cert_verify: true,
        priority: 10,
        enabled: true,
        ..Default::default()
    };
    let relay_b = PreAccelRelay {
        id: "r-tx".to_string(),
        name: "Tencent-GZ".to_string(),
        provider: "tencent".to_string(),
        region: "CN-GZ".to_string(),
        server: "203.0.113.20".to_string(),
        port: 443,
        protocol: "trojan".to_string(),
        password: "demo-password-2".to_string(),
        skip_cert_verify: true,
        priority: 20,
        enabled: true,
        ..Default::default()
    };

    let mut cfg = AppConfig::default();
    cfg.preaccel.enabled = true;
    cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::LoadBalance;

    let switched_from_lb =
        apply_preaccel_relay_selection_to_config(&mut cfg, Some(&relay_b), None);
    assert!(switched_from_lb);
    assert_eq!(cfg.preaccel.dispatch_strategy, PreAccelDispatchStrategy::Fallback);
    assert_eq!(cfg.preaccel.active_relay_id.as_deref(), Some("r-tx"));
    assert!(cfg.preaccel.auto_failover);

    // Compiled plan must keep PREACCEL_FALLBACK_GROUP at index 0 of PREACCEL_SELECT_GROUP
    // and promote Tencent-GZ to index 0 of PREACCEL_FALLBACK_GROUP with Aliyun-SH + DIRECT backup.
    let plan = catcloud_core::preaccel::build_preaccel_compile_plan(
        &cfg.preaccel,
        &[relay_a.clone(), relay_b.clone()],
        &[],
    )
    .expect("compile fallback plan");
    let select_json =
        serde_json::to_value(&plan.proxy_groups[0]).expect("serialize select group");
    let select_proxies: Vec<&str> = select_json["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(
        select_proxies[0],
        catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME
    );
    let fb_json =
        serde_json::to_value(&plan.proxy_groups[1]).expect("serialize fallback group");
    let fb_proxies: Vec<&str> = fb_json["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(fb_proxies, vec!["Tencent-GZ", "Aliyun-SH", "DIRECT"]);

    // Switching back to Auto restores multi-cloud load-balance pool.
    let _ = apply_preaccel_relay_selection_to_config(
        &mut cfg,
        None,
        Some(PreAccelDispatchStrategy::Auto),
    );
    assert_eq!(cfg.preaccel.active_relay_id, None);
    assert_eq!(cfg.preaccel.dispatch_strategy, PreAccelDispatchStrategy::Auto);
    let lb_plan = catcloud_core::preaccel::build_preaccel_compile_plan(
        &cfg.preaccel,
        &[relay_a, relay_b],
        &[],
    )
    .expect("compile restored LB plan");
    assert!(lb_plan.lb_group_name.is_some());
}

#[test]
fn preaccel_active_relay_id_dto_roundtrip_and_auto_to_fallback_contract() {
    let relay_a = PreAccelRelay {
        id: "r-ali".to_string(),
        name: "Aliyun-SH".to_string(),
        provider: "aliyun".to_string(),
        region: "CN-SH".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo-password-1".to_string(),
        priority: 10,
        enabled: true,
        ..Default::default()
    };
    let relay_b = PreAccelRelay {
        id: "r-tx".to_string(),
        name: "Tencent-GZ".to_string(),
        provider: "tencent".to_string(),
        region: "CN-GZ".to_string(),
        server: "203.0.113.20".to_string(),
        port: 443,
        protocol: "trojan".to_string(),
        password: "demo-password-2".to_string(),
        priority: 20,
        enabled: true,
        ..Default::default()
    };

    // 1. Selecting a pinned relay under `Auto` MUST switch dispatch_strategy to `Fallback`.
    let mut cfg = AppConfig::default();
    cfg.preaccel.enabled = true;
    cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Auto;
    cfg.preaccel.active_relay_id = None;
    let switched = apply_preaccel_relay_selection_to_config(&mut cfg, Some(&relay_a), None);
    assert!(switched, "switching from Auto multi-cloud pool to pinned relay marks switched_from_lb");
    assert_eq!(cfg.preaccel.dispatch_strategy, PreAccelDispatchStrategy::Fallback);
    assert_eq!(cfg.preaccel.active_relay_id.as_deref(), Some("r-ali"));

    // 2. UiAppConfigDto::from exposes `active_relay_id` cleanly.
    let dto_pinned = UiAppConfigDto::from(&cfg);
    assert_eq!(dto_pinned.preaccel.active_relay_id.as_deref(), Some("r-ali"));
    assert_eq!(
        dto_pinned.preaccel.dispatch_strategy,
        Some(PreAccelDispatchStrategy::Fallback)
    );

    // 3. Even if legacy stored config has `Auto + Some(id)`, `apply_ui_dto(Auto, None)` clears
    //    `active_relay_id` so multi-cloud LB activates cleanly; a dangling `active_relay_id`
    //    that does not exist in `enabled_relays` also never blocks multi-cloud LB.
    let enabled_pool = vec![relay_a.clone(), relay_b.clone()];
    let mut legacy_auto_pinned = AppConfig::default();
    legacy_auto_pinned.preaccel.enabled = true;
    legacy_auto_pinned.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Auto;
    legacy_auto_pinned.preaccel.active_relay_id = Some("r-ali".to_string());

    assert!(
        !is_preaccel_pool_lb_effective(
            legacy_auto_pinned.preaccel.dispatch_strategy,
            legacy_auto_pinned.preaccel.active_relay_id.as_deref(),
            &enabled_pool,
            2
        ),
        "Auto + existing pinned active_relay_id must NOT report multi-cloud LB"
    );
    assert!(
        is_preaccel_pool_lb_effective(
            PreAccelDispatchStrategy::Auto,
            Some("r-deleted-dangling"),
            &enabled_pool,
            2
        ),
        "Auto + dangling active_relay_id MUST still activate multi-cloud LB"
    );

    let mut dto_restore_auto = UiAppConfigDto::from(&legacy_auto_pinned);
    dto_restore_auto.preaccel.dispatch_strategy = Some(PreAccelDispatchStrategy::Auto);
    dto_restore_auto.preaccel.active_relay_id = None;
    apply_ui_dto(&mut legacy_auto_pinned, &dto_restore_auto);
    assert_eq!(legacy_auto_pinned.preaccel.dispatch_strategy, PreAccelDispatchStrategy::Auto);
    assert_eq!(legacy_auto_pinned.preaccel.active_relay_id, None);
    assert!(is_preaccel_pool_lb_effective(
        legacy_auto_pinned.preaccel.dispatch_strategy,
        legacy_auto_pinned.preaccel.active_relay_id.as_deref(),
        &enabled_pool,
        2
    ));

    // Blank string `Some("  ")` under Auto also normalizes to `None`.
    legacy_auto_pinned.preaccel.active_relay_id = Some("r-ali".to_string());
    let mut dto_blank = UiAppConfigDto::from(&legacy_auto_pinned);
    dto_blank.preaccel.dispatch_strategy = Some(PreAccelDispatchStrategy::Auto);
    dto_blank.preaccel.active_relay_id = Some("   ".to_string());
    apply_ui_dto(&mut legacy_auto_pinned, &dto_blank);
    assert_eq!(legacy_auto_pinned.preaccel.active_relay_id, None);

    // 4. Fallback synchronizes `active_relay_id` (non-empty or None), while LoadBalance forces None.
    let mut dto_fb = UiAppConfigDto::from(&legacy_auto_pinned);
    dto_fb.preaccel.dispatch_strategy = Some(PreAccelDispatchStrategy::Fallback);
    dto_fb.preaccel.active_relay_id = Some(relay_b.id.clone());
    apply_ui_dto(&mut legacy_auto_pinned, &dto_fb);
    assert_eq!(legacy_auto_pinned.preaccel.dispatch_strategy, PreAccelDispatchStrategy::Fallback);
    assert_eq!(legacy_auto_pinned.preaccel.active_relay_id.as_deref(), Some("r-tx"));
    assert!(!is_preaccel_pool_lb_effective(
        legacy_auto_pinned.preaccel.dispatch_strategy,
        legacy_auto_pinned.preaccel.active_relay_id.as_deref(),
        &enabled_pool,
        2
    ));

    let mut dto_lb = UiAppConfigDto::from(&legacy_auto_pinned);
    dto_lb.preaccel.dispatch_strategy = Some(PreAccelDispatchStrategy::LoadBalance);
    dto_lb.preaccel.active_relay_id = Some("r-tx".to_string());
    apply_ui_dto(&mut legacy_auto_pinned, &dto_lb);
    assert_eq!(
        legacy_auto_pinned.preaccel.dispatch_strategy,
        PreAccelDispatchStrategy::LoadBalance
    );
    assert_eq!(legacy_auto_pinned.preaccel.active_relay_id, None);
    assert!(is_preaccel_pool_lb_effective(
        PreAccelDispatchStrategy::LoadBalance,
        Some("r-tx"),
        &enabled_pool,
        2
    ));
    assert!(!is_preaccel_pool_lb_effective(
        PreAccelDispatchStrategy::LoadBalance,
        None,
        &enabled_pool,
        1
    ));
}

#[test]
fn resolve_preaccel_effective_carrier_returns_off_in_direct_mode_including_eff_tun() {
    let mut st_susp = GlobalPreAccelStatus::default();
    st_susp.running = false;
    st_susp.mode = "suspended_for_tun".to_string();

    let st_off = GlobalPreAccelStatus::default();

    // Direct mode MUST return ("off", false) even when core is running with eff_tun=true
    // or global_status.mode == "suspended_for_tun".
    assert_eq!(
        resolve_preaccel_effective_carrier(true, true, true, true, true, true, &st_susp),
        ("off", false)
    );
    assert_eq!(
        resolve_preaccel_effective_carrier(true, true, true, true, true, true, &st_off),
        ("off", false)
    );
    assert_eq!(
        resolve_preaccel_effective_carrier(true, true, true, false, true, true, &st_off),
        ("off", false)
    );

    // Zero enabled relays also returns ("off", false) across both TUN and proxy-only modes.
    assert_eq!(
        resolve_preaccel_effective_carrier(true, false, true, true, true, false, &st_susp),
        ("off", false)
    );
    assert_eq!(
        resolve_preaccel_effective_carrier(true, false, true, false, true, false, &st_off),
        ("off", false)
    );

    // Regression: stale `suspended_for_tun` left on a stopped core (or non-TUN core) MUST NOT
    // report `main_core_tun_suspended_standalone` or `suspended_for_tun = true`.
    assert_eq!(
        resolve_preaccel_effective_carrier(true, true, false, false, false, false, &st_susp),
        ("off", false)
    );
    assert_eq!(
        resolve_preaccel_effective_carrier(true, true, true, false, true, false, &st_susp),
        ("main_core_proxy_only", false)
    );
}

#[test]
fn select_comparison_overseas_node_skips_ipv6_only_for_ipv4_relay_without_breaking_dual_stack() {
    let ipv6_only = ProxyNode {
        id: "n-v6-only".to_string(),
        name: "🇯🇵 东京 纯IPv6".to_string(),
        protocol: "vless".to_string(),
        server: "2001:db8:cafe::1".to_string(),
        port: 8443,
        is_443_native: false,
        enabled: true,
        ..Default::default()
    };
    let dual_stack_named_ipv6 = ProxyNode {
        id: "n-hk-dual".to_string(),
        name: "HK-01-IPv6".to_string(),
        protocol: "trojan".to_string(),
        server: "hk01.example.com".to_string(),
        port: 8443,
        is_443_native: false,
        enabled: true,
        ..Default::default()
    };
    let all_nodes = vec![ipv6_only.clone(), dual_stack_named_ipv6.clone()];

    // 1. Homepage node is IPv6-only and relay does NOT support IPv6 -> gracefully falls back
    //    to dual-stack `HK-01-IPv6` without misclassifying it as IPv6-only.
    let (picked_fallback, reason_fallback) = select_comparison_overseas_node(
        &[],
        &all_nodes,
        RouteTargetMode::Single,
        Some("n-v6-only"),
        None,
        None,
        false,
    )
    .expect("IPv6-only homepage node must fallback to dual-stack node");
    assert_eq!(picked_fallback.id, "n-hk-dual");
    assert!(reason_fallback
        .as_deref()
        .is_some_and(|r| r.contains("纯 IPv6") && r.contains("HK-01-IPv6")));

    // 2. Dual-stack node named `HK-01-IPv6` is NOT skipped when selected on homepage.
    let (picked_dual, reason_dual) = select_comparison_overseas_node(
        &[],
        &all_nodes,
        RouteTargetMode::Single,
        Some("n-hk-dual"),
        None,
        None,
        false,
    )
    .expect("dual-stack node named HK-01-IPv6 must remain usable");
    assert_eq!(picked_dual.id, "n-hk-dual");
    assert!(reason_dual.is_none());

    // 3. When relay supports IPv6, IPv6-only homepage node is kept without fallback.
    let (picked_v6_supported, reason_v6_supported) = select_comparison_overseas_node(
        &[],
        &all_nodes,
        RouteTargetMode::Single,
        Some("n-v6-only"),
        None,
        None,
        true,
    )
    .expect("IPv6-capable relay should allow IPv6-only homepage node");
    assert_eq!(picked_v6_supported.id, "n-v6-only");
    assert!(reason_v6_supported.is_none());

    // 4. Explicit `requested_node_id` honors user choice even for IPv6-only node.
    let (picked_explicit, reason_explicit) = select_comparison_overseas_node(
        &[],
        &all_nodes,
        RouteTargetMode::Single,
        Some("n-hk-dual"),
        None,
        Some("n-v6-only"),
        false,
    )
    .expect("explicit requested_node_id must be honored");
    assert_eq!(picked_explicit.id, "n-v6-only");
    assert!(reason_explicit.is_none());

    // 5. Only IPv6-only nodes available with IPv4-only relay returns descriptive error.
    let err = select_comparison_overseas_node(
        &[],
        &[ipv6_only],
        RouteTargetMode::Single,
        Some("n-v6-only"),
        None,
        None,
        false,
    )
    .expect_err("only IPv6-only node with IPv4 relay should error");
    assert!(err.contains("IPv6"));
}

#[test]
fn r23_p1_3_stopped_core_infer_effective_tun_mtu_matches_should_apply_preaccel_and_ipv6() {
    let mut cfg = AppConfig::default();
    cfg.tun.mtu = 1500;
    cfg.preaccel.enabled = true;
    cfg.preaccel.skip_443_native = true;

    let ipv4_relay = PreAccelRelay {
        id: "relay-v4".to_string(),
        name: "CN-V4".to_string(),
        server: "203.0.113.10".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo".to_string(),
        enabled: true,
        supports_ipv6: false,
        ..PreAccelRelay::default()
    };
    let ipv6_relay = PreAccelRelay {
        id: "relay-v6".to_string(),
        supports_ipv6: true,
        ..ipv4_relay.clone()
    };

    let hy2_node = ProxyNode {
        id: "n-hy2".to_string(),
        sub_id: "sub-1".to_string(),
        name: "HK-HY2".to_string(),
        protocol: "hysteria2".to_string(),
        server: "198.51.100.11".to_string(),
        port: 8443,
        enabled: true,
        ..ProxyNode::default()
    };
    let native_443_node = ProxyNode {
        id: "n-443".to_string(),
        sub_id: "sub-1".to_string(),
        name: "SG-443".to_string(),
        protocol: "vless".to_string(),
        server: "198.51.100.12".to_string(),
        port: 443,
        is_443_native: true,
        entry_is_cn: Some(true),
        entry_direct_verified: false,
        enabled: true,
        ..ProxyNode::default()
    };
    let override_off_node = ProxyNode {
        id: "n-off".to_string(),
        sub_id: "sub-1".to_string(),
        name: "JP-Off".to_string(),
        protocol: "ss".to_string(),
        server: "198.51.100.13".to_string(),
        port: 8388,
        preaccel_override: Some(false),
        enabled: true,
        ..ProxyNode::default()
    };
    let ipv6_only_node = ProxyNode {
        id: "n-v6".to_string(),
        sub_id: "sub-1".to_string(),
        name: "US-V6".to_string(),
        protocol: "vless".to_string(),
        server: "2001:db8::42".to_string(),
        port: 8443,
        enabled: true,
        ..ProxyNode::default()
    };
    let info_banner_node = ProxyNode {
        id: "n-info".to_string(),
        sub_id: "sub-1".to_string(),
        name: "剩余流量：100GB".to_string(),
        protocol: "ss".to_string(),
        server: "198.51.100.14".to_string(),
        port: 8388,
        enabled: true,
        ..ProxyNode::default()
    };

    // 1. All UDP-only / 443-native(skipped) / override-off / IPv6-only(without IPv6 relay) /
    //    info banner nodes -> NOT wrappable -> keep 1500.
    let unwrappable = vec![
        hy2_node.clone(),
        native_443_node.clone(),
        override_off_node.clone(),
        ipv6_only_node.clone(),
        info_banner_node,
    ];
    assert!(!has_preaccel_wrappable_nodes(
        &cfg,
        std::slice::from_ref(&ipv4_relay),
        &unwrappable
    ));
    assert_eq!(infer_effective_tun_mtu(&cfg, true, false), 1500);

    // 2. When relays support IPv6, IPv6-only node becomes wrappable -> clamp 1400.
    assert!(has_preaccel_wrappable_nodes(
        &cfg,
        std::slice::from_ref(&ipv6_relay),
        std::slice::from_ref(&ipv6_only_node)
    ));

    // 3. When mixed relays include one without IPv6, `relays_support_ipv6` is false -> 1500.
    assert!(!has_preaccel_wrappable_nodes(
        &cfg,
        &[ipv4_relay.clone(), ipv6_relay.clone()],
        std::slice::from_ref(&ipv6_only_node)
    ));

    // 4. Per-node `preaccel_override = Some(true)` overrides IPv6 exclusion -> wrappable.
    let mut forced_v6 = ipv6_only_node.clone();
    forced_v6.preaccel_override = Some(true);
    assert!(has_preaccel_wrappable_nodes(
        &cfg,
        std::slice::from_ref(&ipv4_relay),
        std::slice::from_ref(&forced_v6)
    ));

    // 5. Turning `skip_443_native` off wraps 443-native node -> clamp 1400.
    let mut cfg_no_skip_443 = cfg.clone();
    cfg_no_skip_443.preaccel.skip_443_native = false;
    assert!(has_preaccel_wrappable_nodes(
        &cfg_no_skip_443,
        std::slice::from_ref(&ipv4_relay),
        std::slice::from_ref(&native_443_node)
    ));

    // 6. End-to-end stopped-core `build_runtime_info_dto` reports 1500 instead of 1400 when
    //    all stored nodes are non-wrappable (HY2 + 443-native + IPv6-only over IPv4 relay).
    let tmp = std::env::temp_dir().join(format!(
        "catcloud_r23_stopped_mtu_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let paths = AppPaths::from_data_dir(tmp.clone(), false).expect("create temp AppPaths");
    let storage = Storage::open_in_memory().expect("open memory storage");
    storage
        .upsert_subscription(&SubscriptionRecord {
            id: "sub-1".to_string(),
            name: "Demo".to_string(),
            ..SubscriptionRecord::default()
        })
        .expect("upsert sub");
    storage.upsert_node(&hy2_node).expect("upsert hy2");
    storage.upsert_node(&native_443_node).expect("upsert 443");
    storage.upsert_node(&ipv6_only_node).expect("upsert v6");
    storage
        .upsert_preaccel_relay(&ipv4_relay)
        .expect("upsert ipv4 relay");
    let state = AppState::new(
        paths,
        cfg,
        storage,
        Arc::new(JobGuard::new().expect("create JobGuard")),
    );
    let dto_unwrappable = build_runtime_info_dto(&state).expect("runtime dto unwrappable");
    assert_eq!(dto_unwrappable.effective_tun_mtu, Some(1500));

    // Upgrading the relay to IPv6-capable flips stopped-core inferred MTU to 1400.
    {
        let db = state.storage.lock().expect("lock storage");
        db.upsert_preaccel_relay(&PreAccelRelay {
            id: "relay-v4".to_string(),
            supports_ipv6: true,
            ..ipv4_relay
        })
        .expect("update relay supports_ipv6");
    }
    let dto_wrappable = build_runtime_info_dto(&state).expect("runtime dto wrappable");
    assert_eq!(dto_wrappable.effective_tun_mtu, Some(1400));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn r23_p1_5_preaccel_config_diff_triggers_standalone_tunnel_sync_for_all_fields() {
    let base = AppConfig::default();

    // Unrelated non-preaccel config changes must NOT trigger standalone tunnel sync.
    let mut non_preaccel = base.clone();
    non_preaccel.mixed_port = base.mixed_port + 1;
    non_preaccel.personalization.language = "en".to_string();
    assert!(!should_sync_standalone_preaccel_on_config_change(
        &base,
        &non_preaccel
    ));

    // Previously missed 3 fields MUST trigger sync.
    let mut changed_interval = base.clone();
    changed_interval.preaccel.probe_interval_sec = base.preaccel.probe_interval_sec + 30;
    assert!(should_sync_standalone_preaccel_on_config_change(
        &base,
        &changed_interval
    ));

    let mut changed_failover = base.clone();
    changed_failover.preaccel.auto_failover = !base.preaccel.auto_failover;
    assert!(should_sync_standalone_preaccel_on_config_change(
        &base,
        &changed_failover
    ));

    let mut changed_fallback_probe = base.clone();
    changed_fallback_probe.preaccel.fallback_probe_url =
        "http://connect.rom.miui.com/generate_204?r23=1".to_string();
    assert!(should_sync_standalone_preaccel_on_config_change(
        &base,
        &changed_fallback_probe
    ));

    // Existing relay selection & WinDivert policy fields remain covered.
    let mut changed_strategy = base.clone();
    changed_strategy.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Fallback;
    assert!(should_sync_standalone_preaccel_on_config_change(
        &base,
        &changed_strategy
    ));

    let mut changed_lb = base.clone();
    changed_lb.preaccel.lb_strategy = PreAccelLbStrategy::RoundRobin;
    assert!(should_sync_standalone_preaccel_on_config_change(
        &base,
        &changed_lb
    ));

    let mut changed_scope = base.clone();
    changed_scope.preaccel.global_scope = GlobalPreAccelScope::AllNon443Tcp;
    assert!(should_sync_standalone_preaccel_on_config_change(
        &base,
        &changed_scope
    ));

    let mut changed_dir = base.clone();
    changed_dir.preaccel.windivert_dir = Some("C:\\CustomWinDivert".to_string());
    assert!(should_sync_standalone_preaccel_on_config_change(
        &base,
        &changed_dir
    ));
}

#[test]
fn stage23_bug5_and_hotswap_zero_relay_convergence_and_tray_label() {
    // 1. Tray mode label must explicitly report `no_relay` when enabled with 0 enabled relays.
    assert_eq!(
        resolve_tray_preaccel_mode_label(true, false, false, false, false, "idle").as_deref(),
        Some("no_relay")
    );
    assert_eq!(
        resolve_tray_preaccel_mode_label(true, false, true, false, false, "ready").as_deref(),
        Some("no_relay")
    );
    assert_eq!(
        resolve_tray_preaccel_mode_label(false, false, false, false, false, "idle"),
        None
    );
    assert_eq!(
        resolve_tray_preaccel_mode_label(true, true, false, false, false, "idle").as_deref(),
        Some("standby")
    );

    // 2. Relay mutation zero-relay convergence disables unified preaccel & clears dangling ID.
    let mut cfg = AppConfig::default();
    cfg.preaccel.sync_unified_enabled(true);
    cfg.preaccel.active_relay_id = Some("relay-deleted".to_string());
    let empty_relays: HashSet<String> = HashSet::new();
    let (changed, auto_disabled) =
        converge_preaccel_after_relay_mutation(&mut cfg, &empty_relays);
    assert!(changed);
    assert!(auto_disabled);
    assert!(!cfg.preaccel.enabled);
    assert!(!cfg.preaccel.global_bypass_enabled);
    assert_eq!(cfg.preaccel.active_relay_id, None);

    // 3. Disk hot-reload in-memory reconciliation also enforces 0-relay convergence.
    let mut disk_cfg = AppConfig::default();
    disk_cfg.preaccel.enabled = true;
    disk_cfg.preaccel.global_bypass_enabled = false;
    disk_cfg.preaccel.active_relay_id = Some("missing-id".to_string());
    assert!(reconcile_disk_hot_reload_config(&mut disk_cfg, &empty_relays));
    assert!(!disk_cfg.preaccel.enabled);
    assert!(!disk_cfg.preaccel.global_bypass_enabled);
    assert_eq!(disk_cfg.preaccel.active_relay_id, None);

    // 4. With an enabled relay present, disk hot-reload preserves unified preaccel enabled.
    let mut one_relay = HashSet::new();
    one_relay.insert("relay-ok".to_string());
    let mut active_cfg = AppConfig::default();
    active_cfg.preaccel.enabled = true;
    active_cfg.preaccel.global_bypass_enabled = false;
    active_cfg.preaccel.active_relay_id = Some("relay-ok".to_string());
    assert!(reconcile_disk_hot_reload_config(&mut active_cfg, &one_relay));
    assert!(!reconcile_disk_hot_reload_config(&mut active_cfg, &one_relay));
    assert!(active_cfg.preaccel.enabled);
    assert!(active_cfg.preaccel.global_bypass_enabled);
    assert_eq!(active_cfg.preaccel.active_relay_id.as_deref(), Some("relay-ok"));
}

#[test]
fn wallpaper_encoder_resizes_and_caches_local_png_to_data_url() {
    let tmp = std::env::temp_dir().join(format!(
        "catcloud_wp_test_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let cache = tmp.join("cache");
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let img_path = tmp.join("sample.png");
    let img = image::RgbImage::from_pixel(64, 48, image::Rgb([223, 183, 130]));
    img.save(&img_path).expect("save png");

    let url1 = encode_wallpaper_data_url_from_path(
        &img_path.display().to_string(),
        &cache,
    )
    .expect("encode first");
    assert!(url1.starts_with("data:image/jpeg;base64,"));
    let url2 = encode_wallpaper_data_url_from_path(
        &img_path.display().to_string(),
        &cache,
    )
    .expect("encode cached");
    assert_eq!(url1, url2);

    let remote = encode_wallpaper_data_url_from_path("https://example.invalid/bg.jpg", &cache)
        .expect("remote passthrough");
    assert_eq!(remote, "https://example.invalid/bg.jpg");

    assert!(
        encode_wallpaper_data_url_from_path("data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=", &cache)
            .is_err()
    );
    assert!(
        encode_wallpaper_data_url_from_path("data:image/png;base64,iVBORw0KGgo=", &cache)
            .is_ok()
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn stage21_5_save_extended_settings_rejects_invalid_or_oversized_inline_override_yaml() {
    let tmp = std::env::temp_dir().join(format!(
        "catcloud_s21_5_inline_guard_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let paths = AppPaths::from_data_dir(tmp.clone(), false).expect("create temp AppPaths");
    let storage = Storage::open_in_memory().expect("open memory storage");
    let initial = AppConfig::default();
    let state = AppState::new(
        paths.clone(),
        initial.clone(),
        storage,
        Arc::new(JobGuard::new().expect("create JobGuard")),
    );

    // 1. Broken YAML syntax must be rejected with clear Chinese error.
    let bad_syntax = serde_json::json!({
        "rules_override": {
            "inline_override_yaml": "rule-providers: [\n  unclosed"
        }
    });
    let err_syntax = prepare_extended_settings_next(&state, &initial, &bad_syntax)
        .expect_err("invalid YAML syntax must fail validation");
    assert!(err_syntax.contains("内联 YAML"));

    // 2. Non-mapping top-level YAML (sequence) must be rejected.
    let bad_root = serde_json::json!({
        "rules_override": {
            "inline_override_yaml": "- DOMAIN-SUFFIX,example.invalid,DIRECT\n"
        }
    });
    let err_root = prepare_extended_settings_next(&state, &initial, &bad_root)
        .expect_err("non-mapping top-level YAML must fail validation");
    assert!(err_root.contains("内联 YAML"));

    // 3. Payload larger than 1 MiB must be rejected before disk save.
    let oversized_yaml = format!("# {}\ndns:\n  ipv6: false\n", "a".repeat(1024 * 1024));
    let bad_size = serde_json::json!({
        "rules_override": {
            "inline_override_yaml": oversized_yaml
        }
    });
    let err_size = prepare_extended_settings_next(&state, &initial, &bad_size)
        .expect_err("oversized inline YAML (> 1 MiB) must fail validation");
    assert!(err_size.contains("1 MiB"));

    // Ensure nothing dirty was written to disk or in-memory config.
    assert!(!paths.config_path.exists());
    assert_eq!(state.snapshot_config().rules_override.inline_override_yaml, None);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn stage21_5_parse_bulk_rules_preview_ipc_wrapper_parses_and_skips_cleanly() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    rt.block_on(async {
        let raw = concat!(
            "# Sample Mihomo rules\n",
            "rules:\n",
            "  - 'DOMAIN-SUFFIX,example.com,DIRECT'\n",
            "  - RULE-SET,apple,DIRECT # inline comment\n",
            "  - DOMAIN-SUFFIX,example.com,DIRECT\n",
            "  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n",
            "  - INVALID-TYPE,foo,bar\n",
            "  - MATCH,DIRECT\n"
        );
        let parsed = parse_bulk_rules_preview(raw.to_string())
            .await
            .expect("bulk rules preview must succeed");
        assert_eq!(
            parsed.valid_rules,
            vec![
                "DOMAIN-SUFFIX,example.com,DIRECT".to_string(),
                "RULE-SET,apple,DIRECT".to_string(),
                "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string(),
                "MATCH,DIRECT".to_string(),
            ]
        );
        assert!(
            parsed
                .skipped_lines
                .iter()
                .any(|line| line.contains("INVALID-TYPE,foo,bar")),
            "invalid rule line should be recorded in skipped_lines: {:?}",
            parsed.skipped_lines
        );

        // Oversized (> 2 MiB) raw text must return friendly Chinese error.
        let huge = "DOMAIN,example.invalid,DIRECT\n".repeat(100_000);
        let err = parse_bulk_rules_preview(huge)
            .await
            .expect_err("oversized bulk rules payload should be rejected");
        assert!(err.contains("2 MiB"));
    });
}

#[test]
fn stage22_override_precheck_triggers_for_merge_patch_mode_even_without_inline_yaml() {
    let tmp = std::env::temp_dir().join(format!(
        "catcloud_s22_merge_patch_precheck_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let paths = AppPaths::from_data_dir(tmp.clone(), true).unwrap();
    let storage = Storage::open_in_memory().unwrap();
    let broken_patch = tmp.join("broken_patch.yaml");
    std::fs::write(
        &broken_patch,
        "rules:\n  - DOMAIN-SUFFIX,example.invalid,NonExistentTarget\n  - MATCH,DIRECT\n",
    )
    .unwrap();

    let old = AppConfig::default();
    let state = AppState::new(
        paths,
        old.clone(),
        storage,
        Arc::new(JobGuard::new().unwrap()),
    );

    let mut next = old.clone();
    next.rules_override.override_mode = OverrideMode::MergePatch;
    next.rules_override.override_merge_path = Some(broken_patch.display().to_string());
    next.rules_override.inline_override_yaml = None;

    assert!(should_validate_inline_override_yaml(&old, &next, false));
    let err = prepare_full_config_next(&state, &old, next)
        .expect_err("MergePatch mode with broken patch file must reject even without inline YAML");
    assert!(
        err.contains("NonExistentTarget"),
        "unexpected error: {err}"
    );

    let patch_json = serde_json::json!({
        "rules_override": {
            "override_mode": "merge_patch",
            "override_merge_path": broken_patch.display().to_string()
        }
    });
    let ext_err = prepare_extended_settings_next(&state, &old, &patch_json)
        .expect_err("prepare_extended_settings_next must also reject broken MergePatch");
    assert!(
        ext_err.contains("NonExistentTarget"),
        "unexpected extended settings error: {ext_err}"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn stage39_reorder_preaccel_relays_convergence_and_rollback_invariants() {
    use catcloud_core::preaccel::{PREACCEL_FALLBACK_GROUP, build_preaccel_compile_plan};

    let storage = Storage::open_in_memory().expect("open memory storage");
    let make_relay = |id: &str, name: &str, server: &str, priority: i32, enabled: bool| {
        PreAccelRelay {
            id: id.to_string(),
            name: name.to_string(),
            provider: "aliyun".to_string(),
            region: "CN".to_string(),
            server: server.to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "demo-password-39".to_string(),
            skip_cert_verify: true,
            priority,
            enabled,
            ..PreAccelRelay::default()
        }
    };

    let r_hz = make_relay("r-hz", "Ali-HZ-AnyTLS", "203.0.113.10", 1, true);
    let r_sh = make_relay("r-sh", "Ali-SH-AnyTLS", "198.51.100.20", 2, true);
    let r_gz = make_relay("r-gz", "TX-GZ-AnyTLS", "192.0.2.30", 3, true);
    let r_off = make_relay("r-off", "Disabled-Relay", "198.51.100.99", 4, false);

    storage.upsert_preaccel_relay(&r_hz).unwrap();
    storage.upsert_preaccel_relay(&r_sh).unwrap();
    storage.upsert_preaccel_relay(&r_gz).unwrap();
    storage.upsert_preaccel_relay(&r_off).unwrap();

    // Capture priority snapshot before reorder for rollback verification.
    let prev_priorities = storage.list_preaccel_relay_priorities().unwrap();
    assert_eq!(
        prev_priorities,
        vec![
            ("r-hz".to_string(), 1),
            ("r-sh".to_string(), 2),
            ("r-gz".to_string(), 3),
            ("r-off".to_string(), 4),
        ]
    );

    // 1. Reorder `[r-sh, r-hz, r-gz]` atomically; `Fallback` mode with stale `active_relay_id = r-hz`
    //    MUST converge `active_relay_id` to `Some("r-sh")` and place `Ali-SH-AnyTLS` first in compiled fallback.
    let reordered = storage
        .reorder_preaccel_relays_atomic(&[
            "r-sh".to_string(),
            "r-hz".to_string(),
            "r-gz".to_string(),
        ])
        .unwrap();
    let ordered_ids: Vec<&str> = reordered.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ordered_ids, vec!["r-sh", "r-hz", "r-gz", "r-off"]);
    assert_eq!(reordered[0].priority, 1);
    assert_eq!(reordered[1].priority, 2);
    assert_eq!(reordered[2].priority, 3);
    assert_eq!(reordered[3].priority, 4);

    let mut cfg_fb = AppConfig::default();
    cfg_fb.preaccel.enabled = true;
    cfg_fb.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Fallback;
    cfg_fb.preaccel.active_relay_id = Some("r-hz".to_string());
    assert!(converge_active_relay_after_reorder(&mut cfg_fb, &reordered));
    assert_eq!(cfg_fb.preaccel.active_relay_id.as_deref(), Some("r-sh"));

    let sample_node = ProxyNode {
        id: "n-1".to_string(),
        sub_id: "sub-1".to_string(),
        name: "TW-03".to_string(),
        protocol: "trojan".to_string(),
        server: "198.51.100.77".to_string(),
        port: 8443,
        enabled: true,
        ..ProxyNode::default()
    };
    let plan = build_preaccel_compile_plan(&cfg_fb.preaccel, &reordered, &[sample_node])
        .expect("compile plan after reorder");
    assert_eq!(plan.ordered_relay_ids.first().map(String::as_str), Some("r-sh"));
    let groups_json = serde_json::to_value(&plan.proxy_groups).expect("serialize proxy_groups");
    let fb_group = groups_json
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g.get("name").and_then(|v| v.as_str()) == Some(PREACCEL_FALLBACK_GROUP))
        .expect("fallback group exists");
    let first_fb_member = fb_group
        .get("proxies")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str());
    assert_eq!(
        first_fb_member,
        Some("Ali-SH-AnyTLS"),
        "compiled fallback group head must reflect reordered primary relay"
    );

    // 2. When the top-ordered relay is disabled, `Fallback` skips it and converges to the first
    //    ENABLED relay; when ALL relays are disabled, converges cleanly to `None`.
    let reordered_disabled_top = storage
        .reorder_preaccel_relays_atomic(&[
            "r-off".to_string(),
            "r-gz".to_string(),
            "r-sh".to_string(),
        ])
        .unwrap();
    let mut cfg_skip_disabled = AppConfig::default();
    cfg_skip_disabled.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Fallback;
    cfg_skip_disabled.preaccel.active_relay_id = Some("r-sh".to_string());
    assert!(converge_active_relay_after_reorder(
        &mut cfg_skip_disabled,
        &reordered_disabled_top
    ));
    assert_eq!(
        cfg_skip_disabled.preaccel.active_relay_id.as_deref(),
        Some("r-gz")
    );

    let all_disabled: Vec<PreAccelRelay> = reordered_disabled_top
        .iter()
        .cloned()
        .map(|mut r| {
            r.enabled = false;
            r
        })
        .collect();
    assert!(converge_active_relay_after_reorder(
        &mut cfg_skip_disabled,
        &all_disabled
    ));
    assert_eq!(cfg_skip_disabled.preaccel.active_relay_id, None);

    // 3. `LoadBalance` strategy always clears `active_relay_id` to `None`.
    let mut cfg_lb = AppConfig::default();
    cfg_lb.preaccel.dispatch_strategy = PreAccelDispatchStrategy::LoadBalance;
    cfg_lb.preaccel.active_relay_id = Some("r-hz".to_string());
    assert!(converge_active_relay_after_reorder(&mut cfg_lb, &reordered));
    assert_eq!(cfg_lb.preaccel.active_relay_id, None);

    // 4. `Auto` + `None` preserves `None` (does NOT break multi-cloud auto LB).
    let mut cfg_auto_none = AppConfig::default();
    cfg_auto_none.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Auto;
    cfg_auto_none.preaccel.active_relay_id = None;
    assert!(!converge_active_relay_after_reorder(
        &mut cfg_auto_none,
        &reordered
    ));
    assert_eq!(cfg_auto_none.preaccel.active_relay_id, None);

    // 5. `Auto` + `Some(old)` converges to the new first enabled relay ID.
    let mut cfg_auto_pinned = AppConfig::default();
    cfg_auto_pinned.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Auto;
    cfg_auto_pinned.preaccel.active_relay_id = Some("r-hz".to_string());
    assert!(converge_active_relay_after_reorder(
        &mut cfg_auto_pinned,
        &reordered
    ));
    assert_eq!(
        cfg_auto_pinned.preaccel.active_relay_id.as_deref(),
        Some("r-sh")
    );

    // 6. Simulated L2 reload rejection restores the exact pre-reorder DB priority snapshot.
    storage
        .restore_preaccel_relay_priorities_atomic(&prev_priorities)
        .unwrap();
    assert_eq!(
        storage.list_preaccel_relay_priorities().unwrap(),
        prev_priorities
    );
}

#[test]
fn stage39_manual_select_promotes_priority_while_failover_preserves_3_relay_rotation() {
    let storage = Storage::open_in_memory().expect("open memory storage");
    for (id, name, server, prio) in [
        ("r-a", "Relay-A", "203.0.113.1", 1),
        ("r-b", "Relay-B", "198.51.100.2", 2),
        ("r-c", "Relay-C", "192.0.2.3", 3),
    ] {
        storage
            .upsert_preaccel_relay(&PreAccelRelay {
                id: id.to_string(),
                name: name.to_string(),
                server: server.to_string(),
                port: 443,
                protocol: "anytls".to_string(),
                password: "demo-password-39".to_string(),
                skip_cert_verify: true,
                priority: prio,
                enabled: true,
                ..PreAccelRelay::default()
            })
            .unwrap();
    }

    let initial_priorities = storage.list_preaccel_relay_priorities().unwrap();

    // 1. Manual select (`promote_priority = true`) promotes target to `priority = 1` and updates config.
    let promoted = storage.promote_preaccel_relay_to_top_atomic("r-c").unwrap();
    assert_eq!(promoted[0].id, "r-c");
    assert_eq!(promoted[0].priority, 1);
    assert_eq!(promoted[1].id, "r-a");
    assert_eq!(promoted[1].priority, 2);
    assert_eq!(promoted[2].id, "r-b");
    assert_eq!(promoted[2].priority, 3);

    // Rollback on L2 rejection restores original priorities cleanly.
    storage
        .restore_preaccel_relay_priorities_atomic(&initial_priorities)
        .unwrap();
    assert_eq!(
        storage.list_preaccel_relay_priorities().unwrap(),
        initial_priorities
    );

    // 2. Failover rotation (`promote_priority = false`) cycles through all 3 relays cleanly
    //    (`r-a -> r-b -> r-c -> r-a`) WITHOUT mutating DB priorities or oscillating `r-a <-> r-b`.
    let mut cfg = AppConfig::default();
    cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Fallback;
    cfg.preaccel.active_relay_id = Some("r-a".to_string());

    let mut visited: Vec<String> = Vec::new();
    for _ in 0..4 {
        let relays = storage.list_preaccel_relays(true).unwrap();
        let cur_idx = cfg
            .preaccel
            .active_relay_id
            .as_deref()
            .and_then(|id| relays.iter().position(|r| r.id == id))
            .unwrap_or(relays.len() - 1);
        let next = &relays[(cur_idx + 1) % relays.len()];
        // `promote_priority == false`: update config selection only, never mutate DB priority.
        apply_preaccel_relay_selection_to_config(&mut cfg, Some(next), None);
        visited.push(next.id.clone());
    }
    assert_eq!(visited, vec!["r-b", "r-c", "r-a", "r-b"]);
    assert_eq!(
        storage.list_preaccel_relay_priorities().unwrap(),
        initial_priorities,
        "failover rotation must never pollute user DB relay priorities"
    );
}

#[test]
fn stage39_affinity_control_group_filter_and_wrappable_mtu_override() {
    use catcloud_core::preaccel::PREACCEL_AFFINITY_GROUP_PREFIX;

    let affinity_group_name = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}移动云443");
    assert!(is_preaccel_control_proxy_name(&affinity_group_name));
    assert!(is_preaccel_control_proxy_name("DIRECT"));
    assert!(!is_preaccel_control_proxy_name("CMCC-443"));

    let mut cfg = AppConfig::default();
    cfg.tun.mtu = 1500;
    cfg.preaccel.enabled = true;
    cfg.preaccel.skip_443_native = true;

    let relay_ali = PreAccelRelay {
        id: "r-ali".to_string(),
        name: "Ali-SH".to_string(),
        server: "203.0.113.10".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo".to_string(),
        enabled: true,
        supports_ipv6: false,
        ..PreAccelRelay::default()
    };
    let relay_cmcc = PreAccelRelay {
        id: "r-cmcc".to_string(),
        name: "CMCC-443".to_string(),
        server: "198.51.100.88".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo".to_string(),
        enabled: true,
        supports_ipv6: false,
        ..PreAccelRelay::default()
    };

    // Node marked `entry_is_cn = 2` (`entry_direct_verified = true`) with NO affinity -> NOT wrapped -> MTU 1500.
    let direct_only_node = ProxyNode {
        id: "n-tag".to_string(),
        sub_id: "sub-1".to_string(),
        name: "TAG-JP-01".to_string(),
        protocol: "ss".to_string(),
        server: "198.51.100.171".to_string(),
        port: 20443,
        entry_is_cn: Some(true),
        entry_direct_verified: true,
        enabled: true,
        ..ProxyNode::default()
    };
    let direct_only_summary = NodeSummary {
        id: direct_only_node.id.clone(),
        sub_id: direct_only_node.sub_id.clone(),
        name: direct_only_node.name.clone(),
        protocol: direct_only_node.protocol.clone(),
        server: direct_only_node.server.clone(),
        port: direct_only_node.port,
        entry_is_cn: Some(true),
        entry_direct_verified: true,
        enabled: true,
        ..NodeSummary::default()
    };
    let relays_both_enabled = vec![relay_ali.clone(), relay_cmcc.clone()];
    assert!(!has_preaccel_wrappable_nodes(
        &cfg,
        &relays_both_enabled,
        std::slice::from_ref(&direct_only_node)
    ));
    assert!(!has_preaccel_wrappable_node_summaries(
        &cfg,
        &relays_both_enabled,
        std::slice::from_ref(&direct_only_summary)
    ));
    assert_eq!(infer_effective_tun_mtu(&cfg, true, false), 1500);

    // Same `entry_direct_verified = true` node WITH enabled affinity relay `r-cmcc` -> wrapped -> MTU 1400!
    let mut affinity_node = direct_only_node.clone();
    affinity_node.affinity_relay_ids = vec!["r-cmcc".to_string()];
    let mut affinity_summary = direct_only_summary.clone();
    affinity_summary.affinity_relay_ids = vec!["r-cmcc".to_string()];
    assert!(has_preaccel_wrappable_nodes(
        &cfg,
        &relays_both_enabled,
        std::slice::from_ref(&affinity_node)
    ));
    assert!(has_preaccel_wrappable_node_summaries(
        &cfg,
        &relays_both_enabled,
        std::slice::from_ref(&affinity_summary)
    ));
    assert_eq!(infer_effective_tun_mtu(&cfg, true, true), 1400);

    // Disabling `r-cmcc` safely falls back to direct (`entry_direct_verified = true` preserved) -> MTU 1500.
    let mut relay_cmcc_disabled = relay_cmcc.clone();
    relay_cmcc_disabled.enabled = false;
    let relays_cmcc_off = vec![relay_ali.clone(), relay_cmcc_disabled];
    assert!(!has_preaccel_wrappable_nodes(
        &cfg,
        &relays_cmcc_off,
        std::slice::from_ref(&affinity_node)
    ));
    assert!(!has_preaccel_wrappable_node_summaries(
        &cfg,
        &relays_cmcc_off,
        std::slice::from_ref(&affinity_summary)
    ));

    // IPv6-only node with IPv4-only affinity relay stays unwrapped; IPv6-capable affinity relay wraps it.
    let mut ipv6_aff_summary = NodeSummary {
        id: "n-v6-aff".to_string(),
        sub_id: "sub-1".to_string(),
        name: "US-V6".to_string(),
        protocol: "vless".to_string(),
        server: "2001:db8::99".to_string(),
        port: 8443,
        entry_is_cn: Some(true),
        entry_direct_verified: true,
        affinity_relay_ids: vec!["r-cmcc".to_string()],
        enabled: true,
        ..NodeSummary::default()
    };
    assert!(!has_preaccel_wrappable_node_summaries(
        &cfg,
        &relays_both_enabled,
        std::slice::from_ref(&ipv6_aff_summary)
    ));
    let mut relay_cmcc_v6 = relay_cmcc.clone();
    relay_cmcc_v6.supports_ipv6 = true;
    let relays_mixed_v6 = vec![relay_ali, relay_cmcc_v6];
    assert!(has_preaccel_wrappable_node_summaries(
        &cfg,
        &relays_mixed_v6,
        std::slice::from_ref(&ipv6_aff_summary)
    ));
    // Explicit override = Some(false) always suppresses wrapping even with enabled affinity.
    ipv6_aff_summary.preaccel_override = Some(false);
    assert!(!has_preaccel_wrappable_node_summaries(
        &cfg,
        &relays_mixed_v6,
        std::slice::from_ref(&ipv6_aff_summary)
    ));
}

#[test]
fn stage39_backup_restore_and_rollback_preserves_host_affinities() {
    use catcloud_core::models::HostRelayAffinity;

    let tmp = std::env::temp_dir().join(format!(
        "catcloud_s39_backup_affinity_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let paths = AppPaths::from_data_dir(tmp.clone(), true).unwrap();
    let mut storage = Storage::open(&paths.db_path).unwrap();
    storage.seed_builtin_probes().unwrap();

    let relay_orig = PreAccelRelay {
        id: "r-orig".to_string(),
        name: "Orig-Relay".to_string(),
        provider: "aliyun".to_string(),
        region: "CN-SH".to_string(),
        server: "198.51.100.11".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo-orig-password".to_string(),
        skip_cert_verify: true,
        enabled: true,
        ..Default::default()
    };
    storage.upsert_preaccel_relay(&relay_orig).unwrap();
    storage
        .upsert_host_relay_affinity(
            "198.51.100.171",
            &["r-orig".to_string()],
            &["198.51.100.11".to_string()],
        )
        .unwrap();

    let snap_before = storage.capture_backup_db_snapshot().unwrap();
    let orig_cfg = AppConfig::default();
    config::save(&paths, &orig_cfg).unwrap();
    let state = AppState::new(
        paths.clone(),
        orig_cfg,
        storage,
        Arc::new(JobGuard::new().unwrap()),
    );

    let added_relay = PreAccelRelay {
        id: "r-cmcc".to_string(),
        name: "CMCC-Relay".to_string(),
        provider: "cmcc".to_string(),
        region: "CN-JS".to_string(),
        server: "203.0.113.88".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo-cmcc-password".to_string(),
        skip_cert_verify: true,
        enabled: true,
        ..Default::default()
    };
    let incoming_affinity = HostRelayAffinity {
        host_key: "198.51.100.171".to_string(),
        relay_ids: vec!["r-cmcc".to_string(), "r-dangling-missing".to_string()],
        tested_relay_hosts: Vec::new(),
        updated_at: "2026-12-07T02:00:00Z".to_string(),
    };
    let bundle = serde_json::json!({
        "preaccel_relays": [added_relay],
        "host_affinities": [incoming_affinity]
    })
    .to_string();

    let applied = prepare_and_apply_backup_bundle_core(&state, &bundle)
        .expect("backup bundle with host_affinities must apply cleanly");
    assert_eq!(applied.restored_affinities, 1);
    {
        let db = state.storage.lock().unwrap();
        let restored = db
            .get_host_relay_affinity("198.51.100.171")
            .unwrap()
            .expect("restored affinity exists");
        assert_eq!(
            restored.relay_ids,
            vec!["r-cmcc".to_string()],
            "dangling relay ID must be stripped during restore"
        );
        assert_eq!(
            restored.tested_relay_hosts,
            vec!["198.51.100.11".to_string()],
            "sanitized empty tested_relay_hosts must preserve existing local tested host history"
        );
    }

    let rejected = ReloadOutcome {
        applied: false,
        level: ReloadLevel::L2HotReload,
        skipped_unchanged: false,
        rejected: true,
        config_hash: None,
        replayed_groups: 0,
        shifted_ports: Vec::new(),
        warnings: Vec::new(),
        error: Some("simulated reload rejection".to_string()),
        applied_at: "2026-12-07T02:05:00Z".to_string(),
    };
    finalize_backup_restore_reload_outcome(&state, &applied, Some(&rejected))
        .expect_err("rejected reload must roll back host_affinities atomically");

    let snap_after = state
        .storage
        .lock()
        .unwrap()
        .capture_backup_db_snapshot()
        .unwrap();
    assert_eq!(
        snap_after, snap_before,
        "rollback must restore host_affinities and all backup tables byte-for-byte"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn stage39_zombie_selector_protects_healthy_affinity_and_healthy_reorder_skips_drain() {
    use catcloud_core::core_adapter::ActiveConnection;
    use catcloud_core::preaccel::{
        PREACCEL_AFFINITY_GROUP_PREFIX, PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP,
    };

    let mk_conn = |id: &str, conn_type: &str, chains: &[&str]| ActiveConnection {
        id: id.to_string(),
        conn_type: conn_type.to_string(),
        chains: chains.iter().map(|s| (*s).to_string()).collect(),
        ..Default::default()
    };
    let mk_relay = |id: &str, name: &str, server: &str, priority: i32| PreAccelRelay {
        id: id.to_string(),
        name: name.to_string(),
        provider: "aliyun".to_string(),
        region: "CN".to_string(),
        server: server.to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "demo-password-39".to_string(),
        skip_cert_verify: true,
        priority,
        enabled: true,
        last_probe_ms: Some(20.0),
        last_up_mbps: Some(40.0),
        last_down_mbps: Some(70.0),
        ..PreAccelRelay::default()
    };

    let aff_group_cmcc = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}CMCC-443");
    let aff_group_hz = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Ali-HZ-AnyTLS");

    let conns = vec![
        mk_conn(
            "c-global-hz",
            "TUN",
            &[
                "Ali-HZ-AnyTLS",
                PREACCEL_FALLBACK_GROUP,
                PREACCEL_SELECT_GROUP,
                "JP-01",
                "AI",
            ],
        ),
        mk_conn(
            "c-inner-hz",
            "Inner",
            &[
                "Ali-HZ-AnyTLS",
                PREACCEL_FALLBACK_GROUP,
                PREACCEL_SELECT_GROUP,
            ],
        ),
        mk_conn(
            "c-affinity-cmcc-healthy",
            "TUN",
            &["CMCC-443", aff_group_cmcc.as_str(), "TAG-JP-01", "AI"],
        ),
        mk_conn(
            "c-affinity-hz-faulty",
            "TUN",
            &["Ali-HZ-AnyTLS", aff_group_hz.as_str(), "TAG-US-01", "AI"],
        ),
        mk_conn(
            "c-global-sh-keep",
            "TUN",
            &[
                "Ali-SH-AnyTLS",
                PREACCEL_FALLBACK_GROUP,
                PREACCEL_SELECT_GROUP,
                "JP-02",
                "AI",
            ],
        ),
        mk_conn("c-direct", "TUN", &["DIRECT"]),
    ];

    // 1. Healthy affinity relay (`CMCC-443`) MUST be protected even if erroneously included in
    //    `faulty_relay_names`, while faulty affinity relay (`Ali-HZ-AnyTLS`) is still drained.
    let mut healthy_affinity_relays = HashSet::new();
    healthy_affinity_relays.insert("CMCC-443".to_string());
    let selected = select_zombie_connection_ids_for_faulty_relays(
        &conns,
        &["Ali-HZ-AnyTLS".to_string(), "CMCC-443".to_string()],
        Some("Ali-SH-AnyTLS"),
        &healthy_affinity_relays,
    );
    assert_eq!(
        selected,
        vec![
            "c-global-hz".to_string(),
            "c-inner-hz".to_string(),
            "c-affinity-hz-faulty".to_string(),
        ],
        "healthy per-host affinity connections must never be severed during global relay drain"
    );

    // 2. `collect_healthy_affinity_relay_names_for_ctrl` includes healthy affinity relays and
    //    excludes DB-degraded or live-faulty affinity relays.
    let r_hz = mk_relay("r-hz", "Ali-HZ-AnyTLS", "203.0.113.10", 1);
    let r_sh = mk_relay("r-sh", "Ali-SH-AnyTLS", "198.51.100.20", 2);
    let r_cmcc = mk_relay("r-cmcc", "CMCC-443", "192.0.2.88", 3);
    let mut r_bad = mk_relay("r-bad", "Bad-Relay", "198.51.100.99", 4);
    r_bad.last_up_mbps = Some(catcloud_core::storage::RELAY_FAILED_SPEED_SENTINEL_MBPS);
    r_bad.last_down_mbps = Some(catcloud_core::storage::RELAY_FAILED_SPEED_SENTINEL_MBPS);

    let pool = vec![r_hz.clone(), r_sh.clone(), r_cmcc.clone(), r_bad.clone()];
    let aff_ids: HashSet<String> = ["r-hz", "r-cmcc", "r-bad"]
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let live_faulty: HashSet<String> = ["Ali-HZ-AnyTLS".to_string()].into_iter().collect();
    let healthy_aff = collect_healthy_affinity_relay_names_for_ctrl(&pool, &aff_ids, &live_faulty);
    assert_eq!(
        healthy_aff,
        ["CMCC-443".to_string()].into_iter().collect::<HashSet<_>>()
    );

    // 3. Reordering healthy relays MUST NOT treat the departed healthy primary as faulty
    //    or sever healthy long-lived connections.
    let healthy_pool = vec![r_hz.clone(), r_sh.clone(), r_cmcc];
    let no_live_faults = HashSet::new();
    let healthy_reorder_drain = collect_degraded_departed_relays_for_reorder(
        &healthy_pool,
        Some("r-hz"),
        &["Ali-HZ-AnyTLS".to_string()],
        Some("r-sh"),
        &no_live_faults,
    );
    assert!(
        healthy_reorder_drain.is_empty(),
        "reordering healthy relays must never sever healthy long-lived connections"
    );

    // 4. Reordering away from a DB-degraded or live-faulty primary DOES return that faulty relay.
    let mut hz_degraded = r_hz.clone();
    hz_degraded.last_up_mbps = Some(catcloud_core::storage::RELAY_FAILED_SPEED_SENTINEL_MBPS);
    hz_degraded.last_down_mbps = Some(catcloud_core::storage::RELAY_FAILED_SPEED_SENTINEL_MBPS);
    let degraded_pool = vec![hz_degraded, r_sh];
    assert_eq!(
        collect_degraded_departed_relays_for_reorder(
            &degraded_pool,
            Some("r-hz"),
            &["Ali-HZ-AnyTLS".to_string()],
            Some("r-sh"),
            &no_live_faults,
        ),
        vec!["Ali-HZ-AnyTLS".to_string()]
    );
    assert_eq!(
        collect_degraded_departed_relays_for_reorder(
            &healthy_pool,
            Some("r-hz"),
            &["Ali-HZ-AnyTLS".to_string()],
            Some("r-sh"),
            &live_faulty,
        ),
        vec!["Ali-HZ-AnyTLS".to_string()]
    );
}

#[test]
fn stage39_probe_affinity_merge_force_semantics_and_ipv6_domain_guard() {
    use catcloud_core::models::HostRelayAffinity;

    // 1. Merging affinity updates preserves still-existing disabled / 5th+ relays and unions
    //    `tested_relay_hosts`, while dropping truly deleted orphan relay IDs.
    let db = Storage::open_in_memory().expect("open memory storage");
    db.upsert_host_relay_affinity(
        "198.51.100.171",
        &[
            "r-disabled".to_string(),
            "r-fifth".to_string(),
            "r-deleted".to_string(),
        ],
        &["203.0.113.10".to_string()],
    )
    .unwrap();
    let all_known: HashSet<String> = ["r-disabled", "r-fifth", "r-new"]
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let merged = merge_and_upsert_host_relay_affinity(
        &db,
        "198.51.100.171",
        &["r-new".to_string()],
        &["192.0.2.88".to_string()],
        &all_known,
    )
    .expect("merge and upsert affinity");
    assert_eq!(
        merged.relay_ids,
        vec![
            "r-disabled".to_string(),
            "r-fifth".to_string(),
            "r-new".to_string(),
        ]
    );
    assert_eq!(
        merged.tested_relay_hosts,
        vec!["203.0.113.10".to_string(), "192.0.2.88".to_string()]
    );

    // 2. `force == true` skips hosts that already have an active enabled affinity relay
    //    (matching CLI `probe-affinity --force`), targeting only hosts without active affinity.
    let relay_active = PreAccelRelay {
        id: "r-new".to_string(),
        name: "CMCC-443".to_string(),
        server: "192.0.2.88".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        enabled: true,
        ..PreAccelRelay::default()
    };
    let mut affinities = HashMap::new();
    affinities.insert(
        "198.51.100.171".to_string(),
        HostRelayAffinity {
            host_key: "198.51.100.171".to_string(),
            relay_ids: vec!["r-new".to_string()],
            tested_relay_hosts: vec!["192.0.2.88".to_string()],
            updated_at: String::new(),
        },
    );
    affinities.insert(
        "198.51.100.172".to_string(),
        HostRelayAffinity {
            host_key: "198.51.100.172".to_string(),
            relay_ids: vec!["r-disabled".to_string()],
            tested_relay_hosts: vec!["192.0.2.88".to_string()],
            updated_at: String::new(),
        },
    );
    let direct_hosts = vec!["198.51.100.171".to_string(), "198.51.100.172".to_string()];
    let forced_targets = select_direct_hosts_for_affinity_reprobe(
        &direct_hosts,
        &affinities,
        std::slice::from_ref(&relay_active),
        true,
    );
    assert_eq!(forced_targets, vec!["198.51.100.172".to_string()]);

    // 3. Domain-based / ip-version / name-marked IPv6-only nodes are excluded from auto-direct
    //    retry while dual-stack nodes remain eligible.
    let domain_v6 = ProxyNode {
        id: "n-v6-domain".to_string(),
        name: "JP-01".to_string(),
        protocol: "vless".to_string(),
        server: "v6.jp.example.com".to_string(),
        port: 8443,
        preaccel_eligible: true,
        ..ProxyNode::default()
    };
    assert!(!is_node_eligible_for_auto_direct_retry(&domain_v6, true));

    let ip_ver_v6 = ProxyNode {
        id: "n-v6-raw".to_string(),
        name: "US-01".to_string(),
        protocol: "vless".to_string(),
        server: "us01.example.com".to_string(),
        port: 8443,
        raw_config: serde_json::json!({ "ip-version": "ipv6" }),
        preaccel_eligible: true,
        ..ProxyNode::default()
    };
    assert!(!is_node_eligible_for_auto_direct_retry(&ip_ver_v6, true));

    let dual_stack = ProxyNode {
        id: "n-hk-dual".to_string(),
        name: "HK-01-IPv6".to_string(),
        protocol: "trojan".to_string(),
        server: "hk01.example.com".to_string(),
        port: 8443,
        preaccel_eligible: true,
        ..ProxyNode::default()
    };
    assert!(is_node_eligible_for_auto_direct_retry(&dual_stack, true));
}

#[test]
fn force_unlock_gate_and_partial_affinity_merge_enforce_multi_cloud_and_443_rules() {
    use crate::commands::probes::{
        can_unlock_host_to_global_pool, inspect_host_443_and_overseas_flags,
        merge_partial_unlock_affinity_for_persist,
    };

    // 1. Multi-physical-host pool (>= 2): MUST have ALL enabled physical hosts healthy AND passed.
    assert!(can_unlock_host_to_global_pool(2, 2, 2, true, false));
    assert!(!can_unlock_host_to_global_pool(2, 1, 1, false, true)); // degraded physical host blocks unlock
    assert!(!can_unlock_host_to_global_pool(2, 2, 1, false, true)); // partial pass blocks unlock
    assert!(!can_unlock_host_to_global_pool(3, 3, 2, false, true));
    assert!(!can_unlock_host_to_global_pool(0, 0, 0, false, true));

    // 2. Single-physical-host pool (== 1): unlocks ONLY non-native-443 OR explicitly confirmed overseas.
    assert!(can_unlock_host_to_global_pool(1, 1, 1, false, false)); // high-port non-443
    assert!(can_unlock_host_to_global_pool(1, 1, 1, true, true)); // native :443 confirmed overseas
    assert!(!can_unlock_host_to_global_pool(1, 1, 1, true, false)); // native :443 unconfirmed/direct

    // 3. `inspect_host_443_and_overseas_flags` accurately detects native :443 and overseas flags.
    let mut n_443_direct = ProxyNode {
        id: "n-443-d".into(),
        server: "edge-a.example.test".into(),
        port: 443,
        is_443_native: true,
        entry_direct_verified: true,
        entry_is_cn: Some(true),
        enabled: true,
        ..ProxyNode::default()
    };
    let n_443_os = ProxyNode {
        id: "n-443-os".into(),
        server: "edge-b.example.test".into(),
        port: 443,
        is_443_native: true,
        entry_direct_verified: false,
        entry_is_cn: Some(false),
        enabled: true,
        ..ProxyNode::default()
    };
    let n_8443 = ProxyNode {
        id: "n-8443".into(),
        server: "edge-c.example.test".into(),
        port: 8443,
        is_443_native: false,
        entry_direct_verified: true,
        entry_is_cn: Some(true),
        enabled: true,
        ..ProxyNode::default()
    };
    let nodes = vec![n_443_direct.clone(), n_443_os, n_8443];
    assert_eq!(
        inspect_host_443_and_overseas_flags(&nodes, "edge-a.example.test"),
        (true, false)
    );
    assert_eq!(
        inspect_host_443_and_overseas_flags(&nodes, "edge-b.example.test"),
        (true, true)
    );
    assert_eq!(
        inspect_host_443_and_overseas_flags(&nodes, "edge-c.example.test"),
        (false, false)
    );
    n_443_direct.enabled = false;
    assert_eq!(
        inspect_host_443_and_overseas_flags(&[n_443_direct], "edge-a.example.test"),
        (false, false)
    );

    // 4. Partial pass merge drops failed enabled relays on tested hosts, keeps disabled/untested
    //    relays, and appends newly passing relay IDs + tested physical hosts.
    let existing = catcloud_core::models::HostRelayAffinity {
        host_key: "edge-a.example.test".into(),
        relay_ids: vec![
            "r-failed".into(),
            "r-disabled".into(),
            "r-stale-deleted".into(),
        ],
        tested_relay_hosts: vec!["192.0.2.1".into()],
        updated_at: String::new(),
    };
    let tested_hosts: HashSet<String> = ["192.0.2.1".into(), "192.0.2.2".into()].into_iter().collect();
    let enabled_host_by_id: HashMap<&str, String> = HashMap::from([
        ("r-failed", "192.0.2.1".to_string()),
        ("r-passed", "192.0.2.2".to_string()),
    ]);
    let all_known: HashSet<String> = ["r-failed", "r-disabled", "r-passed"]
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let (merged_ids, merged_tested) = merge_partial_unlock_affinity_for_persist(
        Some(&existing),
        &["r-passed".to_string()],
        &tested_hosts,
        &enabled_host_by_id,
        &all_known,
    );
    assert_eq!(
        merged_ids,
        vec!["r-disabled".to_string(), "r-passed".to_string()]
    );
    assert_eq!(
        merged_tested,
        vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()]
    );
}

#[test]
fn ctrl_zombie_selector_with_affinity_recovery_targets_only_recovered_affinity_groups() {
    use catcloud_core::core_adapter::ActiveConnection;
    use catcloud_core::preaccel::generator::{
        PREACCEL_AFFINITY_GROUP_PREFIX, PREACCEL_DEGRADED_DIRECT_TOKEN, PREACCEL_FALLBACK_GROUP,
        PREACCEL_SELECT_GROUP,
    };
    use crate::commands::preaccel::{
        RecoveredAffinityGroup, select_zombie_connection_ids_for_faulty_relays_with_affinity_recovery,
    };

    let observed_at = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:10Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let old_ts = "2026-06-01T12:00:05Z"; // 5s before observed_at (< observed_at - 2s) -> ELIGIBLE
    let boundary_ts = "2026-06-01T12:00:08Z"; // exactly observed_at - 2s -> PROTECTED
    let fresh_ts = "2026-06-01T12:00:09Z"; // 1s before observed_at -> PROTECTED

    let group_a = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Relay-A");
    let group_b = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Relay-B");
    let mk_conn = |id: &str, chains: &[&str], start: &str| ActiveConnection {
        id: id.to_string(),
        chains: chains.iter().map(|s| (*s).to_string()).collect(),
        start: start.to_string(),
        ..Default::default()
    };
    let conns = vec![
        mk_conn("c-aff-a-direct-old", &["DIRECT", &group_a], old_ts),
        mk_conn("c-aff-a-direct-boundary", &["DIRECT", &group_a], boundary_ts),
        mk_conn("c-aff-a-direct-fresh", &["DIRECT", &group_a], fresh_ts),
        mk_conn("c-aff-a-direct-empty-ts", &["DIRECT", &group_a], ""),
        mk_conn("c-aff-a-direct-bad-ts", &["DIRECT", &group_a], "not-rfc3339"),
        mk_conn("c-aff-b-direct-old", &["DIRECT", &group_b], old_ts),
        mk_conn("c-plain-direct", &["DIRECT"], old_ts),
        mk_conn(
            "c-global-direct",
            &["DIRECT", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
            "",
        ),
        mk_conn("c-aff-a-healthy-r2", &["Relay-B", &group_a], old_ts),
    ];

    let mut recovered: HashMap<String, RecoveredAffinityGroup> = HashMap::new();
    recovered.insert(
        group_a.clone(),
        RecoveredAffinityGroup {
            expected_relay: "Relay-A".to_string(),
            observed_at_utc: observed_at,
        },
    );
    let healthy_aff_relays: HashSet<String> = ["Relay-B".to_string()].into_iter().collect();
    let selected = select_zombie_connection_ids_for_faulty_relays_with_affinity_recovery(
        &conns,
        &[PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()],
        None,
        &healthy_aff_relays,
        &recovered,
    );
    assert_eq!(
        selected,
        vec!["c-aff-a-direct-old".to_string(), "c-global-direct".to_string()],
        "must drain only stale (< observed_at - 2s) recovered affinity group A DIRECT + global degraded DIRECT, failing closed on fresh/boundary/missing/malformed timestamps, plain DIRECT, unrecovered group B, or healthy backup flow"
    );
}

#[test]
fn ctrl_proxy_history_healthy_is_strictly_fail_closed() {
    let now_utc = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let fresh_ts = "2026-06-01T11:59:45Z";
    let stale_ts = "2026-06-01T11:54:59Z"; // 301s old (> 300s max age)
    let future_ts = "2026-06-01T12:01:01Z"; // 61s in future (> 60s max skew)

    // 1. Fresh positive delay < 120ms (with alive=true or omitted) -> healthy.
    assert!(is_controller_proxy_history_healthy_at(
        &serde_json::json!({
            "alive": true,
            "history": [{"time": fresh_ts, "delay": 28}]
        }),
        now_utc,
    ));
    assert!(is_controller_proxy_history_healthy_at(
        &serde_json::json!({
            "history": [{"time": fresh_ts, "delay": 119}]
        }),
        now_utc,
    ));

    // 2. Explicit alive=false -> fail-closed even with low delay.
    assert!(!is_controller_proxy_history_healthy_at(
        &serde_json::json!({
            "alive": false,
            "history": [{"time": fresh_ts, "delay": 20}]
        }),
        now_utc,
    ));

    // 3. Missing/empty history, delay == 0 (dead), delay >= 120ms (faulty), missing delay,
    //    or missing/malformed/stale/future timestamps -> ALL fail-closed false.
    for unhealthy in [
        serde_json::json!({}),
        serde_json::json!({"history": []}),
        serde_json::json!({"history": [{"time": fresh_ts, "delay": 0}]}),
        serde_json::json!({"history": [{"time": fresh_ts, "delay": 120}]}),
        serde_json::json!({"history": [{"time": fresh_ts}]}),
        serde_json::json!({"history": [{"delay": 25}]}),
        serde_json::json!({"history": [{"time": "bad-ts", "delay": 25}]}),
        serde_json::json!({"history": [{"time": stale_ts, "delay": 25}]}),
        serde_json::json!({"history": [{"time": future_ts, "delay": 25}]}),
    ] {
        assert!(
            !is_controller_proxy_history_healthy_at(&unhealthy, now_utc),
            "expected fail-closed false for payload: {unhealthy}"
        );
    }
}

#[tokio::test]
async fn ctrl_drain_affinity_direct_rechecks_group_selection_between_pass1_and_pass2() {
    use catcloud_core::preaccel::generator::{
        PREACCEL_AFFINITY_GROUP_PREFIX, PREACCEL_DEGRADED_DIRECT_TOKEN, PREACCEL_FALLBACK_GROUP,
        PREACCEL_SELECT_GROUP,
    };
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let secret = generate_controller_secret();
    let expected_auth = format!("Bearer {secret}");
    let group_a = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Relay-A");
    let observed_at = Utc::now();
    let old_ts = (observed_at - chrono::Duration::seconds(10)).to_rfc3339();
    let fresh_ts = (observed_at - chrono::Duration::seconds(1)).to_rfc3339();

    let deleted_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let deleted_srv = Arc::clone(&deleted_paths);
    let conn_pass = Arc::new(AtomicUsize::new(0));
    let conn_pass_srv = Arc::clone(&conn_pass);
    let group_checks = Arc::new(AtomicUsize::new(0));
    let group_checks_srv = Arc::clone(&group_checks);
    let group_a_srv = group_a.clone();
    let old_ts_srv = old_ts.clone();
    let fresh_ts_srv = fresh_ts.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let auth = expected_auth.clone();
            let deleted_ref = Arc::clone(&deleted_srv);
            let pass_ref = Arc::clone(&conn_pass_srv);
            let checks_ref = Arc::clone(&group_checks_srv);
            let g_a = group_a_srv.clone();
            let old = old_ts_srv.clone();
            let fresh = fresh_ts_srv.clone();
            tokio::spawn(async move {
                let mut raw_bytes = Vec::with_capacity(1024);
                let mut chunk = [0u8; 512];
                while !raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            raw_bytes.extend_from_slice(&chunk[..n]);
                            if raw_bytes.len() >= 8192 {
                                break;
                            }
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&raw_bytes);
                let first_line = raw.lines().next().unwrap_or_default().to_string();
                if !raw.contains(&auth) {
                    let _ = socket
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }
                let (status, body) = if first_line.starts_with("GET /connections") {
                    let pass = pass_ref.fetch_add(1, Ordering::SeqCst);
                    let mut conns = vec![serde_json::json!({
                        "id": "c-aff-pass1",
                        "upload": 100,
                        "download": 100,
                        "start": &old,
                        "chains": ["DIRECT", &g_a],
                        "rule": "MATCH",
                        "rulePayload": "",
                        "metadata": {"network":"tcp","type":"Inner","sourceIP":"198.18.0.1","sourcePort":"52001","destinationIP":"198.51.100.1","destinationPort":"443","host":"edge.example.invalid","process":"","processPath":""}
                    })];
                    if pass >= 1 {
                        // In Pass 2, group_a has flapped back to DIRECT! Neither an older residual
                        // affinity DIRECT socket nor a fresh fallback socket may be killed, while
                        // an unrelated global degraded-DIRECT socket is still drained.
                        conns.push(serde_json::json!({
                            "id": "c-aff-pass2-old",
                            "upload": 100,
                            "download": 100,
                            "start": &old,
                            "chains": ["DIRECT", &g_a],
                            "rule": "MATCH",
                            "rulePayload": "",
                            "metadata": {"network":"tcp","type":"Inner","sourceIP":"198.18.0.1","sourcePort":"52002","destinationIP":"198.51.100.1","destinationPort":"443","host":"edge.example.invalid","process":"","processPath":""}
                        }));
                        conns.push(serde_json::json!({
                            "id": "c-aff-pass2-new",
                            "upload": 100,
                            "download": 100,
                            "start": &fresh,
                            "chains": ["DIRECT", &g_a],
                            "rule": "MATCH",
                            "rulePayload": "",
                            "metadata": {"network":"tcp","type":"Inner","sourceIP":"198.18.0.1","sourcePort":"52003","destinationIP":"198.51.100.1","destinationPort":"443","host":"edge.example.invalid","process":"","processPath":""}
                        }));
                        conns.push(serde_json::json!({
                            "id": "c-global-pass2",
                            "upload": 100,
                            "download": 100,
                            "start": "",
                            "chains": ["DIRECT", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
                            "rule": "MATCH",
                            "rulePayload": "",
                            "metadata": {"network":"tcp","type":"Inner","sourceIP":"198.18.0.1","sourcePort":"52004","destinationIP":"198.51.100.2","destinationPort":"443","host":"global.example.invalid","process":"","processPath":""}
                        }));
                    }
                    let snap = serde_json::json!({
                        "downloadTotal": 0,
                        "uploadTotal": 0,
                        "memory": 0,
                        "connections": conns,
                    })
                    .to_string();
                    ("HTTP/1.1 200 OK", snap)
                } else if first_line.starts_with("GET /proxies/") {
                    let check_idx = checks_ref.fetch_add(1, Ordering::SeqCst);
                    // Pass 1 recheck returns `Relay-A`; Pass 2 recheck sees flap back to `DIRECT`!
                    let now_val = if check_idx == 0 { "Relay-A" } else { "DIRECT" };
                    let body = serde_json::json!({
                        "name": &g_a,
                        "type": "Fallback",
                        "now": now_val,
                        "all": ["Relay-A", "DIRECT"],
                    })
                    .to_string();
                    ("HTTP/1.1 200 OK", body)
                } else if first_line.starts_with("DELETE /connections/") {
                    let req_path = first_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_string();
                    deleted_ref.lock().unwrap().push(req_path);
                    ("HTTP/1.1 204 No Content", String::new())
                } else {
                    ("HTTP/1.1 404 Not Found", String::new())
                };
                let resp = format!(
                    "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    let job_guard = Arc::new(JobGuard::new().unwrap());
    let adapter =
        MihomoAdapter::with_controller_endpoint(job_guard, "127.0.0.1", port, secret).unwrap();
    let mut recovered: HashMap<String, RecoveredAffinityGroup> = HashMap::new();
    recovered.insert(
        group_a.clone(),
        RecoveredAffinityGroup {
            expected_relay: "Relay-A".to_string(),
            observed_at_utc: observed_at,
        },
    );
    let empty_healthy = HashSet::new();
    let (_, outcome) = drain_zombie_connections_detailed_with_adapter_and_shutdown(
        &adapter,
        &[PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()],
        None,
        &empty_healthy,
        &recovered,
        None,
        None,
    )
    .await;
    server.abort();

    assert_eq!(conn_pass.load(Ordering::SeqCst), 2);
    assert!(
        group_checks.load(Ordering::SeqCst) >= 2,
        "must re-verify affinity group selection before BOTH Pass 1 and Pass 2"
    );
    assert_eq!(outcome.closed, 2);
    let mut paths = deleted_paths.lock().unwrap().clone();
    paths.sort();
    assert_eq!(
        paths,
        vec![
            "/connections/c-aff-pass1".to_string(),
            "/connections/c-global-pass2".to_string(),
        ],
        "Pass 2 MUST skip affinity group A once it flaps back to DIRECT, never killing c-aff-pass2-old or c-aff-pass2-new"
    );
}

#[tokio::test]
async fn ctrl_drain_for_faulty_relays_detailed_fail_closed_on_affinity_proxy_health_and_age() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::preaccel::generator::{
        PREACCEL_AFFINITY_GROUP_PREFIX, PREACCEL_DEGRADED_DIRECT_TOKEN,
    };
    use tokio::net::TcpListener;

    #[derive(Clone, Copy)]
    enum RelayHealthMode {
        Http500,
        EmptyHistory,
        DelayZero,
        HealthyFresh,
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let secret = generate_controller_secret();
    let group_a = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Relay-A");
    let mode: Arc<Mutex<RelayHealthMode>> = Arc::new(Mutex::new(RelayHealthMode::Http500));
    let mode_srv = Arc::clone(&mode);
    let deleted_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let deleted_srv = Arc::clone(&deleted_paths);
    let group_a_srv = group_a.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mode_ref = Arc::clone(&mode_srv);
            let deleted_ref = Arc::clone(&deleted_srv);
            let g_a = group_a_srv.clone();
            tokio::spawn(async move {
                let mut raw_bytes = Vec::with_capacity(1024);
                let mut chunk = [0u8; 512];
                while !raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            raw_bytes.extend_from_slice(&chunk[..n]);
                            if raw_bytes.len() >= 8192 {
                                break;
                            }
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&raw_bytes);
                let first_line = raw.lines().next().unwrap_or_default().to_string();
                let now_utc = Utc::now();
                let fresh_hist = (now_utc - chrono::Duration::seconds(5)).to_rfc3339();
                let old_conn = (now_utc - chrono::Duration::seconds(20)).to_rfc3339();
                let new_conn = now_utc.to_rfc3339();
                let (status, body) = if first_line.starts_with("GET /proxies/Relay-A ") {
                    let cur = *mode_ref.lock().unwrap();
                    match cur {
                        RelayHealthMode::Http500 => ("HTTP/1.1 500 Internal Server Error", String::new()),
                        RelayHealthMode::EmptyHistory => (
                            "HTTP/1.1 200 OK",
                            serde_json::json!({"name": "Relay-A", "history": []}).to_string(),
                        ),
                        RelayHealthMode::DelayZero => (
                            "HTTP/1.1 200 OK",
                            serde_json::json!({
                                "name": "Relay-A",
                                "alive": false,
                                "history": [{"time": &fresh_hist, "delay": 0}]
                            })
                            .to_string(),
                        ),
                        RelayHealthMode::HealthyFresh => (
                            "HTTP/1.1 200 OK",
                            serde_json::json!({
                                "name": "Relay-A",
                                "alive": true,
                                "history": [{"time": &fresh_hist, "delay": 25}]
                            })
                            .to_string(),
                        ),
                    }
                } else if first_line.starts_with("GET /proxies/") {
                    let body = serde_json::json!({
                        "name": &g_a,
                        "type": "Fallback",
                        "now": "Relay-A",
                        "all": ["Relay-A", "DIRECT"],
                    })
                    .to_string();
                    ("HTTP/1.1 200 OK", body)
                } else if first_line.starts_with("GET /connections") {
                    let body = serde_json::json!({
                        "downloadTotal": 0,
                        "uploadTotal": 0,
                        "memory": 0,
                        "connections": [
                            {
                                "id": "c-aff-old",
                                "upload": 100,
                                "download": 100,
                                "start": &old_conn,
                                "chains": ["DIRECT", &g_a],
                                "rule": "MATCH",
                                "rulePayload": "",
                                "metadata": {"network":"tcp","type":"Inner","sourceIP":"198.18.0.1","sourcePort":"53001","destinationIP":"198.51.100.1","destinationPort":"443","host":"edge.example.invalid","process":"","processPath":""}
                            },
                            {
                                "id": "c-aff-fresh",
                                "upload": 100,
                                "download": 100,
                                "start": &new_conn,
                                "chains": ["DIRECT", &g_a],
                                "rule": "MATCH",
                                "rulePayload": "",
                                "metadata": {"network":"tcp","type":"Inner","sourceIP":"198.18.0.1","sourcePort":"53002","destinationIP":"198.51.100.1","destinationPort":"443","host":"edge.example.invalid","process":"","processPath":""}
                            },
                            {
                                "id": "c-aff-no-ts",
                                "upload": 100,
                                "download": 100,
                                "start": "",
                                "chains": ["DIRECT", &g_a],
                                "rule": "MATCH",
                                "rulePayload": "",
                                "metadata": {"network":"tcp","type":"Inner","sourceIP":"198.18.0.1","sourcePort":"53003","destinationIP":"198.51.100.1","destinationPort":"443","host":"edge.example.invalid","process":"","processPath":""}
                            }
                        ]
                    })
                    .to_string();
                    ("HTTP/1.1 200 OK", body)
                } else if first_line.starts_with("DELETE /connections/") {
                    let req_path = first_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_string();
                    deleted_ref.lock().unwrap().push(req_path);
                    ("HTTP/1.1 204 No Content", String::new())
                } else {
                    ("HTTP/1.1 404 Not Found", String::new())
                };
                let resp = format!(
                    "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = std::env::temp_dir().join(format!(
        "catcloud_ctrl_aff_failclosed_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let paths = AppPaths::from_data_dir(tmp.clone(), true).unwrap();
    let storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_preaccel_relay(&PreAccelRelay {
            id: "r-a".into(),
            name: "Relay-A".into(),
            server: "192.0.2.10".into(),
            port: 443,
            protocol: "anytls".into(),
            password: "demo".into(),
            priority: 1,
            enabled: true,
            last_probe_ms: Some(25.0),
            last_up_mbps: Some(30.0),
            last_down_mbps: Some(30.0),
            ..Default::default()
        })
        .unwrap();
    let job_guard = Arc::new(JobGuard::new().unwrap());
    let mut state = AppState::new(paths, AppConfig::default(), storage, Arc::clone(&job_guard));
    state.adapter = Arc::new(
        MihomoAdapter::with_controller_endpoint(job_guard, "127.0.0.1", port, secret).unwrap(),
    );
    let mut topo = CompiledRoutingTopology::default();
    topo.bindings.insert(
        "n-aff".into(),
        CompiledDialerBinding::AffinityPreAccel(group_a.clone()),
    );
    state.publish_test_topology(topo);

    // Subcases 1-3: HTTP 500, empty history, and delay==0 MUST all fail closed (0 closes).
    for fail_mode in [
        RelayHealthMode::Http500,
        RelayHealthMode::EmptyHistory,
        RelayHealthMode::DelayZero,
    ] {
        *mode.lock().unwrap() = fail_mode;
        let out = drain_zombie_connections_for_faulty_relays_detailed(
            &state,
            &[PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()],
            None,
            &[],
            "test-fail-closed",
            None,
        )
        .await;
        assert_eq!(out.closed, 0, "unconfirmed/unhealthy affinity relay must never drain DIRECT");
        assert!(deleted_paths.lock().unwrap().is_empty());
    }

    // Subcase 4: HTTP 200 with fresh delay=25ms drains ONLY `c-aff-old`, sparing `c-aff-fresh`
    // and `c-aff-no-ts`.
    *mode.lock().unwrap() = RelayHealthMode::HealthyFresh;
    let out_ok = drain_zombie_connections_for_faulty_relays_detailed(
        &state,
        &[PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()],
        None,
        &[],
        "test-healthy-fresh",
        None,
    )
    .await;
    server.abort();
    assert_eq!(out_ok.closed, 1);
    assert_eq!(
        *deleted_paths.lock().unwrap(),
        vec!["/connections/c-aff-old".to_string()]
    );

    drop(state);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn probe_unlock_error_skips_writeback_and_sync_entry_geo_backfill_avoids_double_reload() {
    use catcloud_core::CatError;

    // 1. `evaluate_host_affinity_unlock_result` MUST distinguish Unlocked / AlreadyClean /
    //    FailedSkipWriteback so SQLite errors never fall through to narrow-affinity writeback.
    assert_eq!(
        evaluate_host_affinity_unlock_result(Ok((true, 0)), "edge.example.invalid"),
        HostAffinityUnlockDisposition::Unlocked
    );
    assert_eq!(
        evaluate_host_affinity_unlock_result(Ok((false, 2)), "edge.example.invalid"),
        HostAffinityUnlockDisposition::Unlocked
    );
    assert_eq!(
        evaluate_host_affinity_unlock_result(Ok((false, 0)), "edge.example.invalid"),
        HostAffinityUnlockDisposition::AlreadyClean
    );
    assert_eq!(
        evaluate_host_affinity_unlock_result(
            Err(CatError::Core("simulated sqlite busy".into())),
            "203.0.113.44",
        ),
        HostAffinityUnlockDisposition::FailedSkipWriteback
    );

    // 2. Synchronous GeoIP backfill before hot reload classifies both true domestic `:443`
    //    (`223.5.5.5` -> `Some(true)`) and overseas `:443` (`1.1.1.1` -> `Some(false)`) in place,
    //    returning `false` (no remaining unclassified hosts -> no redundant background reload).
    let tmp = std::env::temp_dir().join(format!(
        "catcloud_probe_sync_geo_backfill_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let db = Storage::open_in_memory().unwrap();
    db.upsert_subscription(&SubscriptionRecord {
        id: "sub-geo".into(),
        name: "Sub-Geo".into(),
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    db.upsert_node(&ProxyNode {
        id: "n-cn-443".into(),
        sub_id: "sub-geo".into(),
        name: "CN-Entry-443".into(),
        protocol: "vless".into(),
        server: "223.5.5.5".into(),
        port: 443,
        is_443_native: true,
        entry_is_cn: None,
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    db.upsert_node(&ProxyNode {
        id: "n-os-443".into(),
        sub_id: "sub-geo".into(),
        name: "OS-Entry-443".into(),
        protocol: "vless".into(),
        server: "1.1.1.1".into(),
        port: 443,
        is_443_native: true,
        entry_is_cn: None,
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    let storage_mutex = Mutex::new(db);

    let needs_fallback_all_known = backfill_unlocked_hosts_entry_geo_before_reload(
        &storage_mutex,
        &tmp,
        &["223.5.5.5".to_string(), "1.1.1.1".to_string()],
    )
    .await;
    assert!(
        !needs_fallback_all_known,
        "all unlocked :443 hosts classified synchronously -> must NOT spawn redundant background geo refresh"
    );
    {
        let guard = storage_mutex.lock().unwrap();
        let nodes = guard.list_nodes().unwrap();
        let cn_node = nodes.iter().find(|n| n.id == "n-cn-443").unwrap();
        let os_node = nodes.iter().find(|n| n.id == "n-os-443").unwrap();
        assert_eq!(cn_node.entry_is_cn, Some(true));
        assert_eq!(os_node.entry_is_cn, Some(false));
    }

    // 3. When an unclassified host remains (e.g. non-routable Fake-IP skipped by classifier),
    //    returns `true` so caller triggers `spawn_refresh_443_entry_geo(&app, false)` fallback.
    {
        let guard = storage_mutex.lock().unwrap();
        guard
            .upsert_node(&ProxyNode {
                id: "n-unclassified-443".into(),
                sub_id: "sub-geo".into(),
                name: "Pending-443".into(),
                protocol: "vless".into(),
                server: "198.18.0.67".into(),
                port: 443,
                is_443_native: true,
                entry_is_cn: None,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
    }
    let needs_fallback_remaining = backfill_unlocked_hosts_entry_geo_before_reload(
        &storage_mutex,
        &tmp,
        &["198.18.0.67".to_string()],
    )
    .await;
    assert!(
        needs_fallback_remaining,
        "remaining unclassified :443 host MUST request background fallback refresh"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
