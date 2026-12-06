use super::fetcher::{
    effective_connect_timeout, looks_like_non_subscription_json, read_local_subscription_file,
    validate_subscription_http_url,
};
use super::*;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

#[test]
fn detect_region_code_universal_flags_and_global_chinese_names() {
    // Universal Unicode Regional Indicator flag decoding
    assert_eq!(detect_region_code("🇰🇭 柬埔寨丨3x KH"), "KH");
    assert_eq!(detect_region_code("🇳🇿 新西兰"), "NZ");
    assert_eq!(detect_region_code("🇵🇱 波兰"), "PL");
    assert_eq!(detect_region_code("🇩🇰 丹麦 01"), "DK");
    assert_eq!(detect_region_code("🇦🇪 阿联酋 迪拜"), "AE");
    assert_eq!(detect_region_code("🇮🇱 以色列"), "IL");
    assert_eq!(detect_region_code("🇽🇰 科索沃"), "XK");
    // GB flag stays mapped to UK for backwards compatibility
    assert_eq!(detect_region_code("🇬🇧 London 01"), "UK");

    // Flagless Chinese place names (including Belarus vs Russia & Indonesia vs India ordering)
    assert_eq!(detect_region_code("格陵兰 01"), "GL");
    assert_eq!(detect_region_code("东帝汶 线路"), "TL");
    assert_eq!(detect_region_code("文莱 2x"), "BN");
    assert_eq!(detect_region_code("南极洲 科研站"), "AQ");
    assert_eq!(detect_region_code("墨西哥 节点"), "MX");
    assert_eq!(detect_region_code("智利 圣地亚哥"), "CL");
    assert_eq!(detect_region_code("阿联酋 迪拜"), "AE");
    assert_eq!(detect_region_code("缅甸 仰光"), "MM");
    assert_eq!(detect_region_code("新西兰 奥克兰"), "NZ");
    assert_eq!(detect_region_code("柬埔寨 金边"), "KH");
    assert_eq!(detect_region_code("白俄罗斯 明斯克"), "BY");
    assert_eq!(detect_region_code("印度尼西亚 雅加达"), "ID");
    assert_eq!(detect_region_code("印度 孟买"), "IN");

    // Non-geographic custom names must remain UNK
    assert_eq!(detect_region_code("Node-Custom-01"), "UNK");
    assert_eq!(detect_region_code("Dedicated-Edge-02"), "UNK");
    assert_eq!(detect_region_code("Custom-Relay-01"), "UNK");
}

#[test]
fn vmess_uri_strips_trailing_remark_and_fallback_name() {
    let vmess_no_ps = serde_json::json!({
        "v": "2",
        "ps": "",
        "add": "203.0.113.31",
        "port": 443,
        "id": "00000000-0000-4000-8000-000000000101",
        "aid": 0,
        "net": "ws",
        "path": "/ws",
        "tls": "tls"
    });
    let uri_with_remark = format!(
        "vmess://{}#%E6%97%A5%E6%9C%AC%20%E4%B8%9C%E4%BA%AC%200.5x",
        STANDARD.encode(vmess_no_ps.to_string().as_bytes())
    );
    let parsed = parse_subscription_payload("sub-vmess-frag", uri_with_remark.as_bytes(), None)
        .expect("vmess with trailing #remark must decode cleanly");
    assert_eq!(parsed.nodes.len(), 1);
    assert_eq!(parsed.nodes[0].name, "日本 东京 0.5x");
    assert_eq!(parsed.nodes[0].region_code, "JP");
    assert!((parsed.nodes[0].multiplier - 0.5).abs() < 1e-6);

    // When JSON `ps` is already set, prefer `ps` while still stripping `#remark`.
    let vmess_with_ps = serde_json::json!({
        "v": "2",
        "ps": "SG Primary 1x",
        "add": "203.0.113.32",
        "port": 443,
        "id": "00000000-0000-4000-8000-000000000102",
        "aid": 0,
        "tls": "tls"
    });
    let uri_both = format!(
        "vmess://{}#IgnoredRemark",
        STANDARD.encode(vmess_with_ps.to_string().as_bytes())
    );
    let parsed2 = parse_subscription_payload("sub-vmess-ps", uri_both.as_bytes(), None)
        .expect("vmess with ps and #remark must succeed");
    assert_eq!(parsed2.nodes[0].name, "SG Primary 1x");
}

#[test]
fn uri_parsers_accept_allow_insecure_underscore_and_aliases() {
    let lines = [
        "vless://00000000-0000-4000-8000-000000000201@203.0.113.41:443?security=tls&allow_insecure=1#JP-VLESS",
        "trojan://pass-tr@203.0.113.42:443?sni=tr.example.invalid&allow_insecure=true#SG-Trojan",
        "hy2://pass-hy2@203.0.113.43:443?sni=hy2.example.invalid&allow_insecure=1#TW-Hy2",
        "anytls://pass-any@203.0.113.44:443?sni=any.example.invalid&allow_insecure=1#HK-AnyTLS",
        "tuic://00000000-0000-4000-8000-000000000202:pw@203.0.113.45:443?sni=tuic.example.invalid&insecure=1#US-TUIC",
    ]
    .join("\n");

    let parsed = parse_subscription_payload("sub-insecure", lines.as_bytes(), None)
        .expect("all URI protocols must accept allow_insecure/insecure");
    assert_eq!(parsed.nodes.len(), 5);
    for node in &parsed.nodes {
        assert_eq!(
            node.raw_config
                .get("skip-cert-verify")
                .and_then(serde_json::Value::as_bool),
            Some(true),
            "node {} missing skip-cert-verify=true",
            node.name
        );
    }
}

#[test]
fn singbox_json_subscription_converts_to_mihomo_compatible_fields() {
    let singbox = serde_json::json!({
        "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "selector", "tag": "proxy", "outbounds": ["JP Reality 0.5x"] },
            {
                "type": "vless",
                "tag": "JP Reality 0.5x",
                "server": "203.0.113.71",
                "server_port": 443,
                "uuid": "00000000-0000-4000-8000-000000000301",
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": true,
                    "server_name": "edge.example.invalid",
                    "insecure": false,
                    "utls": { "enabled": true, "fingerprint": "chrome" },
                    "reality": {
                        "enabled": true,
                        "public_key": "pbk-test-key",
                        "short_id": "1a2b"
                    }
                }
            },
            {
                "type": "vmess",
                "tag": "SG WS 1x",
                "server": "203.0.113.72",
                "server_port": 8443,
                "uuid": "00000000-0000-4000-8000-000000000302",
                "security": "auto",
                "alter_id": 0,
                "tls": {
                    "enabled": true,
                    "server_name": "ws.example.invalid",
                    "insecure": true
                },
                "transport": {
                    "type": "ws",
                    "path": "/chat",
                    "headers": { "Host": "ws.example.invalid" }
                }
            },
            {
                "type": "hysteria2",
                "tag": "TW Hy2 2x",
                "server": "203.0.113.73",
                "server_port": 443,
                "password": "hy2-placeholder-pass",
                "up_mbps": 50,
                "down_mbps": 200,
                "obfs": { "type": "salamander", "password": "obfs-placeholder" },
                "tls": {
                    "enabled": true,
                    "server_name": "hy2.example.invalid",
                    "insecure": true
                }
            }
        ]
    })
    .to_string();

    let parsed = parse_subscription_payload("sub-sb", singbox.as_bytes(), None)
        .expect("sing-box JSON subscription must parse");
    assert_eq!(parsed.format, SubscriptionPayloadFormat::SingBoxJson);
    assert_eq!(parsed.nodes.len(), 3);

    let vless = &parsed.nodes[0];
    assert_eq!(vless.protocol, "vless");
    assert_eq!(vless.port, 443);
    assert_eq!(vless.raw_config.get("tls").and_then(|v| v.as_bool()), Some(true));
    assert!(vless.raw_config.get("server_port").is_none());
    assert_eq!(
        vless.raw_config.get("servername").and_then(|v| v.as_str()),
        Some("edge.example.invalid")
    );
    assert_eq!(
        vless.raw_config.get("flow").and_then(|v| v.as_str()),
        Some("xtls-rprx-vision")
    );
    assert_eq!(
        vless
            .raw_config
            .get("reality-opts")
            .and_then(|r| r.get("public-key"))
            .and_then(|v| v.as_str()),
        Some("pbk-test-key")
    );
    assert_eq!(
        vless
            .raw_config
            .get("client-fingerprint")
            .and_then(|v| v.as_str()),
        Some("chrome")
    );

    let vmess = &parsed.nodes[1];
    assert_eq!(vmess.raw_config.get("tls").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        vmess.raw_config.get("skip-cert-verify").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        vmess.raw_config.get("network").and_then(|v| v.as_str()),
        Some("ws")
    );
    assert!(vmess.raw_config.get("transport").is_none());
    assert_eq!(
        vmess
            .raw_config
            .get("ws-opts")
            .and_then(|w| w.get("path"))
            .and_then(|v| v.as_str()),
        Some("/chat")
    );

    let hy2 = &parsed.nodes[2];
    assert_eq!(hy2.protocol, "hysteria2");
    assert_eq!(hy2.raw_config.get("sni").and_then(|v| v.as_str()), Some("hy2.example.invalid"));
    assert_eq!(hy2.raw_config.get("obfs").and_then(|v| v.as_str()), Some("salamander"));
    assert_eq!(
        hy2.raw_config.get("obfs-password").and_then(|v| v.as_str()),
        Some("obfs-placeholder")
    );
    assert!(hy2.raw_config.get("tls").is_none());
}

#[test]
fn html_empty_and_missing_proxies_return_friendly_chinese_errors() {
    let html_err = parse_subscription_payload(
        "sub-html",
        b"<!DOCTYPE html><html><head><title>Login</title></head><body>Please sign in</body></html>",
        None,
    )
    .expect_err("HTML document must fail");
    assert!(
        html_err
            .to_string()
            .contains("订阅链接返回了网页而非节点列表"),
        "unexpected error: {html_err}"
    );

    let empty_err = parse_subscription_payload("sub-empty", b"   ", None)
        .expect_err("empty body must fail");
    assert!(empty_err.to_string().contains("订阅返回内容为空"));

    let no_proxies_err = parse_subscription_payload("sub-noprox", b"port: 7890\nmode: rule\n", None)
        .expect_err("YAML without proxies must fail");
    assert!(no_proxies_err.to_string().contains("缺少 proxies"));

    let bad_scheme_err = validate_subscription_http_url("ftp://example.invalid/sub")
        .expect_err("non-http scheme must fail");
    assert!(bad_scheme_err.to_string().contains("不支持的订阅链接协议"));
}

#[tokio::test]
async fn fetch_subscription_url_with_fallback_recovers_and_summarizes_failures() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let valid_yaml = concat!(
        "proxies:\n",
        "  - name: \"JP Fallback 1x\"\n",
        "    type: trojan\n",
        "    server: 203.0.113.90\n",
        "    port: 443\n",
        "    password: \"placeholder-pass\"\n"
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nETag: \"fb-v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        valid_yaml.len(),
        valid_yaml
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock server");
    let addr = listener.local_addr().expect("mock addr");
    let server_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    // First candidate points to a closed local port; second candidate is direct (`None`) and must succeed.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind temp port");
    let closed_port = closed_listener.local_addr().expect("temp addr").port();
    drop(closed_listener);

    let url = format!("http://127.0.0.1:{}/sub.yaml", addr.port());
    let candidates = vec![
        Some(format!("http://127.0.0.1:{closed_port}")),
        None,
    ];
    let fetched = fetch_subscription_url_with_fallback_timeout(
        &url,
        Duration::from_secs(3),
        &candidates,
        &FetchOptions::default(),
    )
    .await
    .expect("fallback from unreachable proxy to direct must succeed");
    let _ = server_task.await;
    assert_eq!(fetched.used_proxy, None);
    assert_eq!(fetched.etag.as_deref(), Some("\"fb-v1\""));
    let parsed = fetched.parse("sub-fb").expect("parse fetched subscription");
    assert_eq!(parsed.nodes.len(), 1);
    assert_eq!(parsed.etag.as_deref(), Some("\"fb-v1\""));

    // When all candidates fail, return a clear Chinese summary mentioning both routes.
    let dead_url = format!("http://127.0.0.1:{closed_port}/sub.yaml");
    let err = fetch_subscription_url_with_fallback_timeout(
        &dead_url,
        Duration::from_millis(600),
        &[None, Some(format!("http://127.0.0.1:{closed_port}"))],
        &FetchOptions::default(),
    )
    .await
    .expect_err("all dead candidates must fail");
    let msg = err.to_string();
    assert!(msg.contains("直连"), "expected direct summary in: {msg}");
    assert!(msg.contains("经代理"), "expected proxy summary in: {msg}");
}

#[test]
fn user_facing_validation_errors_have_no_raw_english_leakage() {
    let invalid_port = validate_subscription_http_url("https://sub.example.invalid:99999/feed")
        .expect_err("invalid port must fail");
    match invalid_port {
        CatError::Validation(msg) => {
            assert!(msg.contains("端口号无效"), "unexpected msg: {msg}");
            assert!(!msg.to_ascii_lowercase().contains("invalid port"));
        }
        other => panic!("expected CatError::Validation, got {other:?}"),
    }

    let missing_scheme = validate_subscription_http_url("sub.example.invalid/feed")
        .expect_err("missing scheme must fail");
    match missing_scheme {
        CatError::Validation(msg) => {
            assert!(msg.contains("缺少协议头"), "unexpected msg: {msg}");
            assert!(!msg.to_ascii_lowercase().contains("relative url"));
        }
        other => panic!("expected CatError::Validation, got {other:?}"),
    }

    let bad_yaml = parse_clash_yaml_value("proxies:\n  - name: [unterminated\n")
        .expect_err("malformed YAML must fail");
    match bad_yaml {
        CatError::Validation(msg) => {
            assert!(msg.contains("订阅 YAML 格式有误"), "unexpected msg: {msg}");
            assert!(!msg.to_ascii_lowercase().contains("expected"));
            assert!(!msg.to_ascii_lowercase().contains("did not find"));
        }
        other => panic!("expected CatError::Validation, got {other:?}"),
    }

    let bad_file_url = read_local_subscription_file("sub-file", "file://[::1:bad")
        .expect_err("malformed file:// URL must fail");
    match bad_file_url {
        CatError::Validation(msg) => {
            assert!(msg.contains("本地文件地址格式不正确"), "unexpected msg: {msg}");
            assert!(!msg.to_ascii_lowercase().contains("invalid"));
        }
        other => panic!("expected CatError::Validation, got {other:?}"),
    }
}

#[test]
fn normalize_subscription_input_url_unwraps_clash_and_clashmeta_deep_links() {
    // Unencoded nested URL with inner `&flag=clash` followed by `&name=...`
    assert_eq!(
        normalize_subscription_input_url(
            "clash://install-config?url=https://sub.example.invalid/api/v1/sub?token=placeholder&flag=clash&name=MySub"
        ),
        "https://sub.example.invalid/api/v1/sub?token=placeholder&flag=clash"
    );

    // Unencoded nested URL extending to end of string (no `&name=`)
    assert_eq!(
        normalize_subscription_input_url(
            "clashmeta://install-config?url=https://sub.example.invalid/sub?token=placeholder&flag=clash&types=all"
        ),
        "https://sub.example.invalid/sub?token=placeholder&flag=clash&types=all"
    );

    // Percent-encoded nested URL with trailing `&name=`
    assert_eq!(
        normalize_subscription_input_url(
            "clash://install-config?url=https%3A%2F%2Fsub.example.invalid%2Fsub%3Ftoken%3Dplaceholder%26flag%3Dclash&name=%E6%B5%8B%E8%AF%95"
        ),
        "https://sub.example.invalid/sub?token=placeholder&flag=clash"
    );

    // Case-insensitive scheme/path with leading `name=` parameter before `url=`
    assert_eq!(
        normalize_subscription_input_url(
            "  CLASHMETA://install-config/?name=Demo&url=http://127.0.0.1:8080/sub?a=1&flag=clash  "
        ),
        "http://127.0.0.1:8080/sub?a=1&flag=clash"
    );

    // Plain HTTP(S) URLs remain intact
    assert_eq!(
        normalize_subscription_input_url(" https://sub.example.invalid/feed?flag=clash "),
        "https://sub.example.invalid/feed?flag=clash"
    );

    // End-to-end validation preserves inner `&flag=clash`
    let validated = validate_subscription_http_url(
        "clash://install-config?url=https://sub.example.invalid/sub?token=placeholder&flag=clash&name=Test",
    )
    .expect("unwrapped clash:// deep link must pass URL validation");
    assert_eq!(
        validated.as_str(),
        "https://sub.example.invalid/sub?token=placeholder&flag=clash"
    );
}

#[test]
fn singbox_outbound_enforces_whitelist_credentials_headers_hy2_bandwidth_and_utls() {
    let singbox = serde_json::json!({
        "outbounds": [
            // Unsupported outbound types must be skipped
            { "type": "wireguard", "tag": "WG-Skip", "server": "203.0.113.10", "server_port": 51820 },
            { "type": "shadowtls", "tag": "STLS-Skip", "server": "203.0.113.11", "server_port": 443 },
            { "type": "tor", "tag": "Tor-Skip", "server": "203.0.113.12", "server_port": 9050 },
            { "type": "ssh", "tag": "SSH-Skip", "server": "203.0.113.13", "server_port": 22 },
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" },
            { "type": "dns", "tag": "dns" },
            { "type": "selector", "tag": "proxy" },
            { "type": "urltest", "tag": "auto" },

            // Incomplete credentials must be skipped
            { "type": "shadowsocks", "tag": "SS-NoPass", "server": "203.0.113.20", "server_port": 8388, "method": "aes-256-gcm" },
            { "type": "ss", "tag": "SS-NoMethod", "server": "203.0.113.21", "server_port": 8388, "password": "placeholder" },
            { "type": "vless", "tag": "VLESS-NoUUID", "server": "203.0.113.22", "server_port": 443 },
            { "type": "vmess", "tag": "VMess-NoUUID", "server": "203.0.113.23", "server_port": 443 },
            { "type": "tuic", "tag": "TUIC-NoUUID", "server": "203.0.113.24", "server_port": 443, "password": "placeholder" },
            { "type": "trojan", "tag": "Trojan-NoPass", "server": "203.0.113.25", "server_port": 443 },
            { "type": "hysteria2", "tag": "Hy2-NoPass", "server": "203.0.113.26", "server_port": 443 },
            { "type": "anytls", "tag": "AnyTLS-NoPass", "server": "203.0.113.27", "server_port": 443 },

            // Valid WS node with array headers + utls.enabled=false (must not emit client-fingerprint)
            {
                "type": "vless",
                "tag": "JP WS ArrayHeaders",
                "server": "203.0.113.30",
                "server_port": 443,
                "uuid": "00000000-0000-4000-8000-000000000401",
                "tls": {
                    "enabled": true,
                    "server_name": "ws.example.invalid",
                    "utls": { "enabled": false, "fingerprint": "chrome" }
                },
                "transport": {
                    "type": "ws",
                    "path": "/ws",
                    "headers": {
                        "Host": ["primary.example.invalid", "backup.example.invalid"],
                        "X-Multi": ["v1", "v2"]
                    }
                }
            },

            // Valid plain HTTP transport (no TLS): scalar headers wrapped as Vec<String>, host merged into Host array
            {
                "type": "vmess",
                "tag": "SG Plain HTTP",
                "server": "203.0.113.31",
                "server_port": 80,
                "uuid": "00000000-0000-4000-8000-000000000402",
                "tls": { "enabled": false },
                "transport": {
                    "type": "http",
                    "path": "/api",
                    "host": ["h1.example.invalid", "h2.example.invalid"],
                    "headers": {
                        "User-Agent": "CatCloudTest",
                        "Host": "h0.example.invalid"
                    }
                }
            },

            // Valid Hysteria2 with 0 bandwidth (must omit up/down) and utls without explicit enabled flag
            {
                "type": "hy2",
                "tag": "TW Hy2 ZeroBw",
                "server": "203.0.113.32",
                "server_port": 443,
                "password": "placeholder-hy2-pass",
                "up_mbps": 0,
                "down_mbps": 0,
                "tls": {
                    "enabled": true,
                    "server_name": "hy2.example.invalid",
                    "utls": { "fingerprint": "firefox" }
                }
            },

            // Valid socks/http whitelisted outbounds without mandatory auth
            {
                "type": "socks",
                "tag": "US Socks",
                "server": "203.0.113.33",
                "server_port": 1080
            },
            {
                "type": "http",
                "tag": "UK Http",
                "server": "203.0.113.34",
                "server_port": 8080
            }
        ]
    })
    .to_string();

    let parsed = parse_subscription_payload("sub-sb-strict", singbox.as_bytes(), None)
        .expect("valid sing-box nodes should survive strict filtering");
    assert_eq!(parsed.nodes.len(), 5);

    let vless = &parsed.nodes[0];
    assert_eq!(vless.name, "JP WS ArrayHeaders");
    assert!(
        vless.raw_config.get("client-fingerprint").is_none(),
        "utls.enabled=false must omit client-fingerprint"
    );
    let ws_headers = vless
        .raw_config
        .get("ws-opts")
        .and_then(|w| w.get("headers"))
        .and_then(serde_json::Value::as_object)
        .expect("ws-opts.headers must exist");
    assert_eq!(
        ws_headers.get("Host").and_then(serde_json::Value::as_str),
        Some("primary.example.invalid")
    );
    assert_eq!(
        ws_headers.get("X-Multi").and_then(serde_json::Value::as_str),
        Some("v1, v2")
    );

    let vmess = &parsed.nodes[1];
    assert_eq!(vmess.name, "SG Plain HTTP");
    assert_eq!(
        vmess.raw_config.get("network").and_then(serde_json::Value::as_str),
        Some("http")
    );
    let http_headers = vmess
        .raw_config
        .get("http-opts")
        .and_then(|h| h.get("headers"))
        .and_then(serde_json::Value::as_object)
        .expect("http-opts.headers must exist");
    assert_eq!(
        http_headers.get("User-Agent"),
        Some(&serde_json::json!(["CatCloudTest"]))
    );
    assert_eq!(
        http_headers.get("Host"),
        Some(&serde_json::json!([
            "h0.example.invalid",
            "h1.example.invalid",
            "h2.example.invalid"
        ]))
    );

    let hy2 = &parsed.nodes[2];
    assert_eq!(hy2.name, "TW Hy2 ZeroBw");
    assert!(hy2.raw_config.get("up").is_none(), "0 up_mbps must not emit 0 Mbps");
    assert!(hy2.raw_config.get("down").is_none(), "0 down_mbps must not emit 0 Mbps");
    assert_eq!(
        hy2.raw_config
            .get("client-fingerprint")
            .and_then(serde_json::Value::as_str),
        Some("firefox")
    );

    assert_eq!(parsed.nodes[3].protocol, "socks5");
    assert_eq!(parsed.nodes[4].protocol, "http");
}

#[tokio::test]
async fn fetch_fallback_retries_direct_empty_non_sub_json_and_404_and_caps_connect_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    assert_eq!(
        effective_connect_timeout(Duration::from_secs(20), true),
        Duration::from_secs(6)
    );
    assert_eq!(
        effective_connect_timeout(Duration::from_secs(3), true),
        Duration::from_secs(3)
    );
    assert_eq!(
        effective_connect_timeout(Duration::from_secs(20), false),
        Duration::from_secs(20)
    );

    assert!(looks_like_non_subscription_json(r#"{"error":"blocked"}"#));
    assert!(looks_like_non_subscription_json(r#"{"code":403,"msg":"waf"}"#));
    assert!(!looks_like_non_subscription_json(r#"{"outbounds":[]}"#));
    assert!(!looks_like_non_subscription_json(r#"{"proxies":[]}"#));

    let valid_yaml = concat!(
        "proxies:\n",
        "  - name: \"JP ProxyRecovered 1x\"\n",
        "    type: trojan\n",
        "    server: 203.0.113.95\n",
        "    port: 443\n",
        "    password: \"placeholder-pass\"\n"
    );
    let proxy_ok_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        valid_yaml.len(),
        valid_yaml
    );

    let waf_body = r#"{"code":403,"error":"waf_deny"}"#;
    let direct_bad_responses = [
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            waf_body.len(),
            waf_body
        ),
        "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
            .to_string(),
    ];

    for direct_resp in direct_bad_responses {
        let direct_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock direct server");
        let direct_port = direct_listener.local_addr().expect("direct addr").port();
        let direct_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = direct_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(direct_resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock proxy server");
        let proxy_port = proxy_listener.local_addr().expect("proxy addr").port();
        let resp_clone = proxy_ok_resp.clone();
        let proxy_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = proxy_listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(resp_clone.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let target_url = format!("http://127.0.0.1:{direct_port}/sub");
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let fetched = fetch_subscription_url_with_fallback_timeout(
            &target_url,
            Duration::from_secs(3),
            &[None, Some(proxy_url.clone())],
            &FetchOptions::default(),
        )
        .await
        .expect("fallback to proxy candidate must succeed after direct block/404/empty");
        let _ = direct_task.await;
        let _ = proxy_task.await;
        assert_eq!(fetched.used_proxy.as_deref(), Some(proxy_url.as_str()));
        let parsed = fetched.parse("sub-fb-block").expect("parse recovered payload");
        assert_eq!(parsed.nodes.len(), 1);
    }
}

#[test]
fn node_dedup_fingerprint_distinguishes_accounts_and_transport_while_ignoring_metadata() {
    let base_a = ProxyNode {
        id: "node_old_a".to_string(),
        sub_id: "sub-alpha".to_string(),
        name: "🇯🇵 东京 01".to_string(),
        protocol: "VLESS".to_string(),
        server: "Edge-JP.Example.Invalid".to_string(),
        port: 443,
        raw_config: serde_json::json!({
            "name": "🇯🇵 东京 01",
            "type": "vless",
            "server": "Edge-JP.Example.Invalid",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "tls": true,
            "servername": "CDN.Example.Invalid",
            "network": "ws",
            "ws-opts": {
                "path": "/stream",
                "headers": { "Host": "WS.Example.Invalid", "X-Tag": "1" }
            },
            "flow": "xtls-rprx-vision",
            "alpn": ["h2", "http/1.1"],
            "dialer-proxy": "private-relay-group",
            "skip-cert-verify": false
        }),
        ..Default::default()
    };

    // Renamed, moved to another subscription, different key order, `sni` instead of `servername`,
    // lowercase server/UUID, without dialer-proxy -> MUST produce identical fingerprint.
    let renamed_same = ProxyNode {
        id: "node_new_b".to_string(),
        sub_id: "sub-beta".to_string(),
        name: "Japan Tokyo Renamed 0.5x".to_string(),
        protocol: "vless".to_string(),
        server: "edge-jp.example.invalid".to_string(),
        port: 443,
        raw_config: serde_json::json!({
            "alpn": "H2, HTTP/1.1",
            "flow": "XTLS-RPRX-VISION",
            "ws-opts": {
                "headers": { "x-tag": "1", "host": "ws.example.invalid" },
                "path": "/stream"
            },
            "network": "WS",
            "sni": "cdn.example.invalid",
            "tls": true,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "port": 443,
            "server": "edge-jp.example.invalid",
            "type": "vless",
            "name": "Japan Tokyo Renamed 0.5x",
            "skip-cert-verify": true
        }),
        ..Default::default()
    };
    assert_eq!(
        node_dedup_fingerprint(&base_a),
        node_dedup_fingerprint(&renamed_same)
    );

    // Same IP & port, different UUID (different account on shared server) -> MUST NOT collide.
    let mut diff_account = base_a.clone();
    diff_account.raw_config["uuid"] =
        serde_json::json!("00000000-0000-4000-8000-000000000002");
    assert_ne!(
        node_dedup_fingerprint(&base_a),
        node_dedup_fingerprint(&diff_account)
    );

    // Same IP, port, UUID, different ws-opts path -> MUST NOT collide.
    let mut diff_ws_path = base_a.clone();
    diff_ws_path.raw_config["ws-opts"]["path"] = serde_json::json!("/alt");
    assert_ne!(
        node_dedup_fingerprint(&base_a),
        node_dedup_fingerprint(&diff_ws_path)
    );

    // Same IP, port, UUID, different reality public-key -> MUST NOT collide.
    let mut reality_a = base_a.clone();
    reality_a.raw_config["reality-opts"] =
        serde_json::json!({ "public-key": "pbk-1", "short-id": "aa" });
    let mut reality_b = base_a.clone();
    reality_b.raw_config["reality-opts"] =
        serde_json::json!({ "public-key": "pbk-2", "short-id": "aa" });
    assert_ne!(
        node_dedup_fingerprint(&reality_a),
        node_dedup_fingerprint(&reality_b)
    );

    // Default TCP network vs explicit `"network": "tcp"` -> identical fingerprint.
    let trojan_implicit_tcp = ProxyNode {
        protocol: "trojan".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        raw_config: serde_json::json!({
            "type": "trojan",
            "server": "198.51.100.10",
            "port": 443,
            "password": "placeholder-pass-a",
            "sni": "edge.example.invalid"
        }),
        ..Default::default()
    };
    let mut trojan_explicit_tcp = trojan_implicit_tcp.clone();
    trojan_explicit_tcp.raw_config["network"] = serde_json::json!("tcp");
    assert_eq!(
        node_dedup_fingerprint(&trojan_implicit_tcp),
        node_dedup_fingerprint(&trojan_explicit_tcp)
    );

    // Same trojan IP/port with different password -> MUST NOT collide.
    let mut trojan_diff_pw = trojan_implicit_tcp.clone();
    trojan_diff_pw.raw_config["password"] = serde_json::json!("placeholder-pass-b");
    assert_ne!(
        node_dedup_fingerprint(&trojan_implicit_tcp),
        node_dedup_fingerprint(&trojan_diff_pw)
    );
}

#[test]
fn detect_region_code_respects_tw_hk_mo_subregions_after_cn_flag() {
    assert_eq!(detect_region_code("🇨🇳 台湾 [A] | 0.5x"), "TW");
    assert_eq!(detect_region_code("🇨🇳 台湾 [IEPL] | 5x"), "TW");
    assert_eq!(detect_region_code("🇨🇳 台湾 04 [Home] | 2x [A]"), "TW");
    assert_eq!(detect_region_code("🇨🇳 台中 01"), "TW");
    assert_eq!(detect_region_code("🇨🇳 TW03 | HiNet"), "TW");
    assert_eq!(detect_region_code("🇨🇳 香港 01 [BGP]"), "HK");
    assert_eq!(detect_region_code("🇨🇳 HK-02"), "HK");
    assert_eq!(detect_region_code("🇨🇳 澳门 01"), "MO");
    assert_eq!(detect_region_code("🇨🇳 MO01"), "MO");
    // True mainland nodes prefixed with 🇨🇳 must remain CN and not match 2-letter tags like [AT]/[IT]/[TR].
    assert_eq!(detect_region_code("🇨🇳 上海回国 01"), "CN");
    assert_eq!(detect_region_code("🇨🇳 广州 BGP [AT]"), "CN");
    assert_eq!(detect_region_code("🇨🇳 深圳专线 [IT]"), "CN");
    // Non-CN flags keep immediate priority.
    assert_eq!(detect_region_code("🇹🇼 台湾 03 | HiNet家宽"), "TW");
    assert_eq!(detect_region_code("🇯🇵 东京 01"), "JP");
    assert_eq!(detect_region_code("🇬🇧 伦敦 01"), "UK");
}

#[test]
fn detect_region_code_excludes_capacity_gb_and_preserves_true_uk() {
    // Capacity units and traffic-notice pseudo-nodes must NEVER be misclassified as UK.
    assert_eq!(detect_region_code("剩余流量：120 GB"), "UNK");
    assert_eq!(detect_region_code("剩餘流量：45.5GB"), "UNK");
    assert_eq!(detect_region_code("套餐：100GB/月"), "UNK");
    assert_eq!(detect_region_code("已用流量 23.2 GB / 288 GB"), "UNK");
    assert_eq!(detect_region_code("到期重置 500 GB/月"), "UNK");
    assert_eq!(detect_region_code("官网：example.com 100GB"), "UNK");
    assert_eq!(detect_region_code("10 GBPS 专线"), "UNK");

    // Genuine UK / GB nodes must continue resolving to UK.
    assert_eq!(detect_region_code("🇬🇧 伦敦 01"), "UK");
    assert_eq!(detect_region_code("英国 住宅 02"), "UK");
    assert_eq!(detect_region_code("London BGP 01"), "UK");
    assert_eq!(detect_region_code("UK-01 | IEPL"), "UK");
    assert_eq!(detect_region_code("GB-01 专线"), "UK");
    assert_eq!(detect_region_code("[GB] 原生节点"), "UK");
    assert_eq!(detect_region_code("GB 02 住宅"), "UK");
    assert_eq!(detect_region_code("GBR-03"), "UK");
}

#[test]
fn parse_userinfo_header_tracks_explicit_zero_expire_vs_omitted() {
    let with_zero = parse_userinfo_header("upload=0; download=0; total=1000; expire=0").unwrap();
    assert!(with_zero.has_expire_field);
    assert_eq!(with_zero.expires_at, None);
    assert_eq!(with_zero.used_bytes(), 0);

    let omitted = parse_userinfo_header("upload=10; download=20; total=1000").unwrap();
    assert!(!omitted.has_expire_field);
    assert_eq!(omitted.expires_at, None);
    assert_eq!(omitted.used_bytes(), 30);

    let with_ts = parse_userinfo_header("upload=10; download=20; total=1000; expire=1798761600").unwrap();
    assert!(with_ts.has_expire_field);
    assert!(with_ts.expires_at.is_some());
}
