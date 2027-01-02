use super::{sample_node, sample_ports, sample_relay};
use super::super::*;
use super::super::rules::{
    extract_mihomo_rule_raw_target, has_balanced_parens, is_plausible_global_rule,
};
use crate::models::{AppConfig, MultiGroup, MultiGroupMode, OverrideMode};
use serde_yaml_ng::Value;
use std::collections::HashMap;

#[test]
fn yaml_merge_patch_merges_recursively_and_rejects_broken_yaml_without_mutating_base() {
    let base: Value = serde_yaml_ng::from_str(
        r#"
mixed-port: 27890
dns:
  enable: true
  ipv6: false
  prefer-h3: false
"#,
    )
    .unwrap();
    let snapshot = base.clone();

    let patched = apply_yaml_merge_patch(
        &base,
        r#"
dns:
  prefer-h3: true
  ipv6: null
log-level: debug
"#,
    )
    .expect("valid merge patch must succeed");

    assert_eq!(patched["mixed-port"], 27890);
    assert_eq!(patched["dns"]["enable"], Value::Bool(true));
    assert_eq!(patched["dns"]["prefer-h3"], Value::Bool(true));
    assert!(patched["dns"].get("ipv6").is_none());
    assert_eq!(patched["log-level"], "debug");
    assert_eq!(base, snapshot);

    let err = apply_yaml_merge_patch(&base, "dns: [unclosed");
    assert!(err.is_err());
    assert_eq!(base, snapshot);
}

#[test]
fn static_validator_catches_empty_group_gstatic_probe_and_missing_relay_direct() {
    let broken_yaml = format!(
        r#"
proxies:
  - name: Relay-A
    type: anytls
    server: 203.0.113.20
    port: 443
    password: demo
  - name: Node-1
    type: trojan
    server: 203.0.113.55
    port: 8443
    password: demo
    dialer-proxy: "{PREACCEL_SELECT_GROUP_NAME}"
proxy-groups:
  - name: "{PREACCEL_SELECT_GROUP_NAME}"
    type: select
    proxies:
      - "{PREACCEL_FALLBACK_GROUP_NAME}"
  - name: "{PREACCEL_FALLBACK_GROUP_NAME}"
    type: fallback
    url: "https://www.gstatic.com/generate_204"
    proxies:
      - Relay-A
  - name: Empty-Group
    type: select
    proxies: []
rules:
  - MATCH,Empty-Group
"#
    );

    let report = validate_compiled_yaml(&broken_yaml, &["203.0.113.20".to_string()])
        .expect("syntax is valid so report returns findings");
    assert!(!report.ok);

    let codes: Vec<&str> = report.errors().iter().map(|i| i.code.as_str()).collect();
    assert!(codes.contains(&"empty_proxy_group"));
    assert!(codes.contains(&"forbidden_overseas_domestic_probe"));
    assert!(codes.contains(&"missing_relay_direct_rule"));
}

#[test]
fn static_validator_rejects_match_before_relay_direct_and_supports_ipv6_cidr() {
    // Merge patch inserting `MATCH,Proxy` before relay's DIRECT rule must be rejected.
    let shadowed_yaml = format!(
        r#"
proxies:
  - name: Relay-A
    type: anytls
    server: 203.0.113.20
    port: 443
    password: demo
  - name: Node-1
    type: trojan
    server: 203.0.113.55
    port: 8443
    password: demo
    dialer-proxy: "{PREACCEL_SELECT_GROUP_NAME}"
proxy-groups:
  - name: "{PREACCEL_SELECT_GROUP_NAME}"
    type: select
    proxies:
      - "{PREACCEL_FALLBACK_GROUP_NAME}"
  - name: "{PREACCEL_FALLBACK_GROUP_NAME}"
    type: fallback
    url: "https://connectivitycheck.platform.hicloud.com/generate_204"
    proxies:
      - Relay-A
  - name: Proxy
    type: select
    proxies:
      - Node-1
rules:
  - MATCH,Proxy
  - IP-CIDR,203.0.113.20/32,DIRECT,no-resolve
"#
    );

    let report = validate_compiled_yaml(&shadowed_yaml, &["203.0.113.20".to_string()])
        .expect("valid YAML syntax");
    assert!(!report.ok);
    let codes: Vec<&str> = report.errors().iter().map(|i| i.code.as_str()).collect();
    assert!(codes.contains(&"missing_relay_direct_rule"));

    // IPv6 subnet anti-loop rule (`IP-CIDR6,<prefix>/48,DIRECT`) must cover matching relay IPv6.
    let ipv6_subnet_yaml = format!(
        r#"
proxies:
  - name: Relay-V6
    type: anytls
    server: "2001:db8:abcd::42"
    port: 443
    password: demo
  - name: Node-1
    type: trojan
    server: 203.0.113.55
    port: 8443
    password: demo
    dialer-proxy: "{PREACCEL_SELECT_GROUP_NAME}"
proxy-groups:
  - name: "{PREACCEL_SELECT_GROUP_NAME}"
    type: select
    proxies:
      - "{PREACCEL_FALLBACK_GROUP_NAME}"
  - name: "{PREACCEL_FALLBACK_GROUP_NAME}"
    type: fallback
    url: "https://connectivitycheck.platform.hicloud.com/generate_204"
    proxies:
      - Relay-V6
  - name: Proxy
    type: select
    proxies:
      - Node-1
rules:
  - IP-CIDR6,2001:db8:abcd::/48,DIRECT,no-resolve
  - MATCH,Proxy
"#
    );

    let v6_ok = validate_compiled_yaml(&ipv6_subnet_yaml, &["2001:db8:abcd::42".to_string()])
        .expect("valid YAML syntax");
    assert!(v6_ok.ok, "issues: {:?}", v6_ok.issues);

    // Non-matching IPv6 relay outside the `/48` prefix must be rejected.
    let v6_miss =
        validate_compiled_yaml(&ipv6_subnet_yaml, &["2001:db8:9999::42".to_string()])
            .expect("valid YAML syntax");
    assert!(!v6_miss.ok);
    assert!(
        v6_miss
            .errors()
            .iter()
            .any(|i| i.code == "missing_relay_direct_rule")
    );
}

#[test]
fn expand_group_match_rule_sanitizes_malformed_and_bare_domain_entries() {
    // Bare rule types or malformed tokens must be safely dropped instead of breaking `mihomo -t`.
    assert!(expand_group_match_rule("DOMAIN-SUFFIX", "G").is_empty());
    assert!(expand_group_match_rule("  domain-suffix  ", "G").is_empty());
    assert!(expand_group_match_rule("MATCH", "G").is_empty());
    assert!(expand_group_match_rule("MATCH,DIRECT", "G").is_empty());
    assert!(expand_group_match_rule("DOMAIN-SUFFIX,", "G").is_empty());
    assert!(expand_group_match_rule("UNKNOWN-TYPE,anthropic.com", "G").is_empty());
    assert!(expand_group_match_rule("https://anthropic.com/v1", "G").is_empty());

    // Bare valid domains auto-complete to DOMAIN-SUFFIX,<domain>,<group>.
    assert_eq!(
        expand_group_match_rule("anthropic.com", "G"),
        vec!["DOMAIN-SUFFIX,anthropic.com,G".to_string()]
    );
    assert_eq!(
        expand_group_match_rule("*.openai.com", "G"),
        vec!["DOMAIN-SUFFIX,openai.com,G".to_string()]
    );

    // Valid 2-part / 3-part / 4-part rules expand and normalize cleanly.
    assert_eq!(
        expand_group_match_rule("domain-suffix,claude.ai", "G"),
        vec!["DOMAIN-SUFFIX,claude.ai,G".to_string()]
    );
    assert_eq!(
        expand_group_match_rule("IP-CIDR,203.0.113.0/24,no-resolve", "G"),
        vec!["IP-CIDR,203.0.113.0/24,G,no-resolve".to_string()]
    );
    assert_eq!(
        expand_group_match_rule("DOMAIN,example.com,DIRECT", "G"),
        vec!["DOMAIN,example.com,DIRECT".to_string()]
    );

    // Global prepend/append rules also drop bare broken tokens like `"DOMAIN-SUFFIX"`.
    let mut cfg = AppConfig::default();
    cfg.rules_override.global_prepend_rules = vec![
        "DOMAIN-SUFFIX".to_string(),
        "DOMAIN,ok.example,DIRECT".to_string(),
    ];
    cfg.rules_override.global_append_rules = vec!["GEOIP".to_string()];
    let node = sample_node("n1", "Node-JP", 443, true);
    let group = MultiGroup {
        id: "g-ai".to_string(),
        name: "AI".to_string(),
        match_rules: vec!["DOMAIN-SUFFIX".to_string(), "anthropic.com".to_string()],
        member_node_ids: vec!["n1".to_string()],
        ..Default::default()
    };
    let ports = sample_ports();
    let empty = HashMap::new();
    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &[node],
        groups: &[group],
        relays: &[],
        controller_secret: "secret",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile ok");
    let compiled_rules: Vec<&str> = compiled.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(!compiled_rules.contains(&"DOMAIN-SUFFIX"));
    assert!(!compiled_rules.contains(&"GEOIP"));
    assert!(compiled_rules.contains(&"DOMAIN,ok.example,DIRECT"));
    assert!(compiled_rules.contains(&"DOMAIN-SUFFIX,anthropic.com,AI"));
}

#[test]
fn supports_logical_and_rules_and_honors_quic_and_domestic_direct_toggles() {
    assert!(is_plausible_global_rule(
        "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
    ));
    assert!(!is_plausible_global_rule("AND,((NETWORK,UDP),REJECT"));
    assert_eq!(
        expand_group_match_rule("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", "AI"),
        vec!["AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string()]
    );

    let mut cfg = AppConfig::default();
    cfg.dns.respect_rules = true;
    cfg.dns.proxy_server_nameserver.clear();
    cfg.rules_override.block_quic_udp_443 = false;
    cfg.rules_override.domestic_direct_enabled = false;
    cfg.rules_override
        .global_prepend_rules
        .push("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string());

    let ports = sample_ports();
    let nodes = vec![sample_node("n1", "Node-JP-01", 443, true)];
    let empty = HashMap::new();
    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &[],
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .unwrap();

    // respect_rules == true guarantees non-empty proxy-server-nameserver
    let ps_ns = compiled.value["dns"]["proxy-server-nameserver"]
        .as_sequence()
        .unwrap();
    assert!(!ps_ns.is_empty());

    let rules: Vec<&str> = compiled.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    // Explicit user global_prepend_rules logical rule passed through
    assert!(rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"));
    // Domestic direct rules disabled
    assert!(!rules.contains(&"DOMAIN-SUFFIX,cn,DIRECT"));
    assert!(!rules.contains(&"DOMAIN-SUFFIX,qq.com,DIRECT"));
}

#[test]
fn extract_mihomo_rule_target_and_static_validator_catch_unknown_rule_targets() {
    // Blank, comment, built-in actions, and SUB-RULE return None.
    assert_eq!(extract_mihomo_rule_target(""), None);
    assert_eq!(extract_mihomo_rule_target("   "), None);
    assert_eq!(extract_mihomo_rule_target("# DOMAIN-SUFFIX,openai.com,AI-Group"), None);
    assert_eq!(extract_mihomo_rule_target("DOMAIN-SUFFIX,cn,DIRECT"), None);
    assert_eq!(extract_mihomo_rule_target("DOMAIN-SUFFIX,cn,direct"), None);
    assert_eq!(extract_mihomo_rule_target("DOMAIN,ad.example,REJECT"), None);
    assert_eq!(extract_mihomo_rule_target("DOMAIN,ad.example,reject-drop"), None);
    assert_eq!(extract_mihomo_rule_target("DOMAIN,ok.example,PASS"), None);
    assert_eq!(extract_mihomo_rule_target("DOMAIN,ok.example,compatible"), None);
    assert_eq!(
        extract_mihomo_rule_target("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"),
        None
    );
    assert_eq!(
        extract_mihomo_rule_target("SUB-RULE,((DOMAIN,example.com)),sub-chain"),
        None
    );
    assert_eq!(
        extract_mihomo_rule_target("IP-CIDR,198.51.100.0/24,no-resolve"),
        None
    );

    // Standard, flag-suffixed, logical, and MATCH rules extract custom targets accurately.
    assert_eq!(
        extract_mihomo_rule_target("MATCH, AI-Group "),
        Some("AI-Group")
    );
    assert_eq!(
        extract_mihomo_rule_target("DOMAIN-SUFFIX, openai.com , AI-Group"),
        Some("AI-Group")
    );
    assert_eq!(
        extract_mihomo_rule_target("IP-CIDR,198.51.100.0/24,AI-Group,no-resolve"),
        Some("AI-Group")
    );
    assert_eq!(
        extract_mihomo_rule_target("IP-CIDR,198.51.100.0/24,AI-Group,src"),
        Some("AI-Group")
    );
    assert_eq!(
        extract_mihomo_rule_target("IP-CIDR,198.51.100.0/24,AI-Group,no-resolve,src"),
        Some("AI-Group")
    );
    assert_eq!(
        extract_mihomo_rule_target("AND,((NETWORK,TCP),(DST-PORT,443)),AI-Group"),
        Some("AI-Group")
    );

    // Static validator rejects rules referencing missing proxy-groups while accepting proxies,
    // proxy-groups, and built-in actions.
    let yaml_with_missing_target = r#"
proxies:
  - name: Node-1
    type: trojan
    server: 203.0.113.55
    port: 443
    password: demo
proxy-groups:
  - name: Main-Group
    type: select
    proxies:
      - Node-1
rules:
  - DOMAIN-SUFFIX,openai.com,Missing-Group
  - IP-CIDR,198.51.100.0/24,Node-1,no-resolve
  - DOMAIN,ads.example,REJECT-DROP
  - MATCH,Main-Group
"#;
    let report_bad = validate_compiled_yaml(yaml_with_missing_target, &[]).unwrap();
    assert!(!report_bad.ok);
    let unknown_errors: Vec<&StaticCheckIssue> = report_bad
        .errors()
        .into_iter()
        .filter(|i| i.code == "unknown_rule_target")
        .collect();
    assert_eq!(unknown_errors.len(), 1);
    assert!(unknown_errors[0].message.contains("Missing-Group"));

    let yaml_valid = r#"
proxies:
  - name: Node-1
    type: trojan
    server: 203.0.113.55
    port: 443
    password: demo
proxy-groups:
  - name: Main-Group
    type: select
    proxies:
      - Node-1
rules:
  - IP-CIDR,198.51.100.0/24,Node-1,no-resolve
  - DOMAIN,ads.example,REJECT-DROP
  - DOMAIN,pass.example,PASS
  - DOMAIN,compat.example,COMPATIBLE
  - MATCH,Main-Group
"#;
    let report_ok = validate_compiled_yaml(yaml_valid, &[]).unwrap();
    assert!(report_ok.ok, "unexpected issues: {:?}", report_ok.issues);
}

#[test]
fn custom_rules_only_skips_builtin_rules_and_ai_dns_while_respecting_user_match() {
    let mut cfg = AppConfig::default();
    cfg.preaccel.enabled = true;
    cfg.rules_override.custom_rules_only = true;
    cfg.rules_override.block_quic_udp_443 = true;
    cfg.rules_override.domestic_direct_enabled = true;
    cfg.rules_override.global_prepend_rules = vec![
        "DOMAIN-SUFFIX,custom-direct.test,DIRECT".to_string(),
    ];
    cfg.rules_override.global_append_rules = vec![
        "DOMAIN-SUFFIX,custom-proxy.test,AI-Sticky".to_string(),
        "MATCH,DIRECT".to_string(),
    ];
    cfg.dns
        .nameserver_policy
        .insert("+.mycorp.internal".to_string(), vec!["10.0.0.53".to_string()]);

    let nodes = vec![sample_node("n1", "Node-JP-01", 8443, false)];
    let groups = vec![MultiGroup {
        id: "g-ai".to_string(),
        name: "AI-Sticky".to_string(),
        mode: MultiGroupMode::StickyBest,
        match_rules: vec!["@ai_domains".to_string()],
        member_node_ids: vec!["n1".to_string()],
        active_node_id: Some("n1".to_string()),
        independent_routing: true,
        ..Default::default()
    }];
    let relays = vec![sample_relay("r1", "Relay-East", "203.0.113.10", 10)];
    let extra = vec!["DOMAIN,extra-prepend.test,DIRECT".to_string()];
    let ports = sample_ports();
    let empty = HashMap::new();

    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &relays,
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &extra,
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile custom_rules_only with explicit MATCH");
    assert!(compiled.validation.ok, "issues: {:?}", compiled.validation.issues);

    let rules: Vec<&str> = compiled.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();

    // Mandatory anti-loop, probe process bypass, private LAN direct, and user rules are preserved.
    assert!(rules.contains(&"IP-CIDR,203.0.113.10/32,DIRECT,no-resolve"));
    assert!(rules.iter().any(|r| r.starts_with("PROCESS-NAME,") && r.ends_with(",DIRECT")));
    assert!(rules.contains(&"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"));
    assert!(rules.contains(&"DOMAIN,extra-prepend.test,DIRECT"));
    assert!(rules.contains(&"DOMAIN-SUFFIX,custom-direct.test,DIRECT"));
    assert!(rules.contains(&"DOMAIN-SUFFIX,custom-proxy.test,AI-Sticky"));

    // Built-in QUIC block, non-LAN NetBIOS reject, group auto match_rules, and built-in domestic direct lists are skipped.
    assert!(!rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"));
    assert!(!rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,137)),REJECT"));
    assert!(!rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,138)),REJECT"));
    assert!(!rules.iter().any(|r| r.contains("openai.com")));
    assert!(!rules.contains(&"DOMAIN-SUFFIX,cn,DIRECT"));
    assert!(!rules.contains(&"DOMAIN-SUFFIX,baidu.com,DIRECT"));
    assert!(!rules.contains(&"GEOSITE,cn,DIRECT"));
    assert!(!rules.contains(&"GEOIP,CN,DIRECT,no-resolve"));

    // User's own `MATCH,DIRECT` is respected 100% (no duplicate `MATCH,AI-Sticky` appended).
    let match_rules: Vec<&&str> = rules
        .iter()
        .filter(|r| r.to_ascii_uppercase().starts_with("MATCH,"))
        .collect();
    assert_eq!(match_rules, vec![&"MATCH,DIRECT"]);

    // Built-in `AI_DNS_POLICY_DOMAINS` are NOT injected when `custom_rules_only == true`,
    // while user `nameserver_policy` and intranet anti-loop remain intact.
    let policy = compiled.value["dns"]["nameserver-policy"].as_mapping().unwrap();
    assert!(policy.get("+.mycorp.internal").is_some());
    assert!(policy.get("+.edu.cn").is_some());
    assert!(policy.get("+.openai.com").is_none());
    assert!(policy.get("+.anthropic.com").is_none());

    // When user omits `MATCH,...`, compiler appends fallback `MATCH,{match_target}` automatically.
    cfg.rules_override.global_append_rules =
        vec!["DOMAIN-SUFFIX,custom-proxy.test,AI-Sticky".to_string()];
    let compiled_fallback = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &relays,
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile custom_rules_only without explicit MATCH");
    let rules_fb: Vec<&str> = compiled_fallback.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(rules_fb.last().copied(), Some("MATCH,AI-Sticky"));
}

#[test]
fn inline_override_yaml_injects_rule_providers_validates_rule_set_and_rejects_invalid_yaml() {
    let mut cfg = AppConfig::default();
    // Verify inline YAML merge patch runs even when `override_mode == OverrideMode::Disabled`.
    cfg.rules_override.override_mode = OverrideMode::Disabled;
    cfg.rules_override.global_prepend_rules = vec![
        "RULE-SET,custom_direct,DIRECT".to_string(),
        "RULE-SET,missing_set,DIRECT".to_string(),
    ];
    cfg.rules_override.inline_override_yaml = Some(
        r#"
rule-providers:
  custom_direct:
    type: http
    behavior: domain
    url: https://example.invalid/direct.yaml
    path: ./ruleset/custom_direct.yaml
    interval: 86400
"#
        .to_string(),
    );

    let nodes = vec![sample_node("n1", "Node-SG-01", 8443, false)];
    let ports = sample_ports();
    let empty = HashMap::new();

    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &[],
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile with inline rule-providers override");
    assert!(
        !compiled.validation.ok,
        "undeclared RULE-SET provider must fail static validation (matching mihomo -t)"
    );
    assert!(compiled.value["rule-providers"]["custom_direct"].is_mapping());

    let errors = compiled.validation.errors();
    assert!(
        errors
            .iter()
            .any(|e| e.code == "missing_rule_provider" && e.message.contains("missing_set")),
        "expected missing_rule_provider error for `missing_set`, got: {errors:?}"
    );
    assert!(
        !errors
            .iter()
            .any(|e| e.code == "missing_rule_provider" && e.message.contains("custom_direct")),
        "defined provider `custom_direct` must not trigger error"
    );

    // Invalid YAML must be rejected cleanly with a Chinese diagnostic without panicking.
    cfg.rules_override.inline_override_yaml = Some("rule-providers: [\n  unclosed".to_string());
    let err = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &[],
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect_err("malformed inline YAML must fail");
    let msg = err.to_string();
    assert!(msg.contains("内联 YAML"), "unexpected error: {msg}");

    // Oversized (> 1 MiB) inline YAML must be rejected cleanly.
    cfg.rules_override.inline_override_yaml = Some(format!(
        "rules:\n  - {}\n",
        "x".repeat(crate::models::MAX_INLINE_OVERRIDE_YAML_BYTES + 32)
    ));
    let err_oversized = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &[],
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect_err("oversized inline YAML must fail");
    assert!(err_oversized.to_string().contains("1 MiB"));
}

#[test]
fn parse_bulk_rules_text_handles_yaml_bullets_quotes_comments_and_complex_rules() {
    let raw = r#"
# Top comment should be skipped
rules: # header comment

  - 'DOMAIN-SUFFIX,openai.com,AI-Group' # inline comment
  - "RULE-SET,private_cn,DIRECT" # provider rule
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT,no-resolve # geoip comment
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT # quic block
  - OR,((DOMAIN-SUFFIX,a.test),(GEOIP,CN,no-resolve)),PROXY
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT,no-resolve
  - NOT,((DST-PORT,80)),DIRECT
  - SUB-RULE,(NETWORK,TCP),sub-tcp-rules
  - DOMAIN-SUFFIX,openai.com,AI-Group
  - MATCH,DIRECT
  - INVALID-TYPE,foo,DIRECT
  - broken-line-without-comma
"#;

    let parsed = parse_bulk_rules_text(raw);
    assert_eq!(
        parsed.valid_rules,
        vec![
            "DOMAIN-SUFFIX,openai.com,AI-Group",
            "RULE-SET,private_cn,DIRECT",
            "GEOSITE,cn,DIRECT",
            "GEOIP,CN,DIRECT,no-resolve",
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
            "OR,((DOMAIN-SUFFIX,a.test),(GEOIP,CN,no-resolve)),PROXY",
            "NOT,((DST-PORT,80)),DIRECT",
            "SUB-RULE,(NETWORK,TCP),sub-tcp-rules",
            "MATCH,DIRECT",
        ]
    );
    assert_eq!(
        parsed.skipped_lines,
        vec![
            "- AND,((NETWORK,UDP),(DST-PORT,443)),REJECT,no-resolve",
            "- INVALID-TYPE,foo,DIRECT",
            "- broken-line-without-comma",
        ]
    );
}

#[test]
fn match_rule_whitespace_is_normalized_without_duplicate_match() {
    assert!(is_match_rule("MATCH,DIRECT"));
    assert!(is_match_rule("MATCH , DIRECT"));
    assert!(is_match_rule("  match , AI-Group  "));
    assert!(!is_match_rule("MATCH,"));
    assert!(!is_match_rule("MATCH,A,B"));
    assert!(!is_match_rule("DOMAIN-SUFFIX,example.com,DIRECT"));

    let bulk = parse_bulk_rules_text("  - 'MATCH , DIRECT'\n  - MATCH,DIRECT\n");
    assert_eq!(bulk.valid_rules, vec!["MATCH,DIRECT".to_string()]);
    assert!(bulk.skipped_lines.is_empty());

    let mut cfg = AppConfig::default();
    cfg.rules_override.custom_rules_only = true;
    cfg.rules_override.global_append_rules = vec!["MATCH , DIRECT".to_string()];
    let nodes = vec![sample_node("n1", "Node-JP-01", 8443, false)];
    let ports = sample_ports();
    let empty = HashMap::new();

    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &[],
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile with spaced MATCH");
    let rules: Vec<&str> = compiled.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let match_rules: Vec<&str> = rules.iter().copied().filter(|r| is_match_rule(r)).collect();
    assert_eq!(match_rules, vec!["MATCH,DIRECT"]);
    assert!(
        !compiled
            .validation
            .warnings()
            .iter()
            .any(|w| w.code == "missing_match_rule")
    );
}

#[test]
fn stage26_composite_and_regex_rule_parsing_matches_mihomo_real_grammar() {
    // 1. `has_balanced_parens` rejects juxtaposed `(A),(B)` where depth hits 0 before end.
    assert!(has_balanced_parens("((NETWORK,UDP),(DST-PORT,443))"));
    assert!(!has_balanced_parens("(NETWORK,UDP),(DST-PORT,443)"));
    assert!(!has_balanced_parens("((NETWORK,UDP),(DST-PORT,443)"));

    // 2. Logical rules with parenthesized or asymmetric target names (`AI (日本)`, `Node (2)`, `Node :)`).
    let rule_jp = "AND,((PROCESS-NAME,QQ.exe),(DST-PORT,15000)),AI (日本)";
    let rule_smile = "AND,((NETWORK,TCP),(DST-PORT,443)),Node :)";
    let rule_direct = "AND,((PROCESS-NAME,QQ.exe),(DST-PORT,15000)),DIRECT";
    assert!(is_plausible_global_rule(rule_jp));
    assert!(is_plausible_global_rule(rule_smile));
    assert!(is_plausible_global_rule(rule_direct));
    assert_eq!(extract_mihomo_rule_target(rule_jp), Some("AI (日本)"));
    assert_eq!(extract_mihomo_rule_target(rule_smile), Some("Node :)"));
    assert_eq!(extract_mihomo_rule_target(rule_direct), None);
    assert_eq!(
        rewrite_mihomo_rule_target(rule_jp, "Node (2)").as_deref(),
        Some("AND,((PROCESS-NAME,QQ.exe),(DST-PORT,15000)),Node (2)")
    );
    assert_eq!(
        rewrite_mihomo_rule_target(rule_smile, "AI (日本)").as_deref(),
        Some("AND,((NETWORK,TCP),(DST-PORT,443)),AI (日本)")
    );
    assert_eq!(
        expand_group_match_rule("AND,((PROCESS-NAME,QQ.exe),(DST-PORT,15000))", "AI (日本)"),
        vec!["AND,((PROCESS-NAME,QQ.exe),(DST-PORT,15000)),AI (日本)".to_string()]
    );
    assert_eq!(
        expand_group_match_rule(rule_jp, "Other"),
        vec![rule_jp.to_string()]
    );

    // 3. Invalid juxtaposed parens, single-layer NOT, empty AND, and top-level trailing flags
    //    must all be rejected so they never break `mihomo -t`.
    for invalid in [
        "AND,(NETWORK,UDP),(DST-PORT,443),DIRECT",
        "AND,((NETWORK,UDP),(DST-PORT,443)),DIRECT,no-resolve",
        "AND,((NETWORK,UDP),(DST-PORT,443)),DIRECT,src",
        "AND,((NETWORK,UDP),(DST-PORT,443)),no-resolve",
        "AND,(),DIRECT",
        "AND,((DOMAIN,a.com),()),DIRECT",
        "NOT,(DOMAIN,a.com),DIRECT",
    ] {
        assert!(
            !is_plausible_global_rule(invalid),
            "expected invalid global rule to be rejected: {invalid}"
        );
        assert_eq!(
            extract_mihomo_rule_raw_target(invalid),
            None,
            "expected raw target None for invalid rule: {invalid}"
        );
        assert_eq!(
            rewrite_mihomo_rule_target(invalid, "AI"),
            None,
            "expected rewrite None for invalid rule: {invalid}"
        );
        assert!(
            expand_group_match_rule(invalid, "AI").is_empty(),
            "expected expand_group_match_rule empty for invalid rule: {invalid}"
        );
    }

    // Sub-clause `no-resolve` inside double parens remains valid!
    let valid_inner_flag = "AND,((NETWORK,UDP),(DST-PORT,443),(GEOIP,CN,no-resolve)),DIRECT";
    assert!(is_plausible_global_rule(valid_inner_flag));
    assert_eq!(
        expand_group_match_rule(valid_inner_flag, "AI"),
        vec![valid_inner_flag.to_string()]
    );

    // 4. `*-REGEX` rules preserve commas inside `{1,3}` quantifiers and escaped `\(bar` parens.
    let regex_global = r"DOMAIN-REGEX,^a{1,3}\.com$,DIRECT";
    let regex_paren_escaped = r"PROCESS-NAME-REGEX,foo\(bar,AI (日本)";
    assert!(is_plausible_global_rule(regex_global));
    assert!(is_plausible_global_rule(regex_paren_escaped));
    assert_eq!(extract_mihomo_rule_raw_target(regex_global), Some("DIRECT"));
    assert_eq!(extract_mihomo_rule_target(regex_global), None);
    assert_eq!(
        extract_mihomo_rule_target(regex_paren_escaped),
        Some("AI (日本)")
    );
    assert_eq!(
        rewrite_mihomo_rule_target(regex_paren_escaped, "Node (2)").as_deref(),
        Some(r"PROCESS-NAME-REGEX,foo\(bar,Node (2)")
    );
    // Group match_rules with `{1,3}` quantifier and no target must append `,group_name` intact!
    assert_eq!(
        expand_group_match_rule(r"DOMAIN-REGEX,^a{1,3}\.com$", "AI (日本)"),
        vec![r"DOMAIN-REGEX,^a{1,3}\.com$,AI (日本)".to_string()]
    );
    assert_eq!(
        expand_group_match_rule(regex_global, "AI (日本)"),
        vec![regex_global.to_string()]
    );
    assert_eq!(
        expand_group_match_rule(r"DOMAIN-REGEX,^a{1,3}\.com$,AI (日本)", "AI (日本)"),
        vec![r"DOMAIN-REGEX,^a{1,3}\.com$,AI (日本)".to_string()]
    );

    // 5. `SUB-RULE` allows single-layer parens and MUST keep returning `None` for target
    //    extraction and rewriting to avoid false-positive `unknown_rule_target` errors.
    let sub_single = "SUB-RULE,(NETWORK,TCP),sub-tcp";
    let sub_double = "SUB-RULE,((DOMAIN,example.com)),sub-chain";
    assert!(is_plausible_global_rule(sub_single));
    assert!(is_plausible_global_rule(sub_double));
    assert_eq!(extract_mihomo_rule_raw_target(sub_single), None);
    assert_eq!(extract_mihomo_rule_target(sub_single), None);
    assert_eq!(rewrite_mihomo_rule_target(sub_single, "AI"), None);
    assert_eq!(extract_mihomo_rule_raw_target(sub_double), None);
    assert_eq!(rewrite_mihomo_rule_target(sub_double, "AI"), None);
}

#[test]
fn stage42_validator_detects_proxy_and_mixed_cycles_while_allowing_overseas_lb_relay_groups() {
    // 1. Pure proxy cycle `A -> B -> A` must trigger `group_cycle` error.
    let pure_proxy_cycle = r#"
proxies:
  - name: Proxy-A
    type: trojan
    server: a.example.test
    port: 443
    password: pw
    dialer-proxy: Proxy-B
  - name: Proxy-B
    type: trojan
    server: b.example.test
    port: 443
    password: pw
    dialer-proxy: Proxy-A
proxy-groups:
  - name: Main
    type: select
    proxies:
      - Proxy-A
rules:
  - MATCH,Main
"#;
    let r_proxy_cycle = validate_compiled_yaml(pure_proxy_cycle, &[]).unwrap();
    assert!(!r_proxy_cycle.ok);
    assert!(
        r_proxy_cycle
            .errors()
            .iter()
            .any(|i| i.code == "group_cycle"),
        "expected group_cycle for A -> B -> A, got: {:?}",
        r_proxy_cycle.issues
    );

    // 2. Mixed proxy-group cycle `A -> GroupG -> A` must trigger `group_cycle` error.
    let mixed_cycle = r#"
proxies:
  - name: Proxy-A
    type: trojan
    server: a.example.test
    port: 443
    password: pw
    dialer-proxy: GroupG
proxy-groups:
  - name: GroupG
    type: load-balance
    url: https://cp.cloudflare.com/generate_204
    proxies:
      - Proxy-A
rules:
  - MATCH,GroupG
"#;
    let r_mixed = validate_compiled_yaml(mixed_cycle, &[]).unwrap();
    assert!(!r_mixed.ok);
    assert!(
        r_mixed.errors().iter().any(|i| i.code == "group_cycle"),
        "expected group_cycle for A -> GroupG -> A, got: {:?}",
        r_mixed.issues
    );

    // 3. Pure proxy-group cycle `G1 -> G2 -> G1` continues to trigger `group_cycle`.
    let group_cycle = r#"
proxies:
  - name: Node-1
    type: trojan
    server: n1.example.test
    port: 443
    password: pw
proxy-groups:
  - name: G1
    type: select
    proxies:
      - G2
  - name: G2
    type: select
    proxies:
      - G1
rules:
  - MATCH,G1
"#;
    let r_group = validate_compiled_yaml(group_cycle, &[]).unwrap();
    assert!(!r_group.ok);
    assert!(r_group.errors().iter().any(|i| i.code == "group_cycle"));

    // 4. Overseas load-balance relay group using overseas probe URL and no top-level DIRECT rule
    //    for overseas relay servers MUST pass validation (`ok == true`).
    let overseas_lb_relay = r#"
proxies:
  - name: HK-1
    type: trojan
    server: hk1.overseas.test
    port: 8443
    password: pw
  - name: HK-2
    type: trojan
    server: hk2.overseas.test
    port: 8443
    password: pw
  - name: TW-Landing
    type: trojan
    server: tw.overseas.test
    port: 8443
    password: pw
    dialer-proxy: HK-Relay-LB
proxy-groups:
  - name: HK-Relay-LB
    type: load-balance
    strategy: consistent-hashing
    url: https://cp.cloudflare.com/generate_204
    interval: 300
    lazy: true
    proxies:
      - HK-1
      - HK-2
  - name: TW-Main
    type: select
    proxies:
      - TW-Landing
rules:
  - MATCH,TW-Main
"#;
    let r_overseas = validate_compiled_yaml(overseas_lb_relay, &[]).unwrap();
    assert!(
        r_overseas.ok,
        "overseas load-balance relay group must pass validation, got: {:?}",
        r_overseas.issues
    );
}

#[test]
fn non_lan_netbios_udp_137_138_rejected_after_private_lan_and_user_prepend_before_group_match() {
    let mut cfg = AppConfig::default();
    cfg.rules_override.custom_rules_only = false;
    cfg.rules_override.global_prepend_rules = vec![
        "DOMAIN,custom-before-netbios.test,DIRECT".to_string(),
    ];
    let nodes = vec![sample_node("n1", "Node-TW-01", 8443, false)];
    let groups = vec![MultiGroup {
        id: "g-ai".to_string(),
        name: "AI-Group".to_string(),
        mode: MultiGroupMode::StickyBest,
        match_rules: vec!["DOMAIN-SUFFIX,openai.com".to_string()],
        member_node_ids: vec!["n1".to_string()],
        active_node_id: Some("n1".to_string()),
        independent_routing: true,
        ..Default::default()
    }];
    let ports = sample_ports();
    let empty = HashMap::new();

    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile default rules with NetBIOS UDP 137/138 reject");
    assert!(compiled.validation.ok, "issues: {:?}", compiled.validation.issues);

    let rules: Vec<&str> = compiled.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();

    let pos_lan = rules
        .iter()
        .position(|r| *r == "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
        .expect("private LAN DIRECT must exist");
    let pos_user_prepend = rules
        .iter()
        .position(|r| *r == "DOMAIN,custom-before-netbios.test,DIRECT")
        .expect("user prepend rule must exist");
    let pos_udp_137 = rules
        .iter()
        .position(|r| *r == "AND,((NETWORK,UDP),(DST-PORT,137)),REJECT")
        .expect("UDP 137 NetBIOS REJECT rule must exist");
    let pos_udp_138 = rules
        .iter()
        .position(|r| *r == "AND,((NETWORK,UDP),(DST-PORT,138)),REJECT")
        .expect("UDP 138 NetBIOS REJECT rule must exist");
    let pos_group_rule = rules
        .iter()
        .position(|r| *r == "DOMAIN-SUFFIX,openai.com,AI-Group")
        .expect("group match rule must exist");
    let pos_match = rules
        .iter()
        .position(|r| r.starts_with("MATCH,"))
        .expect("MATCH rule must exist");

    assert!(pos_lan < pos_udp_137, "private LAN must precede NetBIOS reject");
    assert!(pos_user_prepend < pos_udp_137, "user prepend must precede NetBIOS reject");
    assert!(pos_udp_137 < pos_udp_138);
    assert!(pos_udp_138 < pos_group_rule, "NetBIOS reject must precede group rules");
    assert!(pos_udp_138 < pos_match, "NetBIOS reject must precede MATCH");
    if let Some(pos_qq) = rules.iter().position(|r| *r == "PROCESS-NAME,QQ.exe,DIRECT") {
        assert!(
            pos_udp_138 < pos_qq,
            "NetBIOS UDP 137/138 reject must precede automatic IM process DIRECT rules"
        );
    }
    assert!(
        !rules.iter().any(|r| r.contains("(NETWORK,TCP),(DST-PORT,137)")
            || r.contains("(NETWORK,TCP),(DST-PORT,138)")),
        "TCP 137/138 must never be rejected"
    );
    assert!(
        !rules.iter().any(|r| r.contains("(IP-CIDR,198.18.")),
        "standard 198.18.0.1/16 Fake-IP range must not emit redundant pre-LAN private CIDR rules"
    );
}

#[test]
fn custom_rfc1918_fake_ip_range_inserts_pre_lan_netbios_udp_137_138_reject_and_respects_custom_only() {
    let mut cfg = AppConfig::default();
    cfg.dns.enable = true;
    cfg.dns.mode = crate::models::DnsMode::FakeIp;
    cfg.dns.fake_ip_range = "10.20.0.1/16".to_string();
    cfg.rules_override.custom_rules_only = false;
    let nodes = vec![sample_node("n1", "Node-TW-01", 8443, false)];
    let groups = vec![MultiGroup {
        id: "g-ai".to_string(),
        name: "AI-Group".to_string(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["n1".to_string()],
        active_node_id: Some("n1".to_string()),
        ..Default::default()
    }];
    let ports = sample_ports();
    let empty = HashMap::new();

    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile custom RFC1918 Fake-IP range");
    assert!(compiled.validation.ok, "issues: {:?}", compiled.validation.issues);

    let rules: Vec<&str> = compiled.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let pos_custom_137 = rules
        .iter()
        .position(|r| *r == "AND,((NETWORK,UDP),(DST-PORT,137),(IP-CIDR,10.20.0.0/16,no-resolve)),REJECT")
        .expect("custom RFC1918 Fake-IP UDP 137 reject must exist");
    let pos_custom_138 = rules
        .iter()
        .position(|r| *r == "AND,((NETWORK,UDP),(DST-PORT,138),(IP-CIDR,10.20.0.0/16,no-resolve)),REJECT")
        .expect("custom RFC1918 Fake-IP UDP 138 reject must exist");
    let pos_lan_10 = rules
        .iter()
        .position(|r| *r == "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
        .expect("10.0.0.0/8 LAN DIRECT must exist");
    assert!(
        pos_custom_137 < pos_lan_10 && pos_custom_138 < pos_lan_10,
        "custom RFC1918 Fake-IP NetBIOS reject must precede generic 10.0.0.0/8 LAN DIRECT"
    );

    // custom_rules_only must omit both pre-LAN and generic NetBIOS rules.
    cfg.rules_override.custom_rules_only = true;
    let compiled_custom_only = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile custom_rules_only");
    let custom_only_rules: Vec<&str> = compiled_custom_only.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !custom_only_rules
            .iter()
            .any(|r| r.contains("(DST-PORT,137)") || r.contains("(DST-PORT,138)")),
        "custom_rules_only must not emit automatic NetBIOS reject rules"
    );
}

#[test]
fn custom_rfc1918_fake_ip_netbios_reject_survives_inline_yaml_override_and_recomputes_dns() {
    let mut cfg = AppConfig::default();
    cfg.dns.enable = true;
    cfg.dns.mode = crate::models::DnsMode::FakeIp;
    cfg.dns.fake_ip_range = "10.20.0.1/16".to_string();
    cfg.rules_override.custom_rules_only = false;
    cfg.rules_override.inline_override_yaml = Some("log-level: info\n".to_string());
    let nodes = vec![sample_node("n1", "Node-TW-01", 8443, false)];
    let groups = vec![MultiGroup {
        id: "g-ai".to_string(),
        name: "AI-Group".to_string(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["n1".to_string()],
        active_node_id: Some("n1".to_string()),
        ..Default::default()
    }];
    let ports = sample_ports();
    let empty = HashMap::new();

    // Case 1: unrelated inline YAML override must NOT push 10.20.0.0/16 NetBIOS reject behind 10/8 DIRECT.
    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile with unrelated inline YAML override");
    assert!(compiled.validation.ok, "issues: {:?}", compiled.validation.issues);
    let rules: Vec<&str> = compiled.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let pos_137 = rules
        .iter()
        .position(|r| *r == "AND,((NETWORK,UDP),(DST-PORT,137),(IP-CIDR,10.20.0.0/16,no-resolve)),REJECT")
        .expect("10.20.0.0/16 UDP 137 reject must remain present after inline override");
    let pos_138 = rules
        .iter()
        .position(|r| *r == "AND,((NETWORK,UDP),(DST-PORT,138),(IP-CIDR,10.20.0.0/16,no-resolve)),REJECT")
        .expect("10.20.0.0/16 UDP 138 reject must remain present after inline override");
    let pos_lan_10 = rules
        .iter()
        .position(|r| *r == "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
        .expect("10.0.0.0/8 LAN DIRECT must exist");
    assert!(
        pos_137 < pos_lan_10 && pos_138 < pos_lan_10,
        "10.20.0.0/16 NetBIOS reject must still precede 10.0.0.0/8 LAN DIRECT after inline override (got 137={pos_137}, 138={pos_138}, lan10={pos_lan_10})"
    );

    // Case 2: inline override changing `dns.fake-ip-range` to 172.20.0.1/16 must recompute rules
    // and drop stale 10.20.0.0/16 entries.
    cfg.rules_override.inline_override_yaml = Some("dns:\n  fake-ip-range: 172.20.0.1/16\n".to_string());
    let compiled_retargeted = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile with overridden fake-ip-range");
    let retargeted_rules: Vec<&str> = compiled_retargeted.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !retargeted_rules.iter().any(|r| r.contains("10.20.0.0/16")),
        "stale 10.20.0.0/16 NetBIOS reject must be removed when override switches fake-ip-range"
    );
    let pos_172_137 = retargeted_rules
        .iter()
        .position(|r| *r == "AND,((NETWORK,UDP),(DST-PORT,137),(IP-CIDR,172.20.0.0/16,no-resolve)),REJECT")
        .expect("recomputed 172.20.0.0/16 UDP 137 reject must exist");
    let pos_lan_172 = retargeted_rules
        .iter()
        .position(|r| *r == "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve")
        .expect("172.16.0.0/12 LAN DIRECT must exist");
    assert!(pos_172_137 < pos_lan_172);

    // Case 3: inline override switching DNS to redir-host must drop private Fake-IP pre-LAN rejects.
    cfg.rules_override.inline_override_yaml = Some("dns:\n  enhanced-mode: redir-host\n".to_string());
    let compiled_redir = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile with redir-host override");
    let redir_rules: Vec<&str> = compiled_redir.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !redir_rules.iter().any(|r| r.contains("10.20.0.0/16")),
        "private Fake-IP NetBIOS reject must be dropped when override disables Fake-IP mode"
    );

    // Case 4 (R5 P2-08): when override explicitly replaces top-level `rules` AND switches
    // fake-ip-range, user-authored rules mentioning the old range MUST NOT be deleted while
    // new range NetBIOS rejects are still prepended before LAN DIRECT rules.
    cfg.rules_override.inline_override_yaml = Some(
        "dns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 172.20.0.1/16\nrules:\n  - AND,((NETWORK,UDP),(DST-PORT,137),(IP-CIDR,10.20.0.0/16,no-resolve)),REJECT\n  - MATCH,DIRECT\n"
            .to_string(),
    );
    let compiled_explicit = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile with explicit rules + retargeted fake-ip-range");
    let explicit_rules: Vec<&str> = compiled_explicit.value["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        explicit_rules.contains(
            &"AND,((NETWORK,UDP),(DST-PORT,137),(IP-CIDR,10.20.0.0/16,no-resolve)),REJECT"
        ),
        "user-authored rule in explicit override `rules:` must not be stripped by stale-range cleanup"
    );
    let pos_new_172 = explicit_rules
        .iter()
        .position(|r| {
            *r == "AND,((NETWORK,UDP),(DST-PORT,137),(IP-CIDR,172.20.0.0/16,no-resolve)),REJECT"
        })
        .expect("new 172.20.0.0/16 UDP 137 reject must be prepended");
    let pos_explicit_lan_172 = explicit_rules
        .iter()
        .position(|r| *r == "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve")
        .expect("172.16.0.0/12 LAN DIRECT must exist");
    assert!(pos_new_172 < pos_explicit_lan_172);
}

#[test]
fn missing_rule_provider_nested_logical_rules_fail_validation_and_repair_cleanly() {
    use crate::core_adapter::config_compiler::{
        DanglingRuleKind, DanglingRuleRepairAction, audit_dangling_global_rules,
        format_static_validation_summary_zh, repair_dangling_global_rules,
    };

    let mut cfg = AppConfig::default();
    cfg.rules_override.global_prepend_rules = vec![
        "RULE-SET,private,DIRECT".to_string(),
        "RULE-SET,ads,REJECT".to_string(),
        "AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,non-cn)),REJECT".to_string(),
        "OR,(( RULE-SET , spaced_set ),(DOMAIN-SUFFIX,ok.example)),DIRECT".to_string(),
        "RULE-SET,declared_ok,DIRECT".to_string(),
        "DOMAIN-SUFFIX,keep-me.example,DIRECT".to_string(),
    ];
    cfg.rules_override.inline_override_yaml = Some(
        "rule-providers:\n  declared_ok:\n    type: http\n    behavior: domain\n    url: https://example.invalid/ok.yaml\n    path: ./ruleset/ok.yaml\n"
            .to_string(),
    );

    let nodes = vec![sample_node("n1", "Node-TW-01", 8443, false)];
    let ports = sample_ports();
    let empty = HashMap::new();

    // 1. Static validation MUST fail (`ok == false`) with `missing_rule_provider` errors for
    //    `private`, `ads`, `non-cn`, and `spaced_set`, while passing `declared_ok`.
    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &[],
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile config with undeclared rule-sets");
    assert!(!compiled.validation.ok);
    let errors = compiled.validation.errors();
    for missing in ["private", "ads", "non-cn", "spaced_set"] {
        assert!(
            errors
                .iter()
                .any(|e| e.code == "missing_rule_provider" && e.message.contains(missing)),
            "expected missing_rule_provider error for `{missing}`, got: {errors:?}"
        );
    }
    assert!(
        !errors
            .iter()
            .any(|e| e.code == "missing_rule_provider" && e.message.contains("declared_ok")),
        "declared provider must not trigger missing_rule_provider error"
    );
    let summary = format_static_validation_summary_zh(&compiled.validation, None);
    assert!(
        summary.contains("RULE-SET") && summary.contains("rule-providers") && summary.contains("private"),
        "expected Chinese summary mentioning RULE-SET and rule-providers, got: {summary}"
    );

    // 2. Audit MUST detect all 4 undeclared RULE-SET rules (top-level + nested) and skip `declared_ok`.
    let audit = audit_dangling_global_rules(&cfg, &[], &nodes);
    assert_eq!(audit.total_dangling, 4);
    assert_eq!(audit.missing_rule_provider_count, 4);
    assert!(
        audit
            .groups
            .iter()
            .all(|g| g.kind == DanglingRuleKind::MissingRuleProvider)
    );
    assert!(audit.groups.iter().any(|g| g.target == "RULE-SET:non-cn"));
    assert!(audit.groups.iter().any(|g| g.target == "RULE-SET:spaced_set"));

    // 3. Repair (even in RewriteToGroup mode!) MUST remove undeclared RULE-SET rules while
    //    preserving `RULE-SET,declared_ok,DIRECT` and normal rules.
    let mut cfg_rw = cfg.clone();
    let rep = repair_dangling_global_rules(
        &mut cfg_rw,
        &[],
        &nodes,
        DanglingRuleRepairAction::RewriteToGroup {
            target_group: "🐱 猫猫云梯".to_string(),
        },
        None,
    );
    assert_eq!(rep.removed_count, 4);
    assert_eq!(rep.rewritten_count, 0);
    assert_eq!(
        cfg_rw.rules_override.global_prepend_rules,
        vec![
            "RULE-SET,declared_ok,DIRECT".to_string(),
            "DOMAIN-SUFFIX,keep-me.example,DIRECT".to_string(),
        ]
    );
    assert_eq!(audit_dangling_global_rules(&cfg_rw, &[], &nodes).total_dangling, 0);
    let recompiled = compile_mihomo_config(&CompileInput {
        config: &cfg_rw,
        nodes: &nodes,
        groups: &[],
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("recompile after repair");
    assert!(recompiled.validation.ok, "repaired config must pass static validation");
}

#[test]
fn three_to_six_cloud_lb_avoid_subpools_preserve_global_preaccel_topology_bindings() {
    use crate::core_adapter::config_compiler::CompiledDialerBinding;
    use crate::models::{PreAccelDispatchStrategy, PreAccelLbStrategy, PreAccelRelay};

    for cloud_count in [3usize, 4, 6] {
        let mut cfg = AppConfig::default();
        cfg.preaccel.enabled = true;
        cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::LoadBalance;
        cfg.preaccel.lb_strategy = PreAccelLbStrategy::RoundRobin;
        cfg.preaccel.active_relay_id = None;

        let relays: Vec<PreAccelRelay> = (0..cloud_count)
            .map(|idx| PreAccelRelay {
                id: format!("r-cloud-{idx}"),
                name: format!("国内云-{idx}"),
                protocol: "anytls".to_string(),
                server: format!("198.51.100.{}", 10 + idx),
                port: 443,
                password: format!("pass-{idx}"),
                enabled: true,
                priority: (idx + 1) as i32,
                ..Default::default()
            })
            .collect();
        let mut node = sample_node("n-tw-1", "TW-Node-01", 8443, false);
        node.preaccel_eligible = true;
        let nodes = vec![node];
        // Also include a user group with the exact name of an avoid sub-pool to verify P1-1 collision protection!
        let groups = vec![MultiGroup {
            id: "g-collide".to_string(),
            name: "⚖️ 预加速避让 · 国内云-0".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-tw-1".to_string()],
            active_node_id: Some("n-tw-1".to_string()),
            ..Default::default()
        }];
        let ports = sample_ports();
        let empty = HashMap::new();

        let compiled = compile_mihomo_config(&CompileInput {
            config: &cfg,
            nodes: &nodes,
            groups: &groups,
            relays: &relays,
            controller_secret: "0123456789abcdef0123456789abcdef",
            allocated_ports: &ports,
            extra_prepend_rules: &[],
            extra_fake_ip_filters: &[],
            group_filtered_members: &empty,
        })
        .expect("compile 3..6 cloud LB with avoid sub-pools");

        assert!(
            compiled.validation.ok,
            "cloud_count={cloud_count} validation must pass, issues={:?}",
            compiled.validation.issues
        );
        assert_eq!(
            compiled.topology.bindings.get("n-tw-1"),
            Some(&CompiledDialerBinding::GlobalPreAccel),
            "cloud_count={cloud_count} MUST preserve CompiledDialerBinding::GlobalPreAccel, got {:?}",
            compiled.topology.bindings.get("n-tw-1")
        );
    }
}

#[test]
fn group_match_rules_missing_rule_provider_skips_safely_and_invalid_provider_or_clause_rejected() {
    // 1. MultiGroup.match_rules referencing an undeclared RULE-SET is skipped with a warning
    //    instead of deadlocking startup (P1-2).
    let mut cfg = AppConfig::default();
    let nodes = vec![sample_node("n1", "Node-TW-01", 8443, false)];
    let groups = vec![MultiGroup {
        id: "g-ai".to_string(),
        name: "AI-Group".to_string(),
        mode: MultiGroupMode::StickyBest,
        match_rules: vec![
            "RULE-SET,undeclared_set".to_string(),
            "DOMAIN-SUFFIX,openai.com".to_string(),
        ],
        member_node_ids: vec!["n1".to_string()],
        active_node_id: Some("n1".to_string()),
        independent_routing: true,
        ..Default::default()
    }];
    let ports = sample_ports();
    let empty = HashMap::new();
    let compiled = compile_mihomo_config(&CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &[],
        controller_secret: "0123456789abcdef0123456789abcdef",
        allocated_ports: &ports,
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: &empty,
    })
    .expect("compile group with undeclared RULE-SET");
    assert!(compiled.validation.ok, "issues: {:?}", compiled.validation.issues);
    assert!(
        compiled
            .validation
            .issues
            .iter()
            .any(|i| i.code == "skipped_group_missing_rule_provider"),
        "expected skipped_group_missing_rule_provider warning, got {:?}",
        compiled.validation.issues
    );

    // 2. Non-mapping `rule-providers.ads: "https://..."` MUST fail validation with `invalid_rule_provider` (P1-3).
    let bad_rp_yaml = r#"
proxies:
  - name: N1
    type: trojan
    server: n1.example.test
    port: 443
    password: pw
proxy-groups:
  - name: Main
    type: select
    proxies: [N1]
rule-providers:
  ads: "https://example.invalid/ads.yaml"
rules:
  - RULE-SET,ads,REJECT
  - MATCH,Main
"#;
    let r_bad_rp = validate_compiled_yaml(bad_rp_yaml, &[]).unwrap();
    assert!(!r_bad_rp.ok);
    assert!(r_bad_rp.errors().iter().any(|e| e.code == "invalid_rule_provider"));
    assert!(r_bad_rp.errors().iter().any(|e| e.code == "missing_rule_provider"));

    // 3. Leaf logical clause containing a target action (`AND,((RULE-SET,ads,REJECT)),DIRECT`) is rejected (P1-3).
    assert!(!is_plausible_global_rule("AND,((RULE-SET,ads,REJECT),(DST-PORT,443)),DIRECT"));
    assert!(!is_plausible_global_rule("AND,((MATCH,DIRECT)),DIRECT"));
    assert!(is_plausible_global_rule("AND,((RULE-SET,ads),(DST-PORT,443)),DIRECT"));
    assert!(is_plausible_global_rule(r"AND,((DOMAIN-REGEX,^a{1,3}\.com$),(DST-PORT,443)),DIRECT"));

    // 4. Duplicate proxy/group names fail static validation (P1-1).
    let dup_yaml = r#"
proxies:
  - name: DupName
    type: trojan
    server: n1.example.test
    port: 443
    password: pw
proxy-groups:
  - name: DupName
    type: select
    proxies: [DupName]
rules:
  - MATCH,DupName
"#;
    let r_dup = validate_compiled_yaml(dup_yaml, &[]).unwrap();
    assert!(!r_dup.ok);
    assert!(r_dup.errors().iter().any(|e| e.code == "duplicate_proxy_or_group_name"));
    let _ = &mut cfg;
}
