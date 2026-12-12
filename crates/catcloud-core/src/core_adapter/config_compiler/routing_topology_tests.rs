use crate::core_adapter::config_compiler::{
    CompileInput, CompiledCoreConfig, CompiledDialerBinding, PREACCEL_AFFINITY_GROUP_PREFIX,
    compile_mihomo_config,
};
use crate::core_adapter::port_guard::AllocatedPorts;
use crate::models::{
    AppConfig, ChainDialerTarget, FallbackPolicy, MultiGroup, MultiGroupMode, MultiGroupState,
    PreAccelRelay, ProxyNode,
};
use std::collections::HashMap;

fn node(id: &str, name: &str) -> ProxyNode {
    ProxyNode {
        id: id.into(),
        sub_id: "fixture".into(),
        name: name.into(),
        protocol: "trojan".into(),
        server: "203.0.113.50".into(),
        port: 8443,
        raw_config: serde_json::json!({"password": "fixture"}),
        region_code: "JP".into(),
        multiplier: 1.0,
        is_443_native: false,
        entry_is_cn: None,
        entry_direct_verified: false,
        preaccel_eligible: true,
        preaccel_override: None,
        affinity_relay_ids: Vec::new(),
        chain_dialer: None,
        tags: Vec::new(),
        enabled: true,
    }
}

fn group(id: &str, name: &str, members: &[&str]) -> MultiGroup {
    MultiGroup {
        id: id.into(),
        name: name.into(),
        member_node_ids: members.iter().map(|member| (*member).into()).collect(),
        ..Default::default()
    }
}

fn chained(id: &str, name: &str, group_id: &str) -> ProxyNode {
    let mut landing = node(id, name);
    landing.chain_dialer = Some(ChainDialerTarget::Group {
        group_id: group_id.into(),
    });
    landing
}

fn compile(
    config: &AppConfig,
    nodes: &[ProxyNode],
    groups: &[MultiGroup],
    relays: &[PreAccelRelay],
    filtered: &HashMap<String, Vec<String>>,
) -> CompiledCoreConfig {
    compile_mihomo_config(&CompileInput {
        config,
        nodes,
        groups,
        relays,
        controller_secret: "topology-test-fixture",
        allocated_ports: &AllocatedPorts {
            bind_host: "127.0.0.1".into(),
            mixed_port: 27890,
            controller_port: 29090,
            dns_port: 21053,
            shifted: Vec::new(),
        },
        extra_prepend_rules: &[],
        extra_fake_ip_filters: &[],
        group_filtered_members: filtered,
    })
    .expect("compile routing topology fixture")
}

fn config() -> AppConfig {
    let mut config = AppConfig::default();
    config.preaccel.enabled = false;
    config.active_group_id = Some("business".into());
    config
}

#[test]
fn unique_names_and_immediate_bindings_survive_nested_and_legacy_chains() {
    let root = node("root", "Shared");
    let mut front = node("front", "Shared");
    front.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "root".into(),
    });
    let landing = chained("landing", "Landing", "front-pool");
    let mut legacy = node("legacy", "Legacy");
    legacy.raw_config["dialer-proxy"] = "Shared".into();
    let mut outer = node("outer", "Outer");
    outer.raw_config["dialer-proxy"] = "Landing".into();
    let groups = [
        group("front-pool", "Shared", &["front"]),
        group(
            "business",
            "Business",
            &["outer", "landing", "outer", "REJECT", "DIRECT"],
        ),
    ];
    let compiled = compile(
        &config(),
        &[root, front, landing, legacy, outer],
        &groups,
        &[],
        &HashMap::new(),
    );
    assert!(compiled.validation.ok, "{:?}", compiled.validation.issues);
    let topology = compiled.topology;
    assert_eq!(topology.node_names["root"], "Shared (2)");
    assert_eq!(topology.node_names["front"], "Shared (3)");
    assert_eq!(topology.group_names["front-pool"], "Shared");
    assert_eq!(topology.group_members["front-pool"], ["front"]);
    assert_eq!(topology.group_members["business"], ["outer", "landing"]);
    assert!(topology.chain_only_group_ids.contains("front-pool"));
    assert!(topology.select_group_ids.contains("business"));
    assert_eq!(topology.bindings["root"], CompiledDialerBinding::Direct);
    assert_eq!(
        topology.bindings["front"],
        CompiledDialerBinding::ChainNode {
            node_id: "root".into(),
            proxy_name: "Shared (2)".into(),
        }
    );
    assert_eq!(
        topology.bindings["outer"],
        CompiledDialerBinding::ChainNode {
            node_id: "landing".into(),
            proxy_name: "Landing".into(),
        }
    );
    assert_eq!(
        topology.bindings["landing"],
        CompiledDialerBinding::ChainGroup {
            group_id: "front-pool".into(),
            group_name: "Shared".into(),
            is_select_group: true,
        }
    );
    assert_eq!(topology.bindings["legacy"], topology.bindings["landing"]);
    assert_eq!(
        topology.chain_group_dependents["front-pool"],
        ["landing", "legacy"]
    );
}

#[test]
fn valid_load_balance_and_independent_business_group_keep_distinct_roles() {
    let nodes = [
        node("relay", "Relay"),
        chained("landing-lb", "Landing-LB", "front-lb"),
        chained("landing-dual", "Landing-Dual", "dual"),
    ];
    let mut balanced = group("front-lb", "Front-LB", &["relay"]);
    balanced.mode = MultiGroupMode::LoadBalanceRoundRobin;
    let mut dual = group("dual", "Dual", &["relay"]);
    dual.independent_routing = true;
    let business = group("business", "Business", &["landing-lb", "landing-dual"]);
    let compiled = compile(
        &config(),
        &nodes,
        &[balanced, dual, business],
        &[],
        &HashMap::new(),
    );
    assert!(compiled.validation.ok, "{:?}", compiled.validation.issues);
    let topology = compiled.topology;
    assert_eq!(topology.group_members["front-lb"], ["relay"]);
    assert_eq!(topology.group_members["dual"], ["relay"]);
    assert!(!topology.select_group_ids.contains("front-lb"));
    assert!(topology.select_group_ids.contains("dual"));
    assert!(topology.chain_only_group_ids.contains("front-lb"));
    assert!(!topology.chain_only_group_ids.contains("dual"));
    for (node_id, group_id, group_name, is_select_group) in [
        ("landing-lb", "front-lb", "Front-LB", false),
        ("landing-dual", "dual", "Dual", true),
    ] {
        assert_eq!(
            topology.bindings[node_id],
            CompiledDialerBinding::ChainGroup {
                group_id: group_id.into(),
                group_name: group_name.into(),
                is_select_group,
            }
        );
        assert_eq!(topology.chain_group_dependents[group_id], [node_id]);
    }
}

#[test]
fn unmet_front_references_do_not_become_direct_or_publish_dependents() {
    let relay = node("healthy", "Healthy");
    let mut disabled = node("disabled", "Disabled");
    disabled.enabled = false;
    let mut no_node = node("no-node", "No-Node");
    no_node.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "disabled".into(),
    });
    let mut legacy = node("legacy", "Legacy");
    legacy.raw_config["dialer-proxy"] = "Disabled".into();
    let mut direct = node("direct", "Native");
    direct.raw_config["dialer-proxy"] = "DIRECT".into();
    let mut reject = node("reject", "Not-Native");
    reject.raw_config["dialer-proxy"] = "REJECT".into();
    let mut open = group("open", "Open", &["healthy"]);
    open.state = MultiGroupState::CircuitOpen;
    open.fallback_policy = FallbackPolicy::StrictCircuitBreak;
    let mut filtered = group("filtered", "Filtered", &["healthy"]);
    filtered.mode = MultiGroupMode::ConditionalPool;
    let compiled = compile(
        &config(),
        &[
            relay,
            disabled,
            no_node,
            legacy,
            direct,
            reject,
            chained("no-open", "No-Open", "open"),
            chained("no-filtered", "No-Filtered", "filtered"),
            chained("no-member", "No-Member", "offline"),
        ],
        &[open, filtered, group("offline", "Offline", &["disabled"])],
        &[],
        &HashMap::from([("filtered".to_owned(), Vec::new())]),
    );
    let topology = compiled.topology;
    assert!(!topology.node_names.contains_key("disabled"));
    assert_eq!(topology.bindings["direct"], CompiledDialerBinding::Direct);
    for id in [
        "no-node",
        "legacy",
        "reject",
        "no-open",
        "no-filtered",
        "no-member",
    ] {
        assert!(matches!(
            &topology.bindings[id],
            CompiledDialerBinding::Unresolved { reason } if !reason.is_empty()
        ));
    }
    for id in ["open", "filtered", "offline"] {
        assert!(topology.group_members[id].is_empty());
        assert!(!topology.chain_group_dependents.contains_key(id));
    }
}

#[test]
fn pruned_empty_front_pool_does_not_borrow_but_unpruned_dynamic_pool_still_works() {
    let mut config = config();
    config.core_runtime.compile_all_nodes = false;
    let mut nodes = vec![
        chained("landing", "Landing", "dynamic"),
        node("independent", "Independent"),
    ];
    nodes.extend((0..40).map(|index| node(&format!("unused-{index}"), &format!("Unused-{index}"))));
    let mut independent = group("split", "Split", &["independent"]);
    independent.independent_routing = true;
    let mut dynamic = group("dynamic", "Dynamic", &[]);
    dynamic.mode = MultiGroupMode::ConditionalPool;
    let groups = [
        dynamic,
        group("business", "Business", &["landing"]),
        independent,
    ];
    let pruned = compile(&config, &nodes, &groups, &[], &HashMap::new());
    assert_eq!(pruned.stats.total_proxies, 2);
    assert!(pruned.topology.group_members["dynamic"].is_empty());
    assert!(matches!(
        &pruned.topology.bindings["landing"],
        CompiledDialerBinding::Unresolved { .. }
    ));
    let small = compile(&config, &nodes[..2], &groups, &[], &HashMap::new());
    assert_eq!(small.topology.group_members["dynamic"], ["independent"]);
    assert!(matches!(
        &small.topology.bindings["landing"],
        CompiledDialerBinding::ChainGroup { group_id, is_select_group: true, .. }
            if group_id == "dynamic"
    ));
}

#[test]
fn override_reindexes_final_bindings_group_types_members_and_name_collisions() {
    let mut config = config();
    config.rules_override.inline_override_yaml = Some(
        r#"
proxies:
  - {name: Kept, type: trojan, server: 203.0.113.50, port: 8443, password: fixture}
  - {name: Rebound, type: trojan, dialer-proxy: New-Pool}
  - {name: Retained, type: trojan, dialer-proxy: Old-Pool}
  - {name: Twice, type: trojan}
  - {name: Twice, type: trojan}
  - {name: Cross-Section, type: trojan}
proxy-groups:
  - {name: Business, type: select, proxies: [Rebound, Retained, Removed, Twice, Cross-Section]}
  - {name: Old-Pool, type: select, proxies: [DIRECT, REJECT]}
  - {name: New-Pool, type: load-balance, proxies: [Kept, Kept]}
  - {name: Cross-Section, type: select, proxies: [Kept]}
rules:
  - DOMAIN-SUFFIX,override.test,New-Pool
  - MATCH,Business
"#
        .into(),
    );
    let nodes = [
        node("kept", "Kept"),
        chained("rebound", "Rebound", "old"),
        chained("retained", "Retained", "old"),
        node("removed", "Removed"),
        node("twice", "Twice"),
        node("cross", "Cross-Section"),
    ];
    let groups = [
        group("business", "Business", &["rebound", "retained"]),
        group("old", "Old-Pool", &["kept"]),
        group("new", "New-Pool", &["removed"]),
    ];
    let compiled = compile(&config, &nodes, &groups, &[], &HashMap::new());
    let topology = compiled.topology;
    assert_eq!(topology.group_members["business"], ["rebound", "retained"]);
    assert_eq!(topology.group_members["new"], ["kept"]);
    assert!(!topology.select_group_ids.contains("new"));
    assert!(!topology.chain_only_group_ids.contains("new"));
    assert_eq!(topology.chain_group_dependents["new"], ["rebound"]);
    assert!(!topology.chain_group_dependents.contains_key("old"));
    assert_eq!(
        topology.bindings["rebound"],
        CompiledDialerBinding::ChainGroup {
            group_id: "new".into(),
            group_name: "New-Pool".into(),
            is_select_group: false,
        }
    );
    for id in ["removed", "twice", "cross", "retained"] {
        assert!(matches!(
            &topology.bindings[id],
            CompiledDialerBinding::Unresolved { .. }
        ));
    }
    for id in ["removed", "twice", "cross"] {
        assert!(!topology.node_names.contains_key(id));
    }
    let patch = config.rules_override.inline_override_yaml.as_mut().unwrap();
    *patch = patch.replace("  - DOMAIN-SUFFIX,override.test,New-Pool\n", "");
    let only_front = compile(&config, &nodes, &groups, &[], &HashMap::new());
    assert!(only_front.topology.chain_only_group_ids.contains("new"));
}

#[test]
fn domestic_binding_distinguishes_global_and_generated_affinity_fallback() {
    let mut config = config();
    config.preaccel.enabled = true;
    let mut global = node("global", "Global-Node");
    global.preaccel_override = Some(true);
    let mut affinity = node("affinity", "Affinity-Node");
    affinity.affinity_relay_ids = vec!["relay".into()];
    let relays = [PreAccelRelay {
        id: "relay".into(),
        name: "Domestic".into(),
        server: "198.51.100.10".into(),
        protocol: "anytls".into(),
        password: "fixture".into(),
        enabled: true,
        ..Default::default()
    }];
    let compiled = compile(
        &config,
        &[global.clone(), affinity],
        &[],
        &relays,
        &HashMap::new(),
    );
    assert!(compiled.topology.matches_probe_node(&global));
    let mut changed = global.clone();
    changed.port += 1;
    assert!(!compiled.topology.matches_probe_node(&changed));
    global.raw_config["password"] = serde_json::json!("different");
    assert!(!compiled.topology.matches_probe_node(&global));
    let relay_name = compiled
        .topology
        .proxy_fingerprints
        .keys()
        .find(|name| compiled.topology.matches_probe_relay(name, &relays[0]))
        .expect("compiled transport must match an identical probe relay");
    let mut other = relays[0].clone();
    other.server = "198.51.100.11".into();
    assert!(!compiled.topology.matches_probe_relay(relay_name, &other));
    assert_eq!(
        compiled.topology.bindings["global"],
        CompiledDialerBinding::GlobalPreAccel
    );
    assert!(matches!(
        &compiled.topology.bindings["affinity"],
        CompiledDialerBinding::AffinityPreAccel(name)
            if name.starts_with(PREACCEL_AFFINITY_GROUP_PREFIX)
                && compiled.value["proxy-groups"]
                    .as_sequence()
                    .unwrap()
                    .iter()
                    .any(|group| group["name"].as_str() == Some(name.as_str())
                        && group["type"].as_str() == Some("fallback"))
    ));
}
