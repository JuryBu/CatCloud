//! Top-level Mihomo configuration compiler orchestration (`compile_mihomo_config*`),
//! post-override MTU/dialer reconciliation, and unified preview redaction.

use super::types::{
    CompileInput, CompileStats, CompiledCoreConfig, CompiledGroupMapping,
    DEFAULT_FALLBACK_GROUP_NAME, DEFAULT_LOAD_BALANCE_URL, PREACCEL_FALLBACK_GROUP_NAME,
    PREACCEL_LB_GROUP_NAME, PREACCEL_SELECT_GROUP_NAME, SINGLE_NODE_GROUP_NAME, StaticCheckIssue,
    StaticCheckSeverity, direct_rule_for_host_or_ip, extract_url_host, insert_bool, insert_str,
    insert_u64, is_preaccel_dialer_target, make_unique_name, push_unique, sha256_hex, str_val,
    string_seq,
};
use super::rules::{
    collect_declared_rule_providers_checked, collect_valid_rule_target_names,
    enforce_mandatory_safety_rules_at_top, expand_group_match_rule_with_known_targets,
    extract_rule_set_provider_names, is_match_rule, is_plausible_global_rule,
    normalize_global_rule_for_emit,
};
use super::proxies_net::{
    build_dns_section, build_node_proxy_mapping, build_relay_proxy_mapping, build_sniffer_section,
    select_nodes_and_groups_for_compile, strip_dangling_dialer_proxies,
};
use super::routing_topology::{RoutingTopologyInput, build_routing_topology};
use super::validation::{apply_yaml_merge_patch, validate_compiled_yaml};
use crate::config::validate_config;
use crate::core_adapter::format_host_port;
use crate::error::{CatError, CatResult};
use crate::models::{
    ChainDialerTarget, ChainResolutionIndex, FallbackPolicy, HostRelayAffinity,
    LegacyDialerResolveResult, MultiGroup, MultiGroupMode, MultiGroupState, OverrideMode,
    PreAccelRelay, ProxyNode, RouteTargetMode, is_ipv6_only_node, pick_smart_default_node_id,
};
use crate::preaccel::generator::{
    AffinityGroupPoolBuilder, NodePreAccelTarget, build_preaccel_proxy_groups,
    resolve_node_preaccel_target,
};
use crate::preaccel::schema::normalize_relay_host_key;
use serde_yaml_ng::{Mapping, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

/// Compile a full Mihomo YAML configuration from CatCloud's strongly-typed configuration,
/// nodes, multi-groups, and domestic pre-acceleration relays (without inspecting a runtime
/// directory for GeoData files; safe for offline/unit-test compilation).
pub fn compile_mihomo_config(input: &CompileInput<'_>) -> CatResult<CompiledCoreConfig> {
    compile_mihomo_config_with_runtime_dir(input, None)
}

/// Compile a full Mihomo YAML configuration while optionally inspecting `runtime_dir` for
/// locally installed `geosite.dat` / `geoip.dat` / `Country.mmdb` databases
/// so GeoSite/GeoIP rules and filters are only emitted when their backing files actually exist on disk.
pub fn compile_mihomo_config_with_runtime_dir(
    input: &CompileInput<'_>,
    runtime_dir: Option<&Path>,
) -> CatResult<CompiledCoreConfig> {
    compile_mihomo_config_with_tun_excludes(input, runtime_dir, &[])
}

/// Compile a full Mihomo YAML configuration with optional `runtime_dir` GeoData detection and
/// additional dynamic domestic IM L3 TUN bypass CIDRs (`/24`), keeping `CompileInput` backwards
/// compatible with all existing callers and tests.
pub fn compile_mihomo_config_with_tun_excludes(
    input: &CompileInput<'_>,
    runtime_dir: Option<&Path>,
    extra_tun_route_exclude_cidrs: &[String],
) -> CatResult<CompiledCoreConfig> {
    compile_mihomo_config_with_tun_excludes_and_affinities(
        input,
        runtime_dir,
        extra_tun_route_exclude_cidrs,
        None,
    )
}

/// Compile a full Mihomo YAML configuration with optional `runtime_dir` GeoData detection,
/// dynamic domestic IM L3 TUN bypass CIDRs (`/24`), and persisted per-host relay affinity metadata
/// (`tested_relay_hosts`) for cross-physical-host affinity fallback expansion.
pub fn compile_mihomo_config_with_tun_excludes_and_affinities(
    input: &CompileInput<'_>,
    runtime_dir: Option<&Path>,
    extra_tun_route_exclude_cidrs: &[String],
    host_affinities: Option<&HashMap<String, HostRelayAffinity>>,
) -> CatResult<CompiledCoreConfig> {
    let cfg = input.config;
    validate_config(cfg)?;
    cfg.rules_override
        .validate_inline_override_yaml()
        .map_err(CatError::Validation)?;

    let secret = input.controller_secret.trim();
    if secret.is_empty() {
        return Err(CatError::Validation(
            "controller_secret cannot be empty when compiling Mihomo config".into(),
        ));
    }

    let (has_geosite, has_geoip) = match runtime_dir {
        Some(dir) => {
            let geosite =
                dir.join("geosite.dat").is_file() || dir.join("GeoSite.dat").is_file();
            let geoip = if cfg.geodata.geodata_mode {
                dir.join("geoip.dat").is_file() || dir.join("GeoIP.dat").is_file()
            } else {
                dir.join("Country.mmdb").is_file()
                    || dir.join("country.mmdb").is_file()
                    || dir.join("geoip.metadb").is_file()
            };
            (geosite, geoip)
        }
        None => (false, false),
    };

    // 1. Collect enabled domestic pre-acceleration relays sorted by (priority ASC, id ASC).
    let mut enabled_relays: Vec<&PreAccelRelay> =
        input.relays.iter().filter(|r| r.enabled).collect();
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let preaccel_active = cfg.preaccel.enabled && !enabled_relays.is_empty();

    // Determine which enabled business nodes, optional active group subset, and chain-only relay
    // groups need compilation.
    let (compiled_nodes, allowed_group_ids, chain_only_group_ids) =
        select_nodes_and_groups_for_compile(input);

    let mut root = Mapping::new();

    // 2. Core listener & runtime fields (covering all 7 settings screenshots).
    insert_u64(
        &mut root,
        "mixed-port",
        u64::from(input.allocated_ports.mixed_port),
    );
    if let Some(p) = cfg.socks_port.filter(|&p| p > 0) {
        insert_u64(&mut root, "socks-port", u64::from(p));
    }
    if let Some(p) = cfg.http_port.filter(|&p| p > 0) {
        insert_u64(&mut root, "port", u64::from(p));
    }
    if let Some(p) = cfg.redir_port.filter(|&p| p > 0) {
        insert_u64(&mut root, "redir-port", u64::from(p));
    }
    if let Some(p) = cfg.tproxy_port.filter(|&p| p > 0) {
        insert_u64(&mut root, "tproxy-port", u64::from(p));
    }

    insert_bool(&mut root, "allow-lan", cfg.allow_lan);
    let bind_address = if cfg.allow_lan {
        let configured = cfg.bind_address.trim();
        if configured.is_empty() || configured == "127.0.0.1" {
            "*".to_string()
        } else {
            configured.to_string()
        }
    } else {
        "127.0.0.1".to_string()
    };
    insert_str(&mut root, "bind-address", &bind_address);
    insert_str(&mut root, "mode", cfg.proxy_mode.as_str());
    insert_str(&mut root, "log-level", cfg.log_level.as_str());
    insert_bool(&mut root, "ipv6", cfg.core_ipv6);
    insert_bool(&mut root, "unified-delay", cfg.unified_delay);
    insert_bool(&mut root, "tcp-concurrent", cfg.tcp_concurrent);
    insert_u64(&mut root, "keep-alive-idle", 45);
    insert_u64(&mut root, "keep-alive-interval", 15);
    insert_str(
        &mut root,
        "find-process-mode",
        cfg.find_process_mode.as_str(),
    );

    let controller_host = if cfg.allow_lan {
        cfg.controller_host.trim()
    } else {
        "127.0.0.1"
    };
    insert_str(
        &mut root,
        "external-controller",
        &format_host_port(controller_host, input.allocated_ports.controller_port),
    );
    insert_str(&mut root, "secret", secret);

    let mut profile_map = Mapping::new();
    insert_bool(
        &mut profile_map,
        "store-selected",
        cfg.core_runtime.store_selected,
    );
    insert_bool(
        &mut profile_map,
        "store-fake-ip",
        cfg.core_runtime.store_fake_ip,
    );
    root.insert(str_val("profile"), Value::Mapping(profile_map));

    insert_bool(&mut root, "geodata-mode", cfg.geodata.geodata_mode);
    insert_bool(&mut root, "geo-auto-update", cfg.geodata.auto_update);
    // Unconditionally enforce memconservative streaming loader so geosite.dat never expands
    // fully onto the Go heap (even when geodata-mode is false and only geosite rules are loaded).
    insert_str(&mut root, "geodata-loader", "memconservative");

    let mut geox_url = Mapping::new();
    if !cfg.geodata.geoip_url.trim().is_empty() {
        insert_str(&mut geox_url, "geoip", cfg.geodata.geoip_url.trim());
    }
    if !cfg.geodata.geosite_url.trim().is_empty() {
        insert_str(&mut geox_url, "geosite", cfg.geodata.geosite_url.trim());
    }
    if !cfg.geodata.mmdb_url.trim().is_empty() {
        insert_str(&mut geox_url, "mmdb", cfg.geodata.mmdb_url.trim());
    }
    if !cfg.geodata.asn_url.trim().is_empty() {
        insert_str(&mut geox_url, "asn", cfg.geodata.asn_url.trim());
    }
    if !geox_url.is_empty() {
        root.insert(str_val("geox-url"), Value::Mapping(geox_url));
    }

    let custom_rules_only = cfg.rules_override.custom_rules_only;
    root.insert(
        str_val("sniffer"),
        Value::Mapping(build_sniffer_section(
            !custom_rules_only && cfg.rules_override.block_quic_udp_443,
            !custom_rules_only && cfg.rules_override.domestic_direct_enabled,
            has_geoip,
        )),
    );

    if cfg.dns.use_hosts && !cfg.dns.hosts.is_empty() {
        let mut hosts_map = Mapping::new();
        for (domain, target) in &cfg.dns.hosts {
            insert_str(&mut hosts_map, domain, target);
        }
        root.insert(str_val("hosts"), Value::Mapping(hosts_map));
    }

    // 3. Build domestic pre-acceleration loop-prevention entries (domains/IPs + fake-ip-filter).
    let mut anti_loop_rules: Vec<String> = Vec::new();
    let mut anti_loop_fake_ip_domains: Vec<String> = Vec::new();
    let mut relay_servers_for_validation: Vec<String> = Vec::new();

    if preaccel_active {
        for relay in &enabled_relays {
            let server = relay.server.trim();
            if server.is_empty() {
                continue;
            }
            relay_servers_for_validation.push(server.to_string());
            push_unique(&mut anti_loop_rules, direct_rule_for_host_or_ip(server));
            if server.parse::<IpAddr>().is_err() {
                push_unique(&mut anti_loop_fake_ip_domains, server.to_string());
            }
        }

        for probe_url in [&cfg.preaccel.probe_url, &cfg.preaccel.fallback_probe_url] {
            if let Some(host) = extract_url_host(probe_url) {
                push_unique(&mut anti_loop_rules, direct_rule_for_host_or_ip(&host));
                if host.parse::<IpAddr>().is_err() {
                    push_unique(&mut anti_loop_fake_ip_domains, host);
                }
            }
        }
    }

    // Merge campus direct domains into both anti-loop rules and fake-ip-filter.
    for raw_domain in &cfg.preaccel.campus_direct_domains {
        let entry = raw_domain.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.contains(',') {
            if is_plausible_global_rule(entry) {
                push_unique(&mut anti_loop_rules, entry.to_string());
            }
        } else if entry.parse::<IpAddr>().is_ok() {
            push_unique(&mut anti_loop_rules, direct_rule_for_host_or_ip(entry));
        } else {
            let normalized = entry.trim_start_matches("*.").trim_start_matches("+.");
            push_unique(
                &mut anti_loop_rules,
                format!("DOMAIN-SUFFIX,{normalized},DIRECT"),
            );
            push_unique(&mut anti_loop_fake_ip_domains, entry.to_string());
        }
    }

    // Add compiled business proxy node domain servers to fake-ip-filter to prevent TUN
    // Fake-IP resolution loops. Do NOT force DIRECT rules on business nodes (otherwise nodes
    // wrapped with domestic :443 relays would bypass pre-acceleration).
    for &node in &compiled_nodes {
        let server_candidate = {
            let s = node.server.trim();
            if !s.is_empty() {
                Some(s)
            } else {
                node.raw_config
                    .get("server")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
            }
        };
        if let Some(raw_server) = server_candidate {
            let clean = raw_server.trim_start_matches('[').trim_end_matches(']');
            if !clean.is_empty() && clean.parse::<IpAddr>().is_err() {
                push_unique(&mut anti_loop_fake_ip_domains, clean.to_string());
            }
        }
    }

    // 4. Full 7-screenshot DNS section with anti-leak nameserver-policy & disk-aware GeoData gating.
    let dns_map = build_dns_section(
        cfg,
        input.allocated_ports,
        &anti_loop_fake_ip_domains,
        input.extra_fake_ip_filters,
        has_geosite,
        has_geoip,
    );
    root.insert(str_val("dns"), Value::Mapping(dns_map));

    // 5. Phase 1: Reserve built-in names + all compiled proxy-group names, compile domestic
    //    relays, and deterministically pre-allocate every compiled business proxy name so no
    //    proxy and proxy-group can ever collide (while keeping non-colliding names 100% intact).
    let mut used_proxy_names: HashSet<String> = [
        "DIRECT",
        "REJECT",
        "PASS",
        PREACCEL_SELECT_GROUP_NAME,
        PREACCEL_FALLBACK_GROUP_NAME,
        PREACCEL_LB_GROUP_NAME,
    ]
    .into_iter()
    .map(ToString::to_string)
    .collect();
    if preaccel_active {
        // Pre-reserve all Leave-One-Out avoid LB sub-pool names so user multi-groups or proxy
        // nodes can never collide with generated `⚖️ 预加速避让 · <relay>` groups.
        for relay in &enabled_relays {
            let s_name =
                crate::preaccel::generator::sanitize_compiled_relay_proxy_name(&relay.name);
            let s_id = crate::preaccel::generator::sanitize_compiled_relay_proxy_name(&relay.id);
            let base = if !s_name.is_empty() {
                s_name
            } else if !s_id.is_empty() {
                format!("PreAccel-{s_id}")
            } else {
                format!("PreAccel-{}", relay.id)
            };
            used_proxy_names.insert(crate::preaccel::generator::preaccel_lb_avoid_group_name(
                &base,
            ));
        }
    }

    let compiled_groups: Vec<&MultiGroup> = input
        .groups
        .iter()
        .filter(|group| {
            if let Some(ref allowed_groups) = allowed_group_ids {
                if !allowed_groups.contains(group.id.trim()) {
                    return false;
                }
            }
            let raw_name = if group.name.trim().is_empty() {
                group.id.trim()
            } else {
                group.name.trim()
            };
            !raw_name.is_empty()
        })
        .collect();

    let mut group_id_to_name: HashMap<String, String> = HashMap::with_capacity(compiled_groups.len());
    for &group in &compiled_groups {
        let gid = group.id.trim();
        let base_name = if group.name.trim().is_empty() {
            gid.to_string()
        } else {
            group.name.trim().to_string()
        };
        let unique_group_name = make_unique_name(&base_name, &mut used_proxy_names);
        group_id_to_name.insert(gid.to_string(), unique_group_name);
    }

    let mut compiled_proxies: Vec<Value> = Vec::new();
    let mut relay_id_to_name: HashMap<String, String> = HashMap::new();
    let mut relay_names_ordered: Vec<String> = Vec::new();

    if preaccel_active {
        for relay in &enabled_relays {
            let sanitized_name =
                crate::preaccel::generator::sanitize_compiled_relay_proxy_name(&relay.name);
            let sanitized_id =
                crate::preaccel::generator::sanitize_compiled_relay_proxy_name(&relay.id);
            let base_name = if !sanitized_name.is_empty() {
                sanitized_name
            } else if !sanitized_id.is_empty() {
                format!("PreAccel-{sanitized_id}")
            } else {
                format!("PreAccel-{}", relay.id)
            };
            let unique_name = make_unique_name(&base_name, &mut used_proxy_names);
            let relay_yaml = build_relay_proxy_mapping(relay, &unique_name)?;
            compiled_proxies.push(Value::Mapping(relay_yaml));
            relay_id_to_name.insert(relay.id.clone(), unique_name.clone());
            relay_names_ordered.push(unique_name);
        }
    }

    let enabled_owned: Vec<PreAccelRelay> = enabled_relays.iter().map(|r| (*r).clone()).collect();

    // Pre-reserve all user multi-group names and built-in group names so deduplicated per-host
    // affinity groups never collide with any proxy or user group name.
    let mut affinity_reserved_names: HashSet<String> = used_proxy_names.clone();
    affinity_reserved_names.insert(DEFAULT_FALLBACK_GROUP_NAME.to_string());
    affinity_reserved_names.insert(SINGLE_NODE_GROUP_NAME.to_string());
    for group in input.groups {
        let g_name = if group.name.trim().is_empty() {
            group.id.trim()
        } else {
            group.name.trim()
        };
        if !g_name.is_empty() {
            affinity_reserved_names.insert(g_name.to_string());
        }
    }

    let mut node_id_to_name: HashMap<String, String> = HashMap::with_capacity(compiled_nodes.len());
    let mut all_enabled_node_names: Vec<String> = Vec::with_capacity(compiled_nodes.len());
    let mut compiled_nodes_by_id: HashMap<&str, &ProxyNode> =
        HashMap::with_capacity(compiled_nodes.len());

    for &node in &compiled_nodes {
        let base_name = if node.name.trim().is_empty() {
            format!("Node-{}", node.id)
        } else {
            node.name.trim().to_string()
        };
        let unique_name = make_unique_name(&base_name, &mut used_proxy_names);
        affinity_reserved_names.insert(unique_name.clone());
        node_id_to_name.insert(node.id.clone(), unique_name.clone());
        all_enabled_node_names.push(unique_name);
        compiled_nodes_by_id.insert(node.id.as_str(), node);
    }

    // Compute upstream landing nodes that directly or indirectly depend on each chain-referenced
    // multi-group so those landing nodes are stripped from the relay group's compiled member list
    // (preventing dynamic self-cycles, especially for `ConditionalPool` groups).
    let upstream_dependents_by_group = compute_upstream_chain_dependents_by_group(
        &compiled_nodes,
        &compiled_groups,
        input.group_filtered_members,
    );

    // 6. Compile user multi-groups first (with full `node_id_to_name` & `group_id_to_name` ready)
    //    to determine which groups are chain-valid (non-empty real proxies, not CircuitOpen) and
    //    their exact compiled member node IDs for Phase 2 cycle verification.
    let mut user_proxy_groups: Vec<Value> = Vec::with_capacity(compiled_groups.len());
    let mut group_mappings: Vec<CompiledGroupMapping> = Vec::new();
    let mut active_selections: BTreeMap<String, String> = BTreeMap::new();
    let mut chain_valid_group_ids: HashSet<String> = HashSet::new();
    let mut compiled_group_member_node_ids: HashMap<String, Vec<String>> = HashMap::new();

    let mut default_match_target: Option<String> = None;
    let mut effective_active_group_id: Option<String> = None;
    let preferred_active_group_id = cfg
        .active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    for &group in &compiled_groups {
        let gid = group.id.trim();
        let raw_group_name = if group.name.trim().is_empty() {
            gid.to_string()
        } else {
            group.name.trim().to_string()
        };
        let group_name = group_id_to_name
            .get(gid)
            .cloned()
            .unwrap_or_else(|| raw_group_name.clone());
        if group_name.is_empty() {
            continue;
        }
        let is_chain_only = chain_only_group_ids.contains(gid);
        if preferred_active_group_id == Some(gid) {
            default_match_target = Some(group_name.clone());
            effective_active_group_id = Some(gid.to_string());
        } else if default_match_target.is_none() && !is_chain_only {
            default_match_target = Some(group_name.clone());
            effective_active_group_id = Some(gid.to_string());
        }

        // Resolve member list: honor hard-gate filtered override (including explicit empty list)
        // and strip any upstream landing nodes that depend on this group as a chain relay.
        let explicit_filtered = input
            .group_filtered_members
            .get(&group.id)
            .or_else(|| input.group_filtered_members.get(&raw_group_name));
        let excluded_upstream_ids = upstream_dependents_by_group.get(gid);
        let is_excluded_for_cycle = |nid: &str| -> bool {
            excluded_upstream_ids.is_some_and(|set| set.contains(nid))
        };

        let mut members: Vec<String> = Vec::new();
        let mut real_member_node_ids: Vec<String> = Vec::new();
        if let Some(filtered_ids) = explicit_filtered {
            for nid in filtered_ids {
                if let Some(proxy_name) = node_id_to_name.get(nid) {
                    if !is_excluded_for_cycle(nid) {
                        push_unique(&mut members, proxy_name.clone());
                        push_unique(&mut real_member_node_ids, nid.clone());
                    }
                } else if nid == "REJECT" || nid == "DIRECT" {
                    push_unique(&mut members, nid.clone());
                }
            }
        } else if !group.member_node_ids.is_empty() {
            for nid in &group.member_node_ids {
                if let Some(proxy_name) = node_id_to_name.get(nid) {
                    if !is_excluded_for_cycle(nid) {
                        push_unique(&mut members, proxy_name.clone());
                        push_unique(&mut real_member_node_ids, nid.clone());
                    }
                } else if nid == "REJECT" || nid == "DIRECT" {
                    push_unique(&mut members, nid.clone());
                }
            }
        } else if (!is_chain_only || allowed_group_ids.is_none())
            && (group.mode == MultiGroupMode::ConditionalPool
                || (group.mode != MultiGroupMode::Manual && group.dynamic_filter.is_some()))
        {
            for (&node, proxy_name) in compiled_nodes.iter().zip(all_enabled_node_names.iter()) {
                if !is_excluded_for_cycle(node.id.as_str()) {
                    push_unique(&mut members, proxy_name.clone());
                    push_unique(&mut real_member_node_ids, node.id.clone());
                }
            }
        }

        // Keep a REJECT slot on select groups when fallback_policy == StrictCircuitBreak.
        // For load-balance groups, NEVER mix REJECT alongside healthy nodes (Mihomo would
        // route a fraction of healthy traffic to REJECT); only emit ["REJECT"] when CircuitOpen
        // or when zero healthy members remain.
        // Manual groups strictly ignore legacy StrictCircuitBreak / CircuitOpen states so an
        // enabled active member always stays pinned at index 0 and is never overridden by REJECT.
        let is_manual = group.mode == MultiGroupMode::Manual;
        let is_load_balance = matches!(
            group.mode,
            MultiGroupMode::LoadBalanceConsistentHash | MultiGroupMode::LoadBalanceRoundRobin
        );
        let circuit_open = !is_manual && group.state == MultiGroupState::CircuitOpen;
        let has_reject_slot =
            !is_manual && group.fallback_policy == FallbackPolicy::StrictCircuitBreak;
        if has_reject_slot {
            if is_load_balance {
                if circuit_open || members.is_empty() {
                    members.clear();
                    members.push("REJECT".to_string());
                }
            } else {
                push_unique(&mut members, "REJECT".to_string());
            }
        }

        // Prevent Mihomo from failing on an empty group if no nodes exist yet.
        if members.is_empty() {
            members.push("DIRECT".to_string());
        }

        // Resolve active proxy name for sticky selection preservation.
        // Only accept a candidate that actually belongs to `members` (except explicit
        // `CircuitOpen` -> `REJECT`, which is already guaranteed present when `has_reject_slot`).
        // Never re-inject a removed/ghost `active_node_id` back into `members`.
        let resolved_active: Option<String> = if circuit_open && has_reject_slot {
            Some("REJECT".to_string())
        } else if let Some(ref active_id) = group.active_node_id {
            let candidate = if active_id == "REJECT" && has_reject_slot {
                Some("REJECT".to_string())
            } else if active_id == "DIRECT" {
                Some("DIRECT".to_string())
            } else {
                node_id_to_name.get(active_id).cloned()
            };
            candidate.filter(|name| members.iter().any(|m| m == name))
        } else {
            None
        };

        let mut group_map = Mapping::new();
        insert_str(&mut group_map, "name", &group_name);

        let (mihomo_type, final_active) = match group.mode {
            MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool | MultiGroupMode::Manual => {
                // Move valid active_node_id to index 0 so `store-selected: false` never resets it
                // on reload. Ghost nodes absent from `members` are discarded above so `members[0]`
                // becomes the active selection cleanly.
                if let Some(ref active_name) = resolved_active {
                    if let Some(pos) = members.iter().position(|m| m == active_name) {
                        let chosen = members.remove(pos);
                        members.insert(0, chosen);
                    } else if circuit_open && active_name == "REJECT" {
                        members.insert(0, active_name.clone());
                    }
                }
                insert_str(&mut group_map, "type", "select");
                group_map.insert(
                    str_val("proxies"),
                    string_seq(members.iter().map(String::as_str)),
                );
                let head = members.first().cloned();
                if let Some(ref h) = head {
                    active_selections.insert(group_name.clone(), h.clone());
                }
                ("select".to_string(), head)
            }
            MultiGroupMode::LoadBalanceConsistentHash => {
                insert_str(&mut group_map, "type", "load-balance");
                insert_str(&mut group_map, "strategy", "consistent-hashing");
                insert_str(&mut group_map, "url", DEFAULT_LOAD_BALANCE_URL);
                insert_u64(&mut group_map, "interval", 300);
                insert_bool(&mut group_map, "lazy", true);
                group_map.insert(
                    str_val("proxies"),
                    string_seq(members.iter().map(String::as_str)),
                );
                ("load-balance".to_string(), None)
            }
            MultiGroupMode::LoadBalanceRoundRobin => {
                insert_str(&mut group_map, "type", "load-balance");
                insert_str(&mut group_map, "strategy", "round-robin");
                insert_str(&mut group_map, "url", DEFAULT_LOAD_BALANCE_URL);
                insert_u64(&mut group_map, "interval", 300);
                insert_bool(&mut group_map, "lazy", true);
                group_map.insert(
                    str_val("proxies"),
                    string_seq(members.iter().map(String::as_str)),
                );
                ("load-balance".to_string(), None)
            }
        };

        let final_has_real_proxy = members
            .iter()
            .any(|m| !m.eq_ignore_ascii_case("DIRECT") && !m.eq_ignore_ascii_case("REJECT"));
        let active_is_builtin = final_active
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case("DIRECT") || a.eq_ignore_ascii_case("REJECT"));
        if !circuit_open
            && final_has_real_proxy
            && !active_is_builtin
        {
            chain_valid_group_ids.insert(gid.to_string());
            compiled_group_member_node_ids.insert(gid.to_string(), real_member_node_ids);
        }

        group_mappings.push(CompiledGroupMapping {
            group_id: group.id.clone(),
            group_name: group_name.clone(),
            mihomo_type,
            active_proxy_name: final_active,
            member_proxy_names: members,
            has_reject_slot,
        });
        user_proxy_groups.push(Value::Mapping(group_map));
    }

    // 7. Phase 2: Compile business proxies with unified structured `chain_dialer` and legacy
    //    `raw_config["dialer-proxy"]` cycle/validity checks, or domestic `:443` pre-acceleration.
    let mut dialer_wrapped_proxies = 0usize;
    let mut skipped_443_native_proxies = 0usize;
    let mut skipped_ipv6_proxies = 0usize;
    let mut affinity_builder = AffinityGroupPoolBuilder::new();
    let mut compile_warnings: Vec<StaticCheckIssue> = Vec::new();
    let chain_index = ChainResolutionIndex::new(input.nodes, input.groups);
    let chain_cycle_graph = ChainCycleGraph {
        nodes_by_id: &compiled_nodes_by_id,
        group_member_node_ids: &compiled_group_member_node_ids,
        chain_index: &chain_index,
    };

    let validate_resolved_chain_target = |node: &ProxyNode,
                                          target: &ChainDialerTarget|
     -> Result<String, String> {
        match target {
            ChainDialerTarget::Node { node_id } => {
                let target_id = node_id.trim();
                if target_id.is_empty() {
                    Err("前置节点 ID 为空".to_string())
                } else if target_id == node.id.trim() {
                    Err("不能将节点自身设为前置接力".to_string())
                } else if let Some(target_name) = node_id_to_name.get(target_id) {
                    if has_chain_cycle_from_node(node.id.as_str(), target, &chain_cycle_graph) {
                        Err(format!("指向前置节点 `{target_name}` 会形成循环依赖"))
                    } else {
                        Ok(target_name.clone())
                    }
                } else {
                    Err(format!("前置节点 `{target_id}` 未启用或未进入编译集"))
                }
            }
            ChainDialerTarget::Group { group_id } => {
                let target_gid = group_id.trim();
                if target_gid.is_empty() {
                    Err("前置多选组 ID 为空".to_string())
                } else if let Some(target_group_name) = group_id_to_name.get(target_gid) {
                    if !chain_valid_group_ids.contains(target_gid) {
                        Err(format!(
                            "前置多选组「{target_group_name}」无可用代理成员或已熔断（CircuitOpen/空组/仅含内置兜底）"
                        ))
                    } else if has_chain_cycle_from_node(
                        node.id.as_str(),
                        target,
                        &chain_cycle_graph,
                    ) {
                        Err(format!(
                            "指向前置多选组「{target_group_name}」会形成循环依赖"
                        ))
                    } else {
                        Ok(target_group_name.clone())
                    }
                } else {
                    Err(format!("前置多选组 `{target_gid}` 不存在或未进入编译集"))
                }
            }
        }
    };

    for (&node, unique_name) in compiled_nodes.iter().zip(all_enabled_node_names.iter()) {
        let mut proxy_map = build_node_proxy_mapping(node, unique_name)?;

        if let Some(chain_target) = node.chain_dialer.as_ref() {
            // Native chain proxy landing node: bind explicit upstream relay target after verifying
            // existence, chain validity, and acyclicity; always skip direct domestic :443 wrapping
            // so the upstream relay hop consumes domestic pre-acceleration instead.
            match validate_resolved_chain_target(node, chain_target) {
                Ok(target_compiled_name) => {
                    insert_str(&mut proxy_map, "dialer-proxy", &target_compiled_name);
                    dialer_wrapped_proxies += 1;
                }
                Err(reason) => {
                    // Strip any stale `dialer-proxy` inherited from `raw_config` and emit a clear
                    // warning instead of silently leaving a broken/cyclic or unwarned fallback.
                    proxy_map.shift_remove("dialer-proxy");
                    tracing::warn!(
                        node_id = %node.id,
                        node_name = %unique_name,
                        reason = %reason,
                        "skipped invalid chain_dialer target during Mihomo config compilation"
                    );
                    compile_warnings.push(StaticCheckIssue {
                        code: "invalid_chain_dialer_target".to_string(),
                        severity: StaticCheckSeverity::Warning,
                        message: format!(
                            "链式节点「{unique_name}」的前置接力目标无效，已清除 dialer-proxy：{reason}"
                        ),
                    });
                }
            }
        } else if let Some(raw_dp) = node.legacy_raw_dialer_proxy() {
            // Legacy `raw_config["dialer-proxy"]` / `dialer_proxy` landing node:
            // preserve an explicit compiled domestic relay proxy name when pre-accel is active,
            // otherwise resolve and validate via the same `ChainResolutionIndex` + cycle/group
            // rules used by structured `chain_dialer` and isolated sandboxes.
            if preaccel_active && relay_names_ordered.iter().any(|r| r == raw_dp) {
                insert_str(&mut proxy_map, "dialer-proxy", raw_dp);
                dialer_wrapped_proxies += 1;
            } else {
                let resolved_legacy = match chain_index.resolve_legacy_name(
                    &node.id,
                    &node.sub_id,
                    &node.name,
                    raw_dp,
                ) {
                    LegacyDialerResolveResult::Resolved(target) => {
                        validate_resolved_chain_target(node, &target)
                    }
                    LegacyDialerResolveResult::SelfReference => {
                        Err("不能将节点自身设为前置接力".to_string())
                    }
                    LegacyDialerResolveResult::Ambiguous { reason } => Err(reason),
                    LegacyDialerResolveResult::NotFound => {
                        Err(format!("旧式 dialer-proxy 目标「{raw_dp}」未找到或已禁用"))
                    }
                };
                match resolved_legacy {
                    Ok(target_compiled_name) => {
                        insert_str(&mut proxy_map, "dialer-proxy", &target_compiled_name);
                        dialer_wrapped_proxies += 1;
                    }
                    Err(reason) => {
                        proxy_map.shift_remove("dialer-proxy");
                        tracing::warn!(
                            node_id = %node.id,
                            node_name = %unique_name,
                            raw_dialer_proxy = %raw_dp,
                            reason = %reason,
                            "skipped invalid legacy dialer-proxy target during Mihomo config compilation"
                        );
                        compile_warnings.push(StaticCheckIssue {
                            code: "invalid_chain_dialer_target".to_string(),
                            severity: StaticCheckSeverity::Warning,
                            message: format!(
                                "链式节点「{unique_name}」的旧式 dialer-proxy 前置目标无效，已清除 dialer-proxy：{reason}"
                            ),
                        });
                    }
                }
            }
        } else if preaccel_active {
            let effective_affinities = host_affinities.filter(|map| !map.is_empty());
            match resolve_node_preaccel_target(
                node,
                cfg.preaccel.skip_443_native,
                &enabled_owned,
                effective_affinities,
            ) {
                NodePreAccelTarget::AffinityRelays(aff_relays) => {
                    let node_host_key = normalize_relay_host_key(&node.server);
                    let tested_hosts = effective_affinities
                        .and_then(|map| map.get(&node_host_key))
                        .map(|aff| aff.tested_relay_hosts.as_slice());
                    let require_ipv6 =
                        is_ipv6_only_node(node) && node.preaccel_override != Some(true);
                    if let Some(group_name) =
                        affinity_builder.allocate_group_for_relays_with_failover(
                            &aff_relays,
                            &enabled_owned,
                            require_ipv6,
                            tested_hosts,
                            &relay_id_to_name,
                            cfg.preaccel.probe_url.trim(),
                            cfg.preaccel.probe_interval_sec,
                            &mut affinity_reserved_names,
                        )
                    {
                        used_proxy_names.insert(group_name.clone());
                        insert_str(&mut proxy_map, "dialer-proxy", &group_name);
                        dialer_wrapped_proxies += 1;
                    } else if proxy_map
                        .get("dialer-proxy")
                        .and_then(Value::as_str)
                        .is_some_and(is_preaccel_dialer_target)
                    {
                        proxy_map.shift_remove("dialer-proxy");
                    }
                }
                NodePreAccelTarget::GlobalSelect => {
                    insert_str(&mut proxy_map, "dialer-proxy", PREACCEL_SELECT_GROUP_NAME);
                    dialer_wrapped_proxies += 1;
                }
                NodePreAccelTarget::None {
                    skipped_ipv6,
                    skipped_443_native,
                } => {
                    if proxy_map
                        .get("dialer-proxy")
                        .and_then(Value::as_str)
                        .is_some_and(is_preaccel_dialer_target)
                    {
                        proxy_map.shift_remove("dialer-proxy");
                    }
                    if skipped_ipv6 {
                        skipped_ipv6_proxies += 1;
                    } else if skipped_443_native {
                        skipped_443_native_proxies += 1;
                    }
                }
            }
        } else if proxy_map
            .get("dialer-proxy")
            .and_then(Value::as_str)
            .is_some_and(is_preaccel_dialer_target)
        {
            proxy_map.shift_remove("dialer-proxy");
        }

        compiled_proxies.push(Value::Mapping(proxy_map));
    }

    // Assemble final `proxy-groups` in canonical order: pre-acceleration -> affinity -> user groups.
    let affinity_group_names = affinity_builder.group_names().to_vec();
    let mut proxy_groups: Vec<Value> = Vec::new();
    if preaccel_active {
        let built = build_preaccel_proxy_groups(
            &cfg.preaccel,
            &enabled_owned,
            &relay_id_to_name,
            &relay_names_ordered,
            cfg.preaccel.probe_url.trim(),
            cfg.preaccel.probe_interval_sec,
        );
        active_selections.insert(
            PREACCEL_SELECT_GROUP_NAME.to_string(),
            built.default_select_target,
        );
        proxy_groups.extend(built.proxy_groups);
        proxy_groups.extend(affinity_builder.into_groups());
    }
    proxy_groups.extend(user_proxy_groups);

    let resolved_single_proxy_name: Option<String> = if cfg.route_mode == RouteTargetMode::Single {
        cfg.active_single_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|nid| node_id_to_name.get(nid))
            .cloned()
    } else {
        None
    };

    // Compile direct single-node selector when active, otherwise fall back to multi-group / default.
    let single_mode_active = resolved_single_proxy_name.is_some();
    if single_mode_active {
        // Keep primary-group isolation intact in single-node mode so orthogonal
        // `independent_routing` groups (or unrelated groups) are never misclassified as the active
        // home group in rules or routing topology.
        effective_active_group_id = None;
    }
    let match_target = if let Some(single_proxy_name) = resolved_single_proxy_name {
        let mut single_members: Vec<String> =
            Vec::with_capacity(all_enabled_node_names.len().max(1));
        single_members.push(single_proxy_name.clone());
        for name in &all_enabled_node_names {
            push_unique(&mut single_members, name.clone());
        }
        active_selections.insert(
            SINGLE_NODE_GROUP_NAME.to_string(),
            single_proxy_name.clone(),
        );
        let mut single_group = Mapping::new();
        insert_str(&mut single_group, "name", SINGLE_NODE_GROUP_NAME);
        insert_str(&mut single_group, "type", "select");
        single_group.insert(
            str_val("proxies"),
            string_seq(single_members.iter().map(String::as_str)),
        );
        proxy_groups.push(Value::Mapping(single_group));
        SINGLE_NODE_GROUP_NAME.to_string()
    } else {
        match default_match_target {
            Some(target) => target,
            None => {
                let mut default_members = all_enabled_node_names.clone();
                if let Some(smart_id) = pick_smart_default_node_id(input.nodes, None) {
                    if let Some(smart_name) = node_id_to_name.get(&smart_id) {
                        if let Some(pos) = default_members.iter().position(|n| n == smart_name) {
                            let chosen = default_members.remove(pos);
                            default_members.insert(0, chosen);
                        }
                    }
                }
                if default_members.is_empty() {
                    default_members.push("DIRECT".to_string());
                }
                if let Some(first) = default_members.first() {
                    active_selections.insert(DEFAULT_FALLBACK_GROUP_NAME.to_string(), first.clone());
                }
                let mut default_group = Mapping::new();
                insert_str(&mut default_group, "name", DEFAULT_FALLBACK_GROUP_NAME);
                insert_str(&mut default_group, "type", "select");
                default_group.insert(
                    str_val("proxies"),
                    string_seq(default_members.iter().map(String::as_str)),
                );
                proxy_groups.push(Value::Mapping(default_group));
                DEFAULT_FALLBACK_GROUP_NAME.to_string()
            }
        }
    };

    // Strip dangling/invalid/self-referencing `dialer-proxy` entries inherited from raw
    // subscriptions unless their target exists in the compiled proxies or proxy-groups.
    let removed_preaccel_dialers =
        strip_dangling_dialer_proxies(&mut compiled_proxies, &proxy_groups);
    dialer_wrapped_proxies = dialer_wrapped_proxies.saturating_sub(removed_preaccel_dialers);

    // Emit TUN section after final `dialer_wrapped_proxies` is known (never mutating `cfg.tun.mtu`).
    // Always exclude enabled literal relay public IPs stably (independent of `cfg.preaccel.enabled`)
    // so toggling pre-acceleration never triggers unnecessary TUN L3 restarts.
    let enabled_relay_exclude_cidrs =
        super::proxies_net::collect_public_relay_exclude_cidrs(&enabled_relays);
    let effective_tun_mtu = if dialer_wrapped_proxies > 0 {
        cfg.tun.mtu.min(1400)
    } else {
        cfg.tun.mtu
    };
    let tun_map = super::proxies_net::build_tun_section_with_relays_and_im_bypass(
        cfg,
        effective_tun_mtu,
        &enabled_relay_exclude_cidrs,
        extra_tun_route_exclude_cidrs,
    );
    root.insert(str_val("tun"), Value::Mapping(tun_map));

    root.insert(str_val("proxies"), Value::Sequence(compiled_proxies));
    root.insert(str_val("proxy-groups"), Value::Sequence(proxy_groups));

    // 8. Compile ordered rules chain:
    //    (1) anti-loop -> (2) isolated probe core PROCESS-NAME bypass ->
    //    (3) private LAN/loopback direct -> (4) domestic public DNS IP direct ->
    //    (5) extra_prepend_rules + global_prepend_rules -> (6) QUIC UDP/443 reject ->
    //    (7) group match_rules (active group in group mode + independent_routing groups in both modes) ->
    //    (8) global_append_rules -> (9) domestic direct rules -> (10) MATCH
    let mut rules: Vec<String> = Vec::new();
    let mut mandatory_safety_rules: Vec<String> = Vec::new();
    for r in anti_loop_rules {
        push_unique(&mut mandatory_safety_rules, r.clone());
        push_unique(&mut rules, r);
    }
    let probe_bypass_rule = format!(
        "PROCESS-NAME,{},DIRECT",
        crate::probe::isolated_runner::PROBE_CORE_PROCESS_NAME
    );
    push_unique(&mut mandatory_safety_rules, probe_bypass_rule.clone());
    push_unique(&mut rules, probe_bypass_rule);

    let initial_private_fake_ip_cidr = if !custom_rules_only {
        private_fake_ip_cidr_for_netbios_reject(cfg)
    } else {
        None
    };
    if let Some(ref private_fake_ip_cidr) = initial_private_fake_ip_cidr {
        // When the user configures an RFC1918 / private-range Fake-IP pool (e.g. `10.20.0.1/16`),
        // intercept NetBIOS UDP 137/138 strictly for that Fake-IP subnet BEFORE generic private
        // LAN DIRECT rules so Fake-IP reverse lookups never slip through as LAN traffic.
        for r in build_private_fake_ip_netbios_reject_rules(private_fake_ip_cidr) {
            push_unique(&mut rules, r);
        }
    }

    const PRIVATE_LAN_DIRECT_RULES: &[&str] = &[
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
        "AND,((NETWORK,TCP),(IP-CIDR,224.0.0.0/4,no-resolve)),REJECT",
        "AND,((NETWORK,TCP),(IP-CIDR6,ff00::/8,no-resolve)),REJECT",
        "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
        "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
        "IP-CIDR6,::1/128,DIRECT,no-resolve",
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
        "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    ];
    for r in PRIVATE_LAN_DIRECT_RULES {
        push_unique(&mut mandatory_safety_rules, (*r).to_string());
        push_unique(&mut rules, (*r).to_string());
    }
    const PRIVATE_LOCAL_DOMAIN_DIRECT_RULES: &[&str] = &[
        "DOMAIN-SUFFIX,local,DIRECT",
        "DOMAIN-SUFFIX,localhost,DIRECT",
        "DOMAIN-SUFFIX,localdomain,DIRECT",
        "DOMAIN-SUFFIX,home.arpa,DIRECT",
        "DOMAIN-SUFFIX,lan,DIRECT",
        "DOMAIN-SUFFIX,internal,DIRECT",
    ];
    for r in PRIVATE_LOCAL_DOMAIN_DIRECT_RULES {
        push_unique(&mut mandatory_safety_rules, (*r).to_string());
        push_unique(&mut rules, (*r).to_string());
    }
    if has_geosite {
        push_unique(&mut rules, "GEOSITE,private,DIRECT".to_string());
    }

    const DOMESTIC_PUBLIC_DNS_DIRECT_RULES: &[&str] = &[
        "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
        "IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
        "IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
        "IP-CIDR,119.29.29.29/32,DIRECT,no-resolve",
        "IP-CIDR,119.28.28.28/32,DIRECT,no-resolve",
        "IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
        "IP-CIDR,114.114.114.114/32,DIRECT,no-resolve",
        "IP-CIDR,114.114.115.115/32,DIRECT,no-resolve",
        "IP-CIDR,180.76.76.76/32,DIRECT,no-resolve",
        "IP-CIDR,180.184.1.1/32,DIRECT,no-resolve",
        "IP-CIDR,180.184.2.2/32,DIRECT,no-resolve",
        "IP-CIDR,1.2.4.8/32,DIRECT,no-resolve",
        "IP-CIDR,210.2.4.8/32,DIRECT,no-resolve",
        "DOMAIN,dns.alidns.com,DIRECT",
        "DOMAIN,doh.pub,DIRECT",
        "DOMAIN,dot.pub,DIRECT",
        "DOMAIN,dns.pub,DIRECT",
    ];
    for r in DOMESTIC_PUBLIC_DNS_DIRECT_RULES {
        push_unique(&mut mandatory_safety_rules, (*r).to_string());
        push_unique(&mut rules, (*r).to_string());
    }

    for r in input.extra_prepend_rules {
        let trimmed = r.trim();
        if is_plausible_global_rule(trimmed) {
            push_unique(&mut rules, normalize_global_rule_for_emit(trimmed));
        }
    }
    for r in &cfg.rules_override.global_prepend_rules {
        let trimmed = r.trim();
        if is_plausible_global_rule(trimmed) {
            push_unique(&mut rules, normalize_global_rule_for_emit(trimmed));
        }
    }

    if !custom_rules_only {
        // Block non-LAN / Fake-IP NetBIOS Name & Datagram probes (UDP 137/138) strictly AFTER
        // private LAN direct rules and user prepend rules (so local SMB/printers and explicit
        // user overrides remain intact), and BEFORE built-in IM process DIRECT rules, business
        // groups, and overseas MATCH so Windows System / IM reverse-lookup probes never stall.
        push_unique(
            &mut rules,
            "AND,((NETWORK,UDP),(DST-PORT,137)),REJECT".to_string(),
        );
        push_unique(
            &mut rules,
            "AND,((NETWORK,UDP),(DST-PORT,138)),REJECT".to_string(),
        );
    }

    if !custom_rules_only
        && cfg.rules_override.domestic_direct_enabled
        && cfg.find_process_mode != crate::models::FindProcessMode::Off
    {
        for rule in domestic_im_direct_process_rules_for_os(std::env::consts::OS) {
            push_unique(&mut rules, (*rule).to_string());
        }
    }

    const DOMESTIC_QUIC_DIRECT_DOMAINS: &[&str] = &[
        "cn",
        "qq.com",
        "qpic.cn",
        "qlogo.cn",
        "gtimg.cn",
        "gtimg.com",
        "weixin.qq.com",
        "wechat.com",
        "tencent.com",
        "qcloud.com",
        "myqcloud.com",
        "qcloudimg.com",
        "tencentcs.com",
        "tencent-cloud.net",
        "bilibili.com",
        "bilivideo.com",
        "bilivideo.cn",
    ];
    if !custom_rules_only && cfg.rules_override.block_quic_udp_443 {
        if cfg.rules_override.domestic_direct_enabled {
            for domain in DOMESTIC_QUIC_DIRECT_DOMAINS {
                push_unique(
                    &mut rules,
                    format!(
                        "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{domain})),DIRECT"
                    ),
                );
            }
            if has_geosite {
                push_unique(
                    &mut rules,
                    "AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,cn)),DIRECT".to_string(),
                );
            }
            if has_geoip {
                push_unique(
                    &mut rules,
                    "AND,((NETWORK,UDP),(DST-PORT,443),(GEOIP,CN,no-resolve)),DIRECT".to_string(),
                );
            }
        }
        push_unique(
            &mut rules,
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string(),
        );
    }
    if !custom_rules_only {
        let declared_rp = collect_declared_rule_providers_checked(cfg);
        let mut known_targets = collect_valid_rule_target_names(input.groups, input.nodes);
        for gm in &group_mappings {
            if !gm.group_name.trim().is_empty() {
                known_targets.insert(gm.group_name.clone());
            }
        }
        for pname in &all_enabled_node_names {
            if !pname.trim().is_empty() {
                known_targets.insert(pname.clone());
            }
        }
        let active_group_id_ref = effective_active_group_id.as_deref();
        // In group mode, emit the active home group's match_rules FIRST for highest priority,
        // followed ONLY by other groups with `independent_routing == true`.
        // In single-node mode, main MATCH stays on the selected single node while orthogonal
        // `independent_routing == true` groups still emit their split-routing match_rules.
        // Unselected groups with `independent_routing == false` and chain-only relay groups never
        // inject match_rules.
        let active_first = compiled_groups.iter().copied().filter(|g| {
            !single_mode_active
                && active_group_id_ref == Some(g.id.trim())
                && !chain_only_group_ids.contains(g.id.trim())
        });
        let independent_others = compiled_groups.iter().copied().filter(|g| {
            (single_mode_active || active_group_id_ref != Some(g.id.trim()))
                && g.independent_routing
                && !chain_only_group_ids.contains(g.id.trim())
        });

        for group in active_first.chain(independent_others) {
            let gid = group.id.trim();
            let target = group_id_to_name
                .get(gid)
                .map(String::as_str)
                .unwrap_or_else(|| {
                    if group.name.trim().is_empty() {
                        gid
                    } else {
                        group.name.trim()
                    }
                });
            if target.is_empty() {
                continue;
            }
            for raw_rule in &group.match_rules {
                for expanded in
                    expand_group_match_rule_with_known_targets(raw_rule, target, Some(&known_targets))
                {
                    if !declared_rp.uncertain {
                        let missing: Vec<String> = extract_rule_set_provider_names(&expanded)
                            .into_iter()
                            .filter(|p| !declared_rp.names.contains(p))
                            .collect();
                        if !missing.is_empty() {
                            compile_warnings.push(StaticCheckIssue {
                                code: "skipped_group_missing_rule_provider".to_string(),
                                severity: StaticCheckSeverity::Warning,
                                message: format!(
                                    "多选组「{target}」规则 `{expanded}` 引用了未定义的 rule-providers（{}），已自动跳过以免阻断核心启动",
                                    missing.join(", ")
                                ),
                            });
                            continue;
                        }
                    }
                    push_unique(&mut rules, expanded);
                }
            }
        }
    }
    for r in &cfg.rules_override.global_append_rules {
        let trimmed = r.trim();
        if is_plausible_global_rule(trimmed) {
            push_unique(&mut rules, normalize_global_rule_for_emit(trimmed));
        }
    }

    // Group A: Always-emitted strictly domestic / system download CDN & NTP whitelist
    // (placed before `GEOSITE,cn,DIRECT` even when `geosite.dat` is present).
    // Conservative red line: never include broad overseas/hybrid root domains such as
    // `microsoft.com`, `apple.com`, `steampowered.com`, `steamcommunity.com`, `github.com`, etc.
    const ALWAYS_DOMESTIC_AND_SYSTEM_CDN_DOMAINS: &[&str] = &[
        // Microsoft connectivity checks, Windows push notifications & Windows Update download CDNs
        "msftconnecttest.com",
        "msftncsi.com",
        "wns.windows.com",
        "notify.windows.com",
        "time.windows.com",
        "windowsupdate.com",
        "update.microsoft.com",
        "dl.delivery.mp.microsoft.com",
        "tlu.dl.delivery.mp.microsoft.com",
        // Apple China downloads, push notifications & NTP
        "icloud.com.cn",
        "push.apple.com",
        "time.apple.com",
        "swcdn.apple.com",
        "appldnld.apple.com",
        "mesu.apple.com",
        "updates-http.cdn-apple.com",
        "osxapps.itunes.apple.com",
        // Steam pure download CDNs (excluding store/community)
        "steamcontent.com",
        "steamserver.net",
        "dl.steam.clngaa.com",
        "dl.steam.ksyna.com",
        "st.dl.eccdnx.com",
        "st.dl.pinyuncloud.com",
        "st.dl.bscstorage.net",
        "xz.pphimalayanrt.com",
        // Domestic NTP
        "ntp.aliyun.com",
        "ntp.tencent.com",
        "cn.pool.ntp.org",
    ];

    // Group B: Expanded fallback whitelist for strictly domestic sites and core CDNs
    // used when `geosite.dat` is absent.
    const FALLBACK_DOMESTIC_DIRECT_DOMAINS: &[&str] = &[
        // Core domestic portals & Tencent / QQ / WeChat
        "qq.com",
        "weixin.qq.com",
        "gtimg.cn",
        "gtimg.com",
        "qpic.cn",
        "qlogo.cn",
        "wechat.com",
        "wechatpay.com",
        "tenpay.com",
        "tencent.com",
        "myqcloud.com",
        "qcloud.com",
        "qcloudimg.com",
        "tencentcs.com",
        "tencent-cloud.net",
        // Taobao / Aliyun / Alipay / DingTalk / Amap (excluding international alibaba.com)
        "taobao.com",
        "tmall.com",
        "alicdn.com",
        "aliyuncs.com",
        "aliyun.com",
        "alipay.com",
        "alipayobjects.com",
        "dingtalk.com",
        "amap.com",
        "autonavi.com",
        // ByteDance / Douyin / Feishu (strictly domestic; never tiktok.com / larksuite.com)
        "douyin.com",
        "bytedance.com",
        "byteimg.com",
        "pstatp.com",
        "snssdk.com",
        "toutiao.com",
        "iesdouyin.com",
        "douyinvod.com",
        "volces.com",
        "volcengine.com",
        "feishu.cn",
        // Bilibili & video CDNs
        "bilibili.com",
        "bilivideo.com",
        "bilivideo.cn",
        "hdslb.com",
        "biliapi.com",
        "biliapi.net",
        "b23.tv",
        // NetEase / Youdao
        "163.com",
        "126.net",
        "126.com",
        "netease.com",
        "ydstatic.com",
        "youdao.com",
        // Baidu & Baidu Netdisk
        "baidu.com",
        "bdimg.com",
        "bdstatic.com",
        "bcebos.com",
        "baidupcs.com",
        // JD / Zhihu / Xiaohongshu / Weibo / Douban
        "jd.com",
        "360buyimg.com",
        "zhihu.com",
        "zhimg.com",
        "xiaohongshu.com",
        "xhscdn.com",
        "weibo.com",
        "sinaimg.cn",
        "douban.com",
        "doubanio.com",
        // Local services & e-commerce
        "meituan.com",
        "meituan.net",
        "dianping.com",
        "pinduoduo.com",
        // Domestic video / livestreaming
        "iqiyi.com",
        "youku.com",
        "mgtv.com",
        "huya.com",
        "douyu.com",
        "kuaishou.com",
        // Cloud drives & domestic developer mirrors (excluding international wps.com)
        "aliyundrive.com",
        "alipan.com",
        "quark.cn",
        "csdn.net",
        "gitee.com",
        "juejin.cn",
        "npmmirror.com",
        // OEMs, logistics & education
        "mi.com",
        "xiaomi.com",
        "miui.com",
        "huawei.com",
        "hicloud.com",
        "vmall.com",
        "sf-express.com",
        "cainiao.com",
        "edu.cn",
    ];
    if !custom_rules_only && cfg.rules_override.domestic_direct_enabled {
        push_unique(&mut rules, "DOMAIN-SUFFIX,cn,DIRECT".to_string());
        for domain in ALWAYS_DOMESTIC_AND_SYSTEM_CDN_DOMAINS {
            push_unique(&mut rules, format!("DOMAIN-SUFFIX,{domain},DIRECT"));
        }
        if has_geosite {
            push_unique(&mut rules, "GEOSITE,cn,DIRECT".to_string());
        } else {
            for domain in FALLBACK_DOMESTIC_DIRECT_DOMAINS {
                push_unique(&mut rules, format!("DOMAIN-SUFFIX,{domain},DIRECT"));
            }
        }
        if has_geoip {
            push_unique(&mut rules, "GEOIP,CN,DIRECT,no-resolve".to_string());
        }
    }

    let has_match_rule = rules.iter().any(|r| is_match_rule(r));
    if !has_match_rule {
        rules.push(format!("MATCH,{match_target}"));
    }

    root.insert(
        str_val("rules"),
        string_seq(rules.iter().map(String::as_str)),
    );

    // 9. Apply optional declarative YAML Merge Patch override (file and/or inline) without
    //    mutating the base configuration on error.
    let mut final_value = Value::Mapping(root);
    let mut applied_override_patch = false;
    let mut override_explicit_route_exclude = false;
    let mut override_explicit_tun_inet4 = false;
    let mut override_explicit_fake_ip_filter = false;
    let mut override_replaced_rules = false;
    if matches!(
        cfg.rules_override.override_mode,
        OverrideMode::MergePatch | OverrideMode::Both
    ) {
        if let Some(patch_path_str) = cfg
            .rules_override
            .override_merge_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let patch_path = Path::new(patch_path_str);
            let patch_yaml = std::fs::read_to_string(patch_path).map_err(|e| {
                CatError::Config(format!(
                    "failed to read YAML merge patch `{}`: {e}",
                    patch_path.display()
                ))
            })?;
            if override_yaml_specifies_tun_route_exclude(&patch_yaml) {
                override_explicit_route_exclude = true;
            }
            if override_yaml_specifies_tun_inet4_address(&patch_yaml) {
                override_explicit_tun_inet4 = true;
            }
            if override_yaml_specifies_dns_fake_ip_filter(&patch_yaml) {
                override_explicit_fake_ip_filter = true;
            }
            if override_yaml_specifies_rules(&patch_yaml) {
                override_replaced_rules = true;
            }
            final_value = apply_yaml_merge_patch(&final_value, &patch_yaml)?;
            applied_override_patch = true;
        }
    }
    if let Some(inline_yaml) = cfg
        .rules_override
        .inline_override_yaml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.rules_override
            .validate_inline_override_yaml()
            .map_err(CatError::Validation)?;
        if override_yaml_specifies_tun_route_exclude(inline_yaml) {
            override_explicit_route_exclude = true;
        }
        if override_yaml_specifies_tun_inet4_address(inline_yaml) {
            override_explicit_tun_inet4 = true;
        }
        if override_yaml_specifies_dns_fake_ip_filter(inline_yaml) {
            override_explicit_fake_ip_filter = true;
        }
        if override_yaml_specifies_rules(inline_yaml) {
            override_replaced_rules = true;
        }
        final_value = apply_yaml_merge_patch(&final_value, inline_yaml).map_err(|e| {
            CatError::Validation(format!(
                "内联 YAML 覆写片段应用失败（基础配置未被破坏）：{e}"
            ))
        })?;
        applied_override_patch = true;
    }

    // Re-prepend mandatory anti-loop, isolated probe core bypass, private Fake-IP NetBIOS reject
    // (recomputed from the final post-override DNS document), and private LAN/DNS safety rules at
    // the top of final `rules` so RFC 7396 sequence replacement / re-ordering can never push a
    // custom RFC1918 Fake-IP NetBIOS reject below `10.0.0.0/8 DIRECT` or leave stale range rules.
    // When the override explicitly replaced top-level `rules`, keep any user-authored rules for
    // the old range intact while still prepending the new Fake-IP range's NetBIOS rejects.
    // Likewise re-enforce mandatory anti-loop & tunnel edge entries in `dns.fake-ip-filter`.
    if applied_override_patch {
        let final_private_fake_ip_cidr = if !custom_rules_only {
            private_fake_ip_cidr_for_netbios_reject_from_final_value(&final_value)
        } else {
            None
        };
        if !override_replaced_rules && initial_private_fake_ip_cidr != final_private_fake_ip_cidr {
            if let Some(ref stale_cidr) = initial_private_fake_ip_cidr {
                let stale_rules = build_private_fake_ip_netbios_reject_rules(stale_cidr);
                if let Some(seq) = final_value
                    .as_mapping_mut()
                    .and_then(|m| m.get_mut("rules"))
                    .and_then(Value::as_sequence_mut)
                {
                    seq.retain(|entry| {
                        entry
                            .as_str()
                            .is_none_or(|s| !stale_rules.iter().any(|r| r == s))
                    });
                }
            }
        }
        let effective_mandatory = build_effective_mandatory_safety_rules(
            &mandatory_safety_rules,
            final_private_fake_ip_cidr.as_deref(),
        );
        enforce_mandatory_safety_rules_at_top(&mut final_value, &effective_mandatory);
        super::proxies_net::enforce_mandatory_fake_ip_filters(
            &mut final_value,
            &anti_loop_fake_ip_domains,
            input.extra_fake_ip_filters,
            override_explicit_fake_ip_filter,
        );
    }

    // Re-scan final `proxies[].dialer-proxy` and `proxy-providers.*.override.dialer-proxy` after
    // merge patches/inline overrides and re-clamp `tun.mtu <= 1400` whenever TUN is enabled and
    // any dialer-proxy exists (including when an override deleted `tun.mtu` via `mtu: null`).
    let (final_dialer_wrapped_proxies, final_effective_tun_mtu) =
        reconcile_post_override_dialer_and_tun_mtu(&mut final_value, effective_tun_mtu);
    dialer_wrapped_proxies = final_dialer_wrapped_proxies;

    // Re-reconcile `tun.route-exclude-address` and `tun.inet4-address` against final
    // `dns.fake-ip-range` / `dns.fake-ip-range6` after overrides unless the user explicitly
    // customized them in their override patch (allowing `[]` as an opt-out escape hatch).
    if applied_override_patch {
        if !override_explicit_route_exclude {
            let allow_im_bypass_by_cfg = cfg.tun.bypass_domestic_im_tun
                && cfg.rules_override.domestic_direct_enabled
                && !cfg.rules_override.custom_rules_only;
            reconcile_post_override_tun_route_exclude(
                &mut final_value,
                &enabled_relay_exclude_cidrs,
                &cfg.tun.route_exclude_addresses,
                extra_tun_route_exclude_cidrs,
                allow_im_bypass_by_cfg,
            );
        }
        if !override_explicit_tun_inet4 {
            reconcile_post_override_tun_inet4_address(&mut final_value);
        }
    }

    let topology = build_routing_topology(RoutingTopologyInput {
        value: &final_value,
        nodes: &compiled_nodes,
        groups: &compiled_groups,
        node_names: &node_id_to_name,
        group_names: &group_id_to_name,
        chain_only_group_ids: &chain_only_group_ids,
        effective_active_group_id: effective_active_group_id.as_deref(),
        relay_names: &relay_names_ordered,
        affinity_group_names: &affinity_group_names,
    });

    let yaml = serde_yaml_ng::to_string(&final_value)?;
    let mut validation = validate_compiled_yaml(&yaml, &relay_servers_for_validation)?;
    if !compile_warnings.is_empty() {
        validation.issues.extend(compile_warnings);
    }

    let total_proxies = final_value
        .get("proxies")
        .and_then(Value::as_sequence)
        .map_or(0, Vec::len);
    let total_groups = final_value
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .map_or(0, Vec::len);
    let total_rules = final_value
        .get("rules")
        .and_then(Value::as_sequence)
        .map_or(0, Vec::len);

    let stats = CompileStats {
        total_proxies,
        relay_proxies: relay_names_ordered.len(),
        dialer_wrapped_proxies,
        skipped_443_native_proxies,
        skipped_ipv6_proxies,
        proxy_groups: total_groups,
        total_rules,
        preaccel_active,
        effective_tun_mtu: final_effective_tun_mtu,
    };

    let sha256 = sha256_hex(yaml.as_bytes());

    Ok(CompiledCoreConfig {
        yaml,
        value: final_value,
        group_mappings,
        active_selections,
        node_id_to_proxy_name: node_id_to_name,
        topology,
        stats,
        validation,
        sha256,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ChainGraphVertex<'a> {
    Node(&'a str),
    Group(&'a str),
}

fn compute_upstream_chain_dependents_by_group<'a>(
    compiled_nodes: &[&'a ProxyNode],
    compiled_groups: &[&'a MultiGroup],
    group_filtered_members: &HashMap<String, Vec<String>>,
) -> HashMap<String, HashSet<String>> {
    let compiled_node_ids: HashSet<&'a str> =
        compiled_nodes.iter().map(|n| n.id.as_str()).collect();
    let compiled_group_ids: HashSet<&'a str> =
        compiled_groups.iter().map(|g| g.id.trim()).collect();
    let mut node_ids_by_name: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
    for &n in compiled_nodes {
        let trimmed = n.name.trim();
        if !trimmed.is_empty() {
            node_ids_by_name.entry(trimmed).or_default().push(n.id.as_str());
        }
    }
    let mut group_ids_by_name: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
    for &g in compiled_groups {
        let gid = g.id.trim();
        let gname = if g.name.trim().is_empty() {
            gid
        } else {
            g.name.trim()
        };
        if !gname.is_empty() {
            group_ids_by_name.entry(gname).or_default().push(gid);
        }
    }

    let mut rev_adj: HashMap<ChainGraphVertex<'a>, Vec<ChainGraphVertex<'a>>> = HashMap::new();
    let mut referenced_groups: HashSet<&'a str> = HashSet::new();

    for &node in compiled_nodes {
        if let Some(target) = node.chain_dialer.as_ref() {
            match target {
                ChainDialerTarget::Node { node_id } => {
                    if let Some(&target_id) = compiled_node_ids.get(node_id.trim()) {
                        rev_adj
                            .entry(ChainGraphVertex::Node(target_id))
                            .or_default()
                            .push(ChainGraphVertex::Node(node.id.as_str()));
                    }
                }
                ChainDialerTarget::Group { group_id } => {
                    if let Some(&target_gid) = compiled_group_ids.get(group_id.trim()) {
                        referenced_groups.insert(target_gid);
                        rev_adj
                            .entry(ChainGraphVertex::Group(target_gid))
                            .or_default()
                            .push(ChainGraphVertex::Node(node.id.as_str()));
                    }
                }
            }
        } else if let Some(dp) = node.legacy_raw_dialer_proxy() {
            if let Some(target_nids) = node_ids_by_name.get(dp) {
                for &target_id in target_nids {
                    if target_id != node.id.as_str() {
                        rev_adj
                            .entry(ChainGraphVertex::Node(target_id))
                            .or_default()
                            .push(ChainGraphVertex::Node(node.id.as_str()));
                    }
                }
            }
            if let Some(target_gids) = group_ids_by_name.get(dp) {
                for &target_gid in target_gids {
                    referenced_groups.insert(target_gid);
                    rev_adj
                        .entry(ChainGraphVertex::Group(target_gid))
                        .or_default()
                        .push(ChainGraphVertex::Node(node.id.as_str()));
                }
            }
        }
    }

    if referenced_groups.is_empty() {
        return HashMap::new();
    }

    for &group in compiled_groups {
        let gid = group.id.trim();
        let raw_gname = if group.name.trim().is_empty() {
            gid
        } else {
            group.name.trim()
        };
        let explicit_filtered = group_filtered_members
            .get(&group.id)
            .or_else(|| group_filtered_members.get(raw_gname));
        let static_ids: &[String] = if let Some(filtered) = explicit_filtered {
            filtered.as_slice()
        } else {
            group.member_node_ids.as_slice()
        };
        for nid in static_ids {
            if let Some(&canonical_nid) = compiled_node_ids.get(nid.as_str()) {
                rev_adj
                    .entry(ChainGraphVertex::Node(canonical_nid))
                    .or_default()
                    .push(ChainGraphVertex::Group(gid));
            }
        }
    }

    let mut result: HashMap<String, HashSet<String>> =
        HashMap::with_capacity(referenced_groups.len());
    for target_gid in referenced_groups {
        let mut upstream_nodes: HashSet<String> = HashSet::new();
        let mut visited: HashSet<ChainGraphVertex<'a>> = HashSet::new();
        let mut queue: Vec<ChainGraphVertex<'a>> = vec![ChainGraphVertex::Group(target_gid)];
        visited.insert(ChainGraphVertex::Group(target_gid));

        while let Some(curr) = queue.pop() {
            if let Some(parents) = rev_adj.get(&curr) {
                for &parent in parents {
                    if visited.insert(parent) {
                        if let ChainGraphVertex::Node(uid) = parent {
                            upstream_nodes.insert(uid.to_string());
                        }
                        queue.push(parent);
                    }
                }
            }
        }
        if !upstream_nodes.is_empty() {
            result.insert(target_gid.to_string(), upstream_nodes);
        }
    }
    result
}

struct ChainCycleGraph<'n, 'g> {
    nodes_by_id: &'g HashMap<&'n str, &'n ProxyNode>,
    group_member_node_ids: &'g HashMap<String, Vec<String>>,
    chain_index: &'g ChainResolutionIndex<'n>,
}

struct ChainCycleVisitState<'n, 'g> {
    visiting_nodes: HashSet<&'n str>,
    visited_nodes: HashSet<&'n str>,
    visiting_groups: HashSet<&'g str>,
    visited_groups: HashSet<&'g str>,
}

fn has_chain_cycle_from_node<'n, 'g>(
    start_node_id: &'n str,
    target: &ChainDialerTarget,
    graph: &ChainCycleGraph<'n, 'g>,
) -> bool {
    fn dfs_node<'n, 'g>(
        nid: &'n str,
        graph: &ChainCycleGraph<'n, 'g>,
        state: &mut ChainCycleVisitState<'n, 'g>,
    ) -> bool {
        if state.visiting_nodes.contains(nid) {
            return true;
        }
        if state.visited_nodes.contains(nid) {
            return false;
        }
        state.visiting_nodes.insert(nid);

        if let Some(&node) = graph.nodes_by_id.get(nid) {
            if let Some(next_target) = graph.chain_index.resolve_effective_target(node) {
                let cyclic = match next_target {
                    ChainDialerTarget::Node { node_id } => graph
                        .nodes_by_id
                        .get_key_value(node_id.trim())
                        .is_some_and(|(&canonical_id, _)| dfs_node(canonical_id, graph, state)),
                    ChainDialerTarget::Group { group_id } => graph
                        .group_member_node_ids
                        .get_key_value(group_id.trim())
                        .is_some_and(|(canonical_gid, _)| {
                            dfs_group(canonical_gid.as_str(), graph, state)
                        }),
                };
                if cyclic {
                    return true;
                }
            }
        }

        state.visiting_nodes.remove(nid);
        state.visited_nodes.insert(nid);
        false
    }

    fn dfs_group<'n, 'g>(
        gid: &'g str,
        graph: &ChainCycleGraph<'n, 'g>,
        state: &mut ChainCycleVisitState<'n, 'g>,
    ) -> bool {
        if state.visiting_groups.contains(gid) {
            return true;
        }
        if state.visited_groups.contains(gid) {
            return false;
        }
        state.visiting_groups.insert(gid);

        if let Some(members) = graph.group_member_node_ids.get(gid) {
            for member_nid in members {
                if let Some((&canonical_id, _)) =
                    graph.nodes_by_id.get_key_value(member_nid.as_str())
                {
                    if dfs_node(canonical_id, graph, state) {
                        return true;
                    }
                }
            }
        }

        state.visiting_groups.remove(gid);
        state.visited_groups.insert(gid);
        false
    }

    let mut state = ChainCycleVisitState {
        visiting_nodes: HashSet::new(),
        visited_nodes: HashSet::new(),
        visiting_groups: HashSet::new(),
        visited_groups: HashSet::new(),
    };
    if let Some((&canonical_start, _)) = graph.nodes_by_id.get_key_value(start_node_id) {
        state.visiting_nodes.insert(canonical_start);
    } else {
        state.visiting_nodes.insert(start_node_id);
    }

    match target {
        ChainDialerTarget::Node { node_id } => graph
            .nodes_by_id
            .get_key_value(node_id.trim())
            .is_some_and(|(&canonical_id, _)| dfs_node(canonical_id, graph, &mut state)),
        ChainDialerTarget::Group { group_id } => graph
            .group_member_node_ids
            .get_key_value(group_id.trim())
            .is_some_and(|(canonical_gid, _)| dfs_group(canonical_gid.as_str(), graph, &mut state)),
    }
}

/// Redact sensitive credential fields, controller secrets, and upstream/relay IP or domain
/// endpoints from compiled Mihomo YAML for safe UI/diagnostics preview by delegating to the
/// unified [`crate::sanitize::redact_compiled_yaml`] pipeline.
pub fn redact_compiled_yaml_for_preview(
    compiled: &CompiledCoreConfig,
    _relays: &[PreAccelRelay],
) -> CatResult<String> {
    let source_yaml = if compiled.yaml.trim().is_empty() {
        serde_yaml_ng::to_string(&compiled.value)?
    } else {
        compiled.yaml.clone()
    };
    Ok(crate::sanitize::redact_compiled_yaml(&source_yaml))
}

fn reconcile_post_override_dialer_and_tun_mtu(
    final_value: &mut Value,
    fallback_tun_mtu: u16,
) -> (usize, u16) {
    let Some(root_map) = final_value.as_mapping_mut() else {
        return (0, fallback_tun_mtu);
    };

    let proxy_dialers = root_map
        .get("proxies")
        .and_then(Value::as_sequence)
        .map(|seq| {
            seq.iter()
                .filter(|item| {
                    item.as_mapping()
                        .and_then(|m| m.get("dialer-proxy"))
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty())
                })
                .count()
        })
        .unwrap_or(0);

    let provider_dialers = root_map
        .get("proxy-providers")
        .and_then(Value::as_mapping)
        .map(|providers| {
            providers
                .values()
                .filter(|prov| {
                    prov.as_mapping()
                        .and_then(|m| m.get("override"))
                        .and_then(Value::as_mapping)
                        .and_then(|ov| ov.get("dialer-proxy"))
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty())
                })
                .count()
        })
        .unwrap_or(0);

    let total_dialers = proxy_dialers.saturating_add(provider_dialers);

    let mut effective_mtu = fallback_tun_mtu;
    if let Some(tun_map) = root_map.get_mut("tun").and_then(Value::as_mapping_mut) {
        let tun_enabled = tun_map
            .get("enable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let parsed_mtu = tun_map
            .get("mtu")
            .and_then(Value::as_u64)
            .filter(|&v| v > 0)
            .and_then(|v| u16::try_from(v).ok());

        if total_dialers > 0 && tun_enabled {
            match parsed_mtu {
                Some(mtu) if mtu <= 1400 => {
                    effective_mtu = mtu;
                }
                _ => {
                    insert_u64(tun_map, "mtu", 1400);
                    effective_mtu = 1400;
                }
            }
        } else if let Some(mtu) = parsed_mtu {
            effective_mtu = mtu;
        }
    }

    (total_dialers, effective_mtu)
}

pub(crate) fn override_yaml_specifies_tun_route_exclude(raw_yaml: &str) -> bool {
    let trimmed = raw_yaml.strip_prefix('\u{feff}').unwrap_or(raw_yaml).trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(mut parsed) = serde_yaml_ng::from_str::<Value>(trimmed) else {
        return false;
    };
    let _ = parsed.apply_merge();
    parsed
        .as_mapping()
        .and_then(|root| root.get("tun"))
        .and_then(Value::as_mapping)
        .is_some_and(|tun| tun.contains_key("route-exclude-address"))
}

pub(crate) fn override_yaml_specifies_dns_fake_ip_filter(raw_yaml: &str) -> bool {
    let trimmed = raw_yaml.strip_prefix('\u{feff}').unwrap_or(raw_yaml).trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(mut parsed) = serde_yaml_ng::from_str::<Value>(trimmed) else {
        return false;
    };
    let _ = parsed.apply_merge();
    parsed
        .as_mapping()
        .and_then(|root| root.get("dns"))
        .and_then(Value::as_mapping)
        .is_some_and(|dns| dns.contains_key("fake-ip-filter"))
}

pub(crate) fn override_yaml_specifies_rules(raw_yaml: &str) -> bool {
    let trimmed = raw_yaml.strip_prefix('\u{feff}').unwrap_or(raw_yaml).trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(mut parsed) = serde_yaml_ng::from_str::<Value>(trimmed) else {
        return false;
    };
    let _ = parsed.apply_merge();
    parsed
        .as_mapping()
        .is_some_and(|root| root.contains_key("rules"))
}

/// Returns `true` when the user's configured override merge file or inline YAML explicitly sets
/// `tun.route-exclude-address` (so L2 relay-only route-exclude preservation must NOT bypass L3).
pub fn config_has_explicit_tun_route_exclude_override(cfg: &crate::models::AppConfig) -> bool {
    if let Some(inline_yaml) = cfg.rules_override.inline_override_yaml.as_deref() {
        if override_yaml_specifies_tun_route_exclude(inline_yaml) {
            return true;
        }
    }
    if matches!(
        cfg.rules_override.override_mode,
        OverrideMode::MergePatch | OverrideMode::Both
    ) {
        if let Some(path) = cfg
            .rules_override
            .override_merge_path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            if let Ok(raw) = std::fs::read_to_string(path) {
                if override_yaml_specifies_tun_route_exclude(&raw) {
                    return true;
                }
            }
        }
    }
    false
}

fn override_yaml_specifies_tun_inet4_address(raw_yaml: &str) -> bool {
    let trimmed = raw_yaml.strip_prefix('\u{feff}').unwrap_or(raw_yaml).trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(mut parsed) = serde_yaml_ng::from_str::<Value>(trimmed) else {
        return false;
    };
    let _ = parsed.apply_merge();
    parsed
        .as_mapping()
        .and_then(|root| root.get("tun"))
        .and_then(Value::as_mapping)
        .is_some_and(|tun| tun.contains_key("inet4-address") || tun.contains_key("inet4_address"))
}

fn reconcile_post_override_tun_inet4_address(final_value: &mut Value) {
    let Some(root_map) = final_value.as_mapping_mut() else {
        return;
    };
    let dns_fake_ip_v4 = root_map
        .get("dns")
        .and_then(Value::as_mapping)
        .and_then(|dns| dns.get("fake-ip-range"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let safe_addr = super::proxies_net::derive_tun_inet4_from_fake_ip_range(&dns_fake_ip_v4);
    if let Some(tun_map) = root_map.get_mut("tun").and_then(Value::as_mapping_mut) {
        tun_map.insert(
            str_val("inet4-address"),
            string_seq(std::iter::once(safe_addr.as_str())),
        );
    }
}

fn build_private_fake_ip_netbios_reject_rules(cidr: &str) -> [String; 2] {
    [
        format!("AND,((NETWORK,UDP),(DST-PORT,137),(IP-CIDR,{cidr},no-resolve)),REJECT"),
        format!("AND,((NETWORK,UDP),(DST-PORT,138),(IP-CIDR,{cidr},no-resolve)),REJECT"),
    ]
}

/// Insert private-range Fake-IP NetBIOS UDP 137/138 reject rules into `mandatory_safety_rules`
/// strictly BEFORE `IP-CIDR,127.0.0.0/8,DIRECT,no-resolve` (the first private LAN DIRECT rule) so
/// post-override safety re-prepending preserves exact first-match precedence.
fn build_effective_mandatory_safety_rules(
    base_mandatory: &[String],
    private_fake_ip_cidr: Option<&str>,
) -> Vec<String> {
    let Some(cidr) = private_fake_ip_cidr else {
        return base_mandatory.to_vec();
    };
    let inject = build_private_fake_ip_netbios_reject_rules(cidr);
    let mut out = Vec::with_capacity(base_mandatory.len() + inject.len());
    let mut inserted = false;
    for rule in base_mandatory {
        if !inserted && rule == "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve" {
            for r in &inject {
                if !out.iter().any(|existing| existing == r) {
                    out.push(r.clone());
                }
            }
            inserted = true;
        }
        if !out.iter().any(|existing| existing == rule) {
            out.push(rule.clone());
        }
    }
    if !inserted {
        for r in &inject {
            if !out.iter().any(|existing| existing == r) {
                out.push(r.clone());
            }
        }
    }
    out
}

/// Return normalized IPv4 CIDR when Fake-IP DNS is enabled and its configured `fake_ip_range`
/// overlaps one of the private/reserved IPv4 subnets in `PRIVATE_LAN_DIRECT_RULES`, so NetBIOS
/// UDP 137/138 probes against custom private Fake-IP ranges are rejected before LAN DIRECT rules.
fn private_fake_ip_cidr_for_netbios_reject_parts(
    dns_enable: bool,
    is_fake_ip_mode: bool,
    fake_ip_range: &str,
) -> Option<String> {
    if !dns_enable || !is_fake_ip_mode {
        return None;
    }
    let trimmed = fake_ip_range.trim();
    let (ip_str, prefix_str) = trimmed.split_once('/')?;
    let v4 = ip_str.trim().parse::<std::net::Ipv4Addr>().ok()?;
    let prefix = prefix_str.trim().parse::<u8>().ok()?;
    if prefix == 0 || prefix > 32 {
        return None;
    }
    let mask = !0u32 << (32 - prefix);
    let net_u32 = u32::from(v4) & mask;
    let net_ip = std::net::Ipv4Addr::from(net_u32);
    let overlaps_private_lan = [
        (std::net::Ipv4Addr::new(127, 0, 0, 0), 8u8),
        (std::net::Ipv4Addr::new(10, 0, 0, 0), 8u8),
        (std::net::Ipv4Addr::new(100, 64, 0, 0), 10u8),
        (std::net::Ipv4Addr::new(172, 16, 0, 0), 12u8),
        (std::net::Ipv4Addr::new(192, 168, 0, 0), 16u8),
        (std::net::Ipv4Addr::new(169, 254, 0, 0), 16u8),
        (std::net::Ipv4Addr::new(224, 0, 0, 0), 4u8),
    ]
    .iter()
    .any(|&(lan_net, lan_prefix)| {
        let min_prefix = prefix.min(lan_prefix);
        let common_mask = !0u32 << (32 - min_prefix);
        (net_u32 & common_mask) == (u32::from(lan_net) & common_mask)
    });
    overlaps_private_lan.then(|| format!("{net_ip}/{prefix}"))
}

fn private_fake_ip_cidr_for_netbios_reject(cfg: &crate::models::AppConfig) -> Option<String> {
    private_fake_ip_cidr_for_netbios_reject_parts(
        cfg.dns.enable,
        cfg.dns.mode == crate::models::DnsMode::FakeIp,
        &cfg.dns.fake_ip_range,
    )
}

fn private_fake_ip_cidr_for_netbios_reject_from_final_value(final_value: &Value) -> Option<String> {
    let dns = final_value.as_mapping()?.get("dns")?.as_mapping()?;
    let dns_enable = dns.get("enable").and_then(Value::as_bool).unwrap_or(false);
    let is_fake_ip = dns
        .get("enhanced-mode")
        .and_then(Value::as_str)
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("fake-ip"));
    let fake_ip_range = dns
        .get("fake-ip-range")
        .and_then(Value::as_str)
        .unwrap_or("");
    private_fake_ip_cidr_for_netbios_reject_parts(dns_enable, is_fake_ip, fake_ip_range)
}

/// Return built-in domestic IM `PROCESS-NAME` DIRECT rules for `target_os`.
///
/// Only emitted on Windows (where desktop QQ/WeChat binaries carry `.exe` suffixes) when
/// `domestic_direct_enabled == true`, `custom_rules_only == false`, and `find_process_mode != Off`.
/// Deliberately placed outside `mandatory_safety_rules` so users retain full override control.
pub fn domestic_im_direct_process_rules_for_os(target_os: &str) -> &'static [&'static str] {
    if target_os.eq_ignore_ascii_case("windows") {
        &[
            "PROCESS-NAME,QQ.exe,DIRECT",
            "PROCESS-NAME,QQEX.exe,DIRECT",
            "PROCESS-NAME,QQProtect.exe,DIRECT",
            "PROCESS-NAME,TIM.exe,DIRECT",
            "PROCESS-NAME,WeChat.exe,DIRECT",
            "PROCESS-NAME,Weixin.exe,DIRECT",
            "PROCESS-NAME,WeChatAppEx.exe,DIRECT",
        ]
    } else {
        &[]
    }
}

fn reconcile_post_override_tun_route_exclude(
    final_value: &mut Value,
    relay_cidrs: &[String],
    user_cidrs: &[String],
    im_bypass_cidrs: &[String],
    allow_im_bypass_by_cfg: bool,
) {
    let Some(root_map) = final_value.as_mapping_mut() else {
        return;
    };
    let dns_fake_ip_v4 = root_map
        .get("dns")
        .and_then(Value::as_mapping)
        .and_then(|dns| dns.get("fake-ip-range"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let dns_fake_ip_v6 = root_map
        .get("dns")
        .and_then(Value::as_mapping)
        .and_then(|dns| dns.get("fake-ip-range6"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut ranges: Vec<&str> = Vec::with_capacity(2);
    if let Some(ref v4) = dns_fake_ip_v4 {
        ranges.push(v4.as_str());
    }
    if let Some(ref v6) = dns_fake_ip_v6 {
        ranges.push(v6.as_str());
    }

    let effective_auto_route = root_map
        .get("tun")
        .and_then(Value::as_mapping)
        .and_then(|tun| tun.get("auto-route"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let effective_im_cidrs: &[String] = if allow_im_bypass_by_cfg && effective_auto_route {
        im_bypass_cidrs
    } else {
        &[]
    };

    let excludes = super::proxies_net::build_tun_route_exclude_addresses_with_all_extras(
        &ranges,
        relay_cidrs,
        user_cidrs,
        effective_im_cidrs,
    );
    if let Some(tun_map) = root_map.get_mut("tun").and_then(Value::as_mapping_mut) {
        if excludes.is_empty() {
            tun_map.shift_remove("route-exclude-address");
        } else {
            tun_map.insert(
                str_val("route-exclude-address"),
                string_seq(excludes.iter().map(String::as_str)),
            );
        }
    }
}

#[cfg(test)]
mod geoip_metadb_tests {
    use super::*;
    use crate::models::AppConfig;

    #[test]
    fn compiler_recognizes_geoip_metadb_without_country_mmdb() {
        let tmp = std::env::temp_dir().join(format!(
            "catcloud_geoip_metadb_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        // Only place `geoip.metadb` (no `Country.mmdb` or `geoip.dat`).
        std::fs::write(tmp.join("geoip.metadb"), b"placeholder-metadb").unwrap();

        let mut cfg = AppConfig::default();
        cfg.geodata.geodata_mode = false;
        cfg.rules_override.domestic_direct_enabled = true;
        let ports = crate::core_adapter::port_guard::AllocatedPorts {
            bind_host: "127.0.0.1".to_string(),
            mixed_port: 17890,
            controller_port: 19090,
            dns_port: 11053,
            shifted: Vec::new(),
        };
        let empty_filter = HashMap::new();
        let input = CompileInput {
            config: &cfg,
            nodes: &[],
            groups: &[],
            relays: &[],
            controller_secret: "test-secret",
            allocated_ports: &ports,
            extra_prepend_rules: &[],
            extra_fake_ip_filters: &[],
            group_filtered_members: &empty_filter,
        };
        let compiled = compile_mihomo_config_with_runtime_dir(&input, Some(&tmp))
            .expect("compile with geoip.metadb");
        assert!(
            compiled.yaml.contains("GEOIP,CN,DIRECT"),
            "compiler must recognize geoip.metadb as available GeoIP database"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
