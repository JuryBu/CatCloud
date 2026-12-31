//! Node/group compilation selection, chained `dialer-proxy` expansion, dangling dialer
//! pruning, Sniffer/DNS/TUN builders, and proxy YAML mapping helpers.

use super::types::{
    CompileInput, insert_bool, insert_str, insert_u64, is_preaccel_dialer_target, push_unique,
    str_val, string_seq,
};
use super::rules::{
    collect_valid_rule_target_names, expand_group_match_rule_with_known_targets,
    extract_mihomo_rule_target,
};
use crate::core_adapter::format_host_port;
use crate::core_adapter::port_guard::AllocatedPorts;
use crate::error::{CatError, CatResult};
use crate::models::{
    AppConfig, ChainDialerTarget, MultiGroup, MultiGroupMode, PreAccelRelay, ProxyMode, ProxyNode,
    RouteTargetMode,
};
use serde_yaml_ng::{Mapping, Number, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use url::Url;

/// Strip dangling, empty, or self-referencing `dialer-proxy` entries from `compiled_proxies`
/// unless their target exists in `compiled_proxies` or `proxy_groups`. Returns the count of
/// removed `PREACCEL_SELECT_GROUP_NAME` references so callers can keep stats accurate.
pub(super) fn strip_dangling_dialer_proxies(
    compiled_proxies: &mut [Value],
    proxy_groups: &[Value],
) -> usize {
    let mut valid_dialer_targets: HashSet<String> =
        HashSet::with_capacity(compiled_proxies.len() + proxy_groups.len());
    for proxy_val in compiled_proxies.iter() {
        if let Some(name) = proxy_val
            .as_mapping()
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                valid_dialer_targets.insert(trimmed.to_string());
            }
        }
    }
    for group_val in proxy_groups {
        if let Some(name) = group_val
            .as_mapping()
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                valid_dialer_targets.insert(trimmed.to_string());
            }
        }
    }

    let mut removed_preaccel = 0usize;
    for proxy_val in compiled_proxies.iter_mut() {
        if let Some(map) = proxy_val.as_mapping_mut() {
            if !map.contains_key("dialer-proxy") {
                continue;
            }
            let self_name = map
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .map(ToString::to_string);
            let keep = map
                .get("dialer-proxy")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|target| {
                    !target.is_empty()
                        && self_name.as_deref() != Some(target)
                        && valid_dialer_targets.contains(target)
                });
            if !keep {
                let is_preaccel = map
                    .get("dialer-proxy")
                    .and_then(Value::as_str)
                    .is_some_and(is_preaccel_dialer_target);
                map.shift_remove("dialer-proxy");
                if is_preaccel {
                    removed_preaccel += 1;
                }
            }
        }
    }
    removed_preaccel
}

/// Select enabled business nodes, optional active group-ID subset, and the set of
/// chain-only relay group IDs (groups pulled in solely as `chain_dialer` / `dialer-proxy`
/// upstream relays rather than normal routing targets).
///
/// When `!compile_all_nodes`, `proxy_mode != ProxyMode::Global`, and `input.nodes.len() > 32`,
/// runs a joint `group <-> node` worklist fixed-point expansion to retain:
/// - `RouteTargetMode::Single`: `active_single_node_id` (if enabled), every
///   `independent_routing == true` group, plus any user multi-groups or nodes referenced by
///   global/extra/inline rules or emitted independent group `match_rules` and their transitive
///   dependencies;
/// - `RouteTargetMode::Group` (or Single fallback): the effective active home group, every
///   `independent_routing == true` group, any user multi-groups/nodes referenced by global/extra/
///   inline rules or emitted group `match_rules`, their transitive `fallback_pool_id` backup
///   groups, and all transitive `chain_dialer` (`Node` or `Group`) and legacy
///   `raw_config["dialer-proxy"]` relay dependencies.
///
/// Chain-only relay groups never expand `match_rules`, never hijack `default_match_target`, and
/// never trigger `need_all_enabled` fallback when empty/dynamic.
pub(super) fn select_nodes_and_groups_for_compile<'a>(
    input: &CompileInput<'a>,
) -> (Vec<&'a ProxyNode>, Option<HashSet<String>>, HashSet<String>) {
    let cfg = input.config;
    let enabled_nodes: Vec<&'a ProxyNode> = input.nodes.iter().filter(|n| n.enabled).collect();
    if enabled_nodes.is_empty() {
        return (enabled_nodes, None, HashSet::new());
    }

    let enabled_node_ids: HashSet<&'a str> = enabled_nodes.iter().map(|n| n.id.as_str()).collect();
    let mut enabled_node_by_id: HashMap<&'a str, &'a ProxyNode> =
        HashMap::with_capacity(enabled_nodes.len());
    let mut enabled_nodes_by_name: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
    for &node in &enabled_nodes {
        enabled_node_by_id.insert(node.id.as_str(), node);
        let trimmed = node.name.trim();
        if !trimmed.is_empty() {
            enabled_nodes_by_name
                .entry(trimmed)
                .or_default()
                .push(node.id.as_str());
        }
    }

    // Index all valid user multi-groups by ID and raw display name.
    let mut group_by_id: HashMap<&'a str, &'a MultiGroup> = HashMap::new();
    let mut group_ids_by_name: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
    for group in input.groups {
        let g_id = group.id.trim();
        let g_name = if group.name.trim().is_empty() {
            g_id
        } else {
            group.name.trim()
        };
        if g_name.is_empty() {
            continue;
        }
        group_by_id.insert(g_id, group);
        group_ids_by_name.entry(g_name).or_default().push(g_id);
    }

    // Discover groups referenced directly by any enabled node as a chain relay (`chain_dialer`
    // or legacy `raw_config["dialer-proxy"]`) so fallback selection of `effective_active_group_id`
    // never lets a pure chain-relay group hijack the default exit route.
    let mut direct_chain_group_ids: HashSet<&'a str> = HashSet::new();
    for &node in &enabled_nodes {
        if let Some(ChainDialerTarget::Group { group_id }) = node.chain_dialer.as_ref() {
            if let Some((&canonical_gid, _)) = group_by_id.get_key_value(group_id.trim()) {
                direct_chain_group_ids.insert(canonical_gid);
            }
        } else if let Some(dp) = node.legacy_raw_dialer_proxy() {
            if let Some(target_gids) = group_ids_by_name.get(dp) {
                for &target_gid in target_gids {
                    direct_chain_group_ids.insert(target_gid);
                }
            }
        }
    }

    // Expand direct chain-relay groups transitively along `fallback_pool_id` so neither a primary
    // chain-relay group nor its backup pool can hijack fallback `effective_active_group_id`.
    let mut chain_reachable_group_ids: HashSet<&'a str> = HashSet::new();
    let mut chain_seed_queue: Vec<&'a str> = direct_chain_group_ids.iter().copied().collect();
    while let Some(gid) = chain_seed_queue.pop() {
        if !chain_reachable_group_ids.insert(gid) {
            continue;
        }
        if let Some(group) = group_by_id.get(gid) {
            if let Some(fb_id) = group
                .fallback_pool_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some((&canonical_fb, _)) = group_by_id.get_key_value(fb_id) {
                    if !chain_reachable_group_ids.contains(canonical_fb) {
                        chain_seed_queue.push(canonical_fb);
                    }
                }
            }
        }
    }

    // 1. Determine whether direct single-node mode has a valid enabled single node selected.
    let single_mode_node_id: Option<&'a str> = if cfg.route_mode == RouteTargetMode::Single {
        cfg.active_single_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|single_id| enabled_node_ids.get(single_id).copied())
    } else {
        None
    };

    let preferred_active_group_id = cfg
        .active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut effective_active_group_id: Option<&'a str> = if single_mode_node_id.is_some() {
        None
    } else {
        preferred_active_group_id
            .and_then(|pref| group_by_id.get_key_value(pref).map(|(&k, _)| k))
    };
    if single_mode_node_id.is_none() && effective_active_group_id.is_none() {
        for group in input.groups {
            let g_id = group.id.trim();
            if !group_by_id.contains_key(g_id) || chain_reachable_group_ids.contains(g_id) {
                continue;
            }
            effective_active_group_id = Some(g_id);
            break;
        }
    }

    let mut active_node_ids: HashSet<&'a str> = HashSet::new();
    let mut node_queue: Vec<&'a str> = Vec::new();
    let mut routing_group_queue: Vec<&'a str> = Vec::new();

    if let Some(single_id) = single_mode_node_id {
        // Direct single-node mode: always keep the selected single node; orthogonal
        // `independent_routing == true` split-routing groups are still retained below while
        // unrelated non-independent groups are pruned unless referenced by rules/chain_dialer.
        if active_node_ids.insert(single_id) {
            node_queue.push(single_id);
        }
    } else {
        // Group mode (or Single fallback when active_single_node_id is absent/disabled).
        if let Some(active_gid) = effective_active_group_id {
            routing_group_queue.push(active_gid);
        }
    }
    for group in input.groups {
        if group.independent_routing {
            let g_id = group.id.trim();
            if group_by_id.contains_key(g_id) {
                routing_group_queue.push(g_id);
            }
        }
    }

    // 2. Regardless of Single or Group mode, scan global/extra rules so AI preset and custom
    //    routing rules targeting any user multi-group (or proxy node) never become dangling.
    let global_rule_iter = input
        .extra_prepend_rules
        .iter()
        .chain(cfg.rules_override.global_prepend_rules.iter())
        .chain(cfg.rules_override.global_append_rules.iter())
        .chain(
            cfg.preaccel
                .campus_direct_domains
                .iter()
                .filter(|entry| entry.contains(',')),
        );
    for raw_rule in global_rule_iter {
        if let Some(target) = extract_mihomo_rule_target(raw_rule) {
            if let Some(gids) = group_ids_by_name.get(target) {
                for &gid in gids {
                    routing_group_queue.push(gid);
                }
            }
            if let Some(nids) = enabled_nodes_by_name.get(target) {
                for &nid in nids {
                    if active_node_ids.insert(nid) {
                        node_queue.push(nid);
                    }
                }
            }
        }
    }

    // Also preserve any proxy groups or nodes referenced by `rules:` inside `inline_override_yaml`
    // so >32 node pruning never strips targets referenced by inline overrides.
    if let Some(inline_yaml) = cfg
        .rules_override
        .inline_override_yaml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(mut parsed) = serde_yaml_ng::from_str::<Value>(inline_yaml) {
            let _ = parsed.apply_merge();
            if let Some(rules_seq) = parsed
                .as_mapping()
                .and_then(|m| m.get("rules"))
                .and_then(Value::as_sequence)
            {
                for item in rules_seq {
                    if let Some(raw_rule) = item.as_str() {
                        if let Some(target) = extract_mihomo_rule_target(raw_rule) {
                            if let Some(gids) = group_ids_by_name.get(target) {
                                for &gid in gids {
                                    routing_group_queue.push(gid);
                                }
                            }
                            if let Some(nids) = enabled_nodes_by_name.get(target) {
                                for &nid in nids {
                                    if active_node_ids.insert(nid) {
                                        node_queue.push(nid);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut known_targets = collect_valid_rule_target_names(input.groups, input.nodes);
    for &g_name in group_ids_by_name.keys() {
        known_targets.insert(g_name.to_string());
    }

    let should_prune = !cfg.core_runtime.compile_all_nodes
        && cfg.proxy_mode != ProxyMode::Global
        && input.nodes.len() > 32;

    if !should_prune {
        let mut routing_group_ids: HashSet<String> = HashSet::new();
        let mut processed_routing: HashSet<&'a str> = HashSet::new();
        while let Some(gid) = routing_group_queue.pop() {
            if !processed_routing.insert(gid) {
                continue;
            }
            routing_group_ids.insert(gid.to_string());
            if let Some(group) = group_by_id.get(gid) {
                if let Some(fb_id) = group
                    .fallback_pool_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !processed_routing.contains(fb_id) {
                        routing_group_queue.push(fb_id);
                    }
                }
                if !cfg.rules_override.custom_rules_only
                    && ((single_mode_node_id.is_none() && effective_active_group_id == Some(gid))
                        || group.independent_routing)
                {
                    let g_name = if group.name.trim().is_empty() {
                        gid
                    } else {
                        group.name.trim()
                    };
                    for raw_rule in &group.match_rules {
                        for expanded in expand_group_match_rule_with_known_targets(
                            raw_rule,
                            g_name,
                            Some(&known_targets),
                        ) {
                            if let Some(target) = extract_mihomo_rule_target(&expanded) {
                                if let Some(target_gids) = group_ids_by_name.get(target) {
                                    for &target_gid in target_gids {
                                        if !processed_routing.contains(target_gid) {
                                            routing_group_queue.push(target_gid);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let chain_only_group_ids =
            chain_only_from_reachable(&chain_reachable_group_ids, &routing_group_ids);
        return (enabled_nodes, None, chain_only_group_ids);
    }

    // 3. Joint group <-> node worklist fixed-point loop.
    let mut routing_group_ids: HashSet<String> = HashSet::new();
    let mut active_group_ids: HashSet<String> = HashSet::new();
    let mut chain_only_group_ids: HashSet<String> = HashSet::new();
    let mut chain_group_queue: Vec<&'a str> = Vec::new();
    let mut processed_routing_groups: HashSet<&'a str> = HashSet::new();
    let mut processed_chain_groups: HashSet<&'a str> = HashSet::new();
    let mut processed_nodes: HashSet<&'a str> = HashSet::new();
    let mut need_all_enabled = false;

    while !routing_group_queue.is_empty()
        || !chain_group_queue.is_empty()
        || !node_queue.is_empty()
    {
        // A. Normal routing groups: expand `fallback_pool_id`, emitted `match_rules`, and members.
        while let Some(gid) = routing_group_queue.pop() {
            if !processed_routing_groups.insert(gid) {
                continue;
            }
            routing_group_ids.insert(gid.to_string());
            chain_only_group_ids.remove(gid);
            active_group_ids.insert(gid.to_string());

            let Some(&group) = group_by_id.get(gid) else {
                continue;
            };
            if let Some(fb_id) = group
                .fallback_pool_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !processed_routing_groups.contains(fb_id) {
                    routing_group_queue.push(fb_id);
                }
            }
            if !cfg.rules_override.custom_rules_only
                && ((single_mode_node_id.is_none() && effective_active_group_id == Some(gid))
                    || group.independent_routing)
            {
                let g_name = if group.name.trim().is_empty() {
                    gid
                } else {
                    group.name.trim()
                };
                for raw_rule in &group.match_rules {
                    for expanded in expand_group_match_rule_with_known_targets(
                        raw_rule,
                        g_name,
                        Some(&known_targets),
                    ) {
                        if let Some(target) = extract_mihomo_rule_target(&expanded) {
                            if let Some(target_gids) = group_ids_by_name.get(target) {
                                for &target_gid in target_gids {
                                    if !processed_routing_groups.contains(target_gid) {
                                        routing_group_queue.push(target_gid);
                                    }
                                }
                            }
                            if let Some(nids) = enabled_nodes_by_name.get(target) {
                                for &nid in nids {
                                    if active_node_ids.insert(nid) {
                                        node_queue.push(nid);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let group_name = if group.name.trim().is_empty() {
                gid
            } else {
                group.name.trim()
            };
            let explicit_filtered = input
                .group_filtered_members
                .get(&group.id)
                .or_else(|| input.group_filtered_members.get(group_name));
            if let Some(filtered_ids) = explicit_filtered {
                for nid in filtered_ids {
                    if let Some(&id_ref) = enabled_node_ids.get(nid.as_str()) {
                        if active_node_ids.insert(id_ref) {
                            node_queue.push(id_ref);
                        }
                    }
                }
            } else if !group.member_node_ids.is_empty() {
                for nid in &group.member_node_ids {
                    if let Some(&id_ref) = enabled_node_ids.get(nid.as_str()) {
                        if active_node_ids.insert(id_ref) {
                            node_queue.push(id_ref);
                        }
                    }
                }
            } else if group.mode == MultiGroupMode::ConditionalPool
                || (group.mode != MultiGroupMode::Manual && group.dynamic_filter.is_some())
            {
                need_all_enabled = true;
            }
        }

        if need_all_enabled {
            break;
        }

        // B. Chain-only relay groups: pull in `fallback_pool_id` and static/filtered enabled
        //    members only; never expand `match_rules` and never trigger `need_all_enabled` for an
        //    empty `ConditionalPool` / `dynamic_filter` relay group.
        while let Some(gid) = chain_group_queue.pop() {
            if !processed_chain_groups.insert(gid) {
                continue;
            }
            active_group_ids.insert(gid.to_string());
            if !routing_group_ids.contains(gid) {
                chain_only_group_ids.insert(gid.to_string());
            }
            let Some(&group) = group_by_id.get(gid) else {
                continue;
            };
            if let Some(fb_id) = group
                .fallback_pool_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some((&canonical_fb, _)) = group_by_id.get_key_value(fb_id) {
                    if !processed_chain_groups.contains(canonical_fb)
                        && !processed_routing_groups.contains(canonical_fb)
                    {
                        chain_group_queue.push(canonical_fb);
                    }
                }
            }

            let group_name = if group.name.trim().is_empty() {
                gid
            } else {
                group.name.trim()
            };
            let explicit_filtered = input
                .group_filtered_members
                .get(&group.id)
                .or_else(|| input.group_filtered_members.get(group_name));
            if let Some(filtered_ids) = explicit_filtered {
                for nid in filtered_ids {
                    if let Some(&id_ref) = enabled_node_ids.get(nid.as_str()) {
                        if active_node_ids.insert(id_ref) {
                            node_queue.push(id_ref);
                        }
                    }
                }
            } else if !group.member_node_ids.is_empty() {
                for nid in &group.member_node_ids {
                    if let Some(&id_ref) = enabled_node_ids.get(nid.as_str()) {
                        if active_node_ids.insert(id_ref) {
                            node_queue.push(id_ref);
                        }
                    }
                }
            }
        }

        // C. Active nodes: follow structured `chain_dialer` and legacy `raw_config["dialer-proxy"]`
        //    targets (supporting both proxy names and multi-group names) until fixed point.
        while let Some(nid) = node_queue.pop() {
            if !processed_nodes.insert(nid) {
                continue;
            }
            let Some(&node) = enabled_node_by_id.get(nid) else {
                continue;
            };
            if let Some(target) = node.chain_dialer.as_ref() {
                match target {
                    ChainDialerTarget::Node { node_id } => {
                        let target_id = node_id.trim();
                        if let Some(&id_ref) = enabled_node_ids.get(target_id) {
                            if active_node_ids.insert(id_ref) {
                                node_queue.push(id_ref);
                            }
                        }
                    }
                    ChainDialerTarget::Group { group_id } => {
                        let target_gid = group_id.trim();
                        if let Some((&canonical_gid, _)) = group_by_id.get_key_value(target_gid) {
                            if !processed_chain_groups.contains(canonical_gid)
                                && !processed_routing_groups.contains(canonical_gid)
                            {
                                chain_group_queue.push(canonical_gid);
                            }
                        }
                    }
                }
            } else if let Some(dp) = node.legacy_raw_dialer_proxy() {
                if let Some(target_nids) = enabled_nodes_by_name.get(dp) {
                    for &target_nid in target_nids {
                        if active_node_ids.insert(target_nid) {
                            node_queue.push(target_nid);
                        }
                    }
                }
                if let Some(target_gids) = group_ids_by_name.get(dp) {
                    for &target_gid in target_gids {
                        if !processed_chain_groups.contains(target_gid)
                            && !processed_routing_groups.contains(target_gid)
                        {
                            chain_group_queue.push(target_gid);
                        }
                    }
                }
            }
        }
    }

    if need_all_enabled || active_node_ids.is_empty() {
        let chain_only_unpruned =
            chain_only_from_reachable(&chain_reachable_group_ids, &routing_group_ids);
        return (enabled_nodes, None, chain_only_unpruned);
    }

    let selected: Vec<&'a ProxyNode> = enabled_nodes
        .into_iter()
        .filter(|n| active_node_ids.contains(n.id.as_str()))
        .collect();
    if selected.is_empty() {
        let all_enabled: Vec<&'a ProxyNode> = input.nodes.iter().filter(|n| n.enabled).collect();
        let chain_only_unpruned =
            chain_only_from_reachable(&chain_reachable_group_ids, &routing_group_ids);
        return (all_enabled, None, chain_only_unpruned);
    }
    (selected, Some(active_group_ids), chain_only_group_ids)
}

fn chain_only_from_reachable(
    chain_reachable_group_ids: &HashSet<&str>,
    routing_group_ids: &HashSet<String>,
) -> HashSet<String> {
    chain_reachable_group_ids
        .iter()
        .copied()
        .filter(|gid| !routing_group_ids.contains(*gid))
        .map(ToString::to_string)
        .collect()
}

pub(super) fn build_sniffer_section(
    block_quic_udp_443: bool,
    domestic_direct_enabled: bool,
    has_geoip: bool,
) -> Mapping {
    let mut map = Mapping::new();
    insert_bool(&mut map, "enable", true);
    insert_bool(&mut map, "force-dns-mapping", true);
    insert_bool(&mut map, "parse-pure-ip", true);
    insert_bool(&mut map, "override-destination", false);

    let mut sniff = Mapping::new();

    let mut http = Mapping::new();
    http.insert(
        str_val("ports"),
        Value::Sequence(vec![
            Value::Number(Number::from(80u64)),
            str_val("8080-8880"),
        ]),
    );
    // Keep `override-destination: false` on HTTP:80/8080-8880 (aligned with top-level sniffer
    // setting) so HTTP Host-based rules still work without rewriting raw target IPs of domestic
    // IM proprietary `:80` tunnel connections (e.g. QQ) or breaking QUIC SNI extraction.
    insert_bool(&mut http, "override-destination", false);
    sniff.insert(str_val("HTTP"), Value::Mapping(http));

    let mut tls = Mapping::new();
    tls.insert(
        str_val("ports"),
        Value::Sequence(vec![
            Value::Number(Number::from(443u64)),
            Value::Number(Number::from(8443u64)),
        ]),
    );
    sniff.insert(str_val("TLS"), Value::Mapping(tls));

    // When `block_quic_udp_443` and `domestic_direct_enabled` are both active while GeoIP
    // (`Country.mmdb` / `geoip.dat`) is absent, keep QUIC sniffing enabled so Mihomo can extract
    // the SNI from QUIC ClientHello on real-IP (`fake-ip-filter`) packets and match domestic IM
    // `DOMAIN-SUFFIX` DIRECT rules (e.g. QQ/WeChat) before falling through to UDP/443 REJECT.
    if !block_quic_udp_443 || (domestic_direct_enabled && !has_geoip) {
        let mut quic = Mapping::new();
        quic.insert(
            str_val("ports"),
            Value::Sequence(vec![
                Value::Number(Number::from(443u64)),
                Value::Number(Number::from(8443u64)),
            ]),
        );
        sniff.insert(str_val("QUIC"), Value::Mapping(quic));
    }

    map.insert(str_val("sniff"), Value::Mapping(sniff));
    let mut skip_domains: Vec<&str> = vec!["Mijia Cloud", "+.push.apple.com"];
    // Only add domestic IM domains to `skip-domain` when GeoIP is present or UDP/443 QUIC blocking
    // is disabled, preserving pure-IP QUIC SNI extraction in no-GeoIP environments.
    if domestic_direct_enabled && (has_geoip || !block_quic_udp_443) {
        skip_domains.extend_from_slice(&[
            "+.qq.com",
            "+.nt.qq.com.cn",
            "+.tencent.com",
            "+.gtimg.com",
            "+.gtimg.cn",
            "+.qpic.cn",
            "+.qlogo.cn",
            "+.weixin.qq.com",
            "+.wechat.com",
        ]);
    }
    map.insert(
        str_val("skip-domain"),
        string_seq(skip_domains.into_iter()),
    );
    map
}

pub(super) const DOMESTIC_DNS_FAKE_IP_FILTERS: &[&str] =
    &["dns.alidns.com", "doh.pub", "dot.pub", "dns.pub"];

pub(super) const SYSTEM_CERT_FAKE_IP_FILTERS: &[&str] = &["ctldl.windowsupdate.com"];

pub(super) const TUNNEL_EDGE_FAKE_IP_FILTERS: &[&str] =
    &["+.argotunnel.com", "+.cftunnel.com"];

pub(super) fn enforce_mandatory_fake_ip_filters(
    root: &mut Value,
    anti_loop_fake_ip_domains: &[String],
    extra_fake_ip_filters: &[String],
    override_explicit_fake_ip_filter: bool,
) {
    let Some(root_map) = root.as_mapping_mut() else {
        return;
    };
    let Some(dns_map) = root_map
        .get_mut(&str_val("dns"))
        .and_then(Value::as_mapping_mut)
    else {
        return;
    };
    // Respect explicit `fake-ip-filter-mode: whitelist` overrides:
    // - If the override also supplied its own `fake-ip-filter` list, keep it untouched;
    // - If the override ONLY flipped `fake-ip-filter-mode: whitelist` without providing a list,
    //   drop the generated blacklist so Mihomo never interprets blacklist bypass domains as a whitelist.
    if dns_map
        .get(&str_val("fake-ip-filter-mode"))
        .and_then(Value::as_str)
        .is_some_and(|mode| mode.trim().eq_ignore_ascii_case("whitelist"))
    {
        if !override_explicit_fake_ip_filter {
            dns_map.remove(&str_val("fake-ip-filter"));
        }
        return;
    }
    let mut filters: Vec<String> = dns_map
        .get(&str_val("fake-ip-filter"))
        .and_then(Value::as_sequence)
        .map(|seq| {
            seq.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    for item in DOMESTIC_DNS_FAKE_IP_FILTERS {
        push_unique(&mut filters, (*item).to_string());
    }
    for item in SYSTEM_CERT_FAKE_IP_FILTERS {
        push_unique(&mut filters, (*item).to_string());
    }
    for item in TUNNEL_EDGE_FAKE_IP_FILTERS {
        push_unique(&mut filters, (*item).to_string());
    }
    for item in anti_loop_fake_ip_domains {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            push_unique(&mut filters, trimmed.to_string());
        }
    }
    for item in extra_fake_ip_filters {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            push_unique(&mut filters, trimmed.to_string());
        }
    }
    dns_map.insert(
        str_val("fake-ip-filter"),
        string_seq(filters.iter().map(String::as_str)),
    );
}

pub(super) fn build_dns_section(
    cfg: &AppConfig,
    allocated_ports: &AllocatedPorts,
    anti_loop_fake_ip_domains: &[String],
    extra_fake_ip_filters: &[String],
    has_geosite: bool,
    has_geoip: bool,
) -> Mapping {
    let dns = &cfg.dns;
    let mut map = Mapping::new();

    let dns_host = if cfg.allow_lan {
        cfg.dns_listen_host.trim()
    } else {
        "127.0.0.1"
    };

    let mut effective_default_ns: Vec<String> = dns
        .default_nameserver
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if effective_default_ns.is_empty() {
        effective_default_ns = crate::config::DEFAULT_PURE_IP_ENCRYPTED_NAMESERVERS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    }

    let mut effective_direct_ns: Vec<String> = dns
        .direct_nameserver
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if effective_direct_ns.is_empty() {
        effective_direct_ns = crate::config::DEFAULT_PURE_IP_ENCRYPTED_NAMESERVERS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    }

    let mut effective_proxy_server_ns: Vec<String> = dns
        .proxy_server_nameserver
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if dns.respect_rules && effective_proxy_server_ns.is_empty() {
        let cleaned_default_ns: Vec<String> = dns
            .default_nameserver
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if !cleaned_default_ns.is_empty()
            && !crate::config::is_legacy_plaintext_domestic_dns_list(&cleaned_default_ns)
        {
            effective_proxy_server_ns = cleaned_default_ns;
        } else {
            effective_proxy_server_ns = crate::config::DEFAULT_PURE_IP_ENCRYPTED_NAMESERVERS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
        }
    }

    if dns.respect_rules {
        for entry in &mut effective_direct_ns {
            if !entry.contains('#') && !entry.eq_ignore_ascii_case("system") {
                entry.push_str("#DIRECT");
            }
        }
    }

    let effective_nameserver: Vec<String> = dns
        .nameserver
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|entry| {
            if dns.respect_rules
                && !entry.contains('#')
                && is_domestic_default_nameserver(entry)
            {
                format!("{entry}#DIRECT")
            } else {
                entry.to_string()
            }
        })
        .collect();

    let mut effective_fallback: Vec<String> = dns
        .fallback
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if effective_fallback.is_empty() {
        effective_fallback = vec![
            "https://1.1.1.1/dns-query".to_string(),
            "https://8.8.8.8/dns-query".to_string(),
        ];
    }

    insert_bool(&mut map, "enable", dns.enable);
    insert_str(
        &mut map,
        "listen",
        &format_host_port(dns_host, allocated_ports.dns_port),
    );
    insert_bool(&mut map, "ipv6", dns.ipv6);
    insert_bool(&mut map, "use-hosts", dns.use_hosts);
    insert_bool(&mut map, "use-system-hosts", dns.use_system_hosts);
    insert_bool(&mut map, "respect-rules", dns.respect_rules);
    insert_bool(&mut map, "prefer-h3", dns.prefer_h3);
    insert_str(&mut map, "enhanced-mode", dns.mode.as_str());
    insert_str(&mut map, "fake-ip-range", &dns.fake_ip_range);

    let mut merged_fake_ip_filter: Vec<String> = Vec::new();
    for item in &dns.fake_ip_filter {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !has_geosite && trimmed.to_ascii_lowercase().starts_with("geosite:") {
            continue;
        }
        push_unique(&mut merged_fake_ip_filter, trimmed.to_string());
    }
    if has_geosite {
        push_unique(&mut merged_fake_ip_filter, "geosite:cn".to_string());
        push_unique(&mut merged_fake_ip_filter, "geosite:private".to_string());
    }
    for item in DOMESTIC_DNS_FAKE_IP_FILTERS {
        push_unique(&mut merged_fake_ip_filter, (*item).to_string());
    }
    const DOMESTIC_IM_FAKE_IP_FILTERS: &[&str] = &[
        "+.qq.com",
        "+.qpic.cn",
        "+.qlogo.cn",
        "+.gtimg.cn",
        "+.gtimg.com",
        "+.nt.qq.com.cn",
        "+.weixin.qq.com",
        "+.wechat.com",
        "+.wechatpay.com",
        "+.tenpay.com",
        "+.tencent.com",
        "+.qcloud.com",
        "+.myqcloud.com",
        "+.qcloudimg.com",
        "+.tencentcs.com",
        "+.tencent-cloud.net",
        "+.todesk.com",
        "+.nrd.nie.163.com",
        "+.fp.ps.netease.com",
        "+.uu.163.com",
        "+.oray.com",
        "+.oray.net",
    ];
    for item in DOMESTIC_IM_FAKE_IP_FILTERS {
        push_unique(&mut merged_fake_ip_filter, (*item).to_string());
    }
    for item in SYSTEM_CERT_FAKE_IP_FILTERS {
        push_unique(&mut merged_fake_ip_filter, (*item).to_string());
    }
    // Long-lived Cloudflare Tunnel daemons (`cloudflared`) cache edge IPs aggressively; issuing
    // real IPs via `fake-ip-filter` prevents 530 deadlocks after Fake-IP pool churn/reloads while
    // keeping tunnel traffic routed through the configured proxy group under `respect-rules`.
    for item in TUNNEL_EDGE_FAKE_IP_FILTERS {
        push_unique(&mut merged_fake_ip_filter, (*item).to_string());
    }
    for item in anti_loop_fake_ip_domains {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            push_unique(&mut merged_fake_ip_filter, trimmed.to_string());
        }
    }
    for item in extra_fake_ip_filters {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            push_unique(&mut merged_fake_ip_filter, trimmed.to_string());
        }
    }
    map.insert(
        str_val("fake-ip-filter"),
        string_seq(merged_fake_ip_filter.iter().map(String::as_str)),
    );

    map.insert(
        str_val("default-nameserver"),
        string_seq(effective_default_ns.iter().map(String::as_str)),
    );
    map.insert(
        str_val("direct-nameserver"),
        string_seq(effective_direct_ns.iter().map(String::as_str)),
    );

    // Build nameserver-policy: user-configured patterns take precedence, then auto-route
    // sensitive AI / Google / GitHub / X domains through overseas DoH (`fallback`) to prevent
    // domestic DNS leakage/pollution, route campus/LAN intranet suffixes via `system` first
    // (preserving campus DHCP DNS without polluting public DoH 443 or causing TUN loops),
    // plus `geosite:cn,private -> direct-nameserver` when geosite exists.
    let mut policy_map = Mapping::new();
    let mut configured_policy_keys: HashSet<String> = HashSet::new();
    for (pattern, servers) in &dns.nameserver_policy {
        let pat_trimmed = pattern.trim();
        if pat_trimmed.is_empty() {
            continue;
        }
        if !has_geosite && pat_trimmed.to_ascii_lowercase().contains("geosite:") {
            continue;
        }
        policy_map.insert(
            str_val(pat_trimmed),
            string_seq(servers.iter().map(String::as_str)),
        );
        configured_policy_keys.insert(pat_trimmed.to_ascii_lowercase());
    }

    const AI_DNS_POLICY_DOMAINS: &[&str] = &[
        "+.anthropic.com",
        "+.claude.ai",
        "+.claude.com",
        "+.openai.com",
        "api.openai.com",
        "ios.chat.openai.com",
        "+.chatgpt.com",
        "ab.chatgpt.com",
        "+.google.com",
        "+.googleapis.com",
        "+.gstatic.com",
        "+.googleusercontent.com",
        "+.antigravity.google",
        "+.windsurf.com",
        "+.codeium.com",
        "+.codeiumdata.com",
        "+.devin.ai",
        "+.cognition.ai",
        "+.exafunction.com",
        "+.github.com",
        "+.githubusercontent.com",
        "+.githubassets.com",
        "+.github.io",
        "+.github-cloud.s3.amazonaws.com",
        "+.ghcr.io",
        "+.npmjs.org",
        "+.pypi.org",
        "+.files.pythonhosted.org",
        "+.crates.io",
        "+.static.crates.io",
        "+.static.rust-lang.org",
        "+.x.com",
        "+.twitter.com",
        "+.twimg.com",
        "+.t.co",
        "+.argotunnel.com",
        "+.cftunnel.com",
    ];
    if !cfg.rules_override.custom_rules_only {
        for &domain in AI_DNS_POLICY_DOMAINS {
            let key_lower = domain.to_ascii_lowercase();
            if !configured_policy_keys.contains(&key_lower) {
                policy_map.insert(
                    str_val(domain),
                    string_seq(effective_fallback.iter().map(String::as_str)),
                );
                configured_policy_keys.insert(key_lower);
            }
        }
    }

    // Intentionally omit port-853 DoT here so campus firewalls dropping TCP 853 never stall
    // intranet DNS resolution; keep `system` first followed by dual pure-IP 443 DoH fallbacks.
    let campus_policy_servers: [&str; 3] = if dns.respect_rules {
        [
            "system",
            "https://223.5.5.5/dns-query#DIRECT",
            "https://1.12.12.12/dns-query#DIRECT",
        ]
    } else {
        [
            "system",
            "https://223.5.5.5/dns-query",
            "https://1.12.12.12/dns-query",
        ]
    };
    const CAMPUS_INTRANET_DNS_POLICY_DOMAINS: &[&str] = &[
        "+.edu.cn",
        "+.lan",
        "+.local",
        "+.localdomain",
        "+.internal",
        "+.home.arpa",
    ];
    for &domain in CAMPUS_INTRANET_DNS_POLICY_DOMAINS {
        let key_lower = domain.to_ascii_lowercase();
        if !configured_policy_keys.contains(&key_lower) {
            policy_map.insert(
                str_val(domain),
                string_seq(campus_policy_servers.iter().copied()),
            );
            configured_policy_keys.insert(key_lower);
        }
    }
    for raw_domain in &cfg.preaccel.campus_direct_domains {
        if let Some(domain) = normalize_campus_policy_domain(raw_domain) {
            let key_lower = domain.to_ascii_lowercase();
            if !configured_policy_keys.contains(&key_lower) {
                policy_map.insert(
                    str_val(&domain),
                    string_seq(campus_policy_servers.iter().copied()),
                );
                configured_policy_keys.insert(key_lower);
            }
        }
    }

    if has_geosite && !configured_policy_keys.contains("geosite:cn,private") {
        policy_map.insert(
            str_val("geosite:cn,private"),
            string_seq(effective_direct_ns.iter().map(String::as_str)),
        );
    }
    map.insert(str_val("nameserver-policy"), Value::Mapping(policy_map));

    map.insert(
        str_val("nameserver"),
        string_seq(effective_nameserver.iter().map(String::as_str)),
    );
    map.insert(
        str_val("fallback"),
        string_seq(effective_fallback.iter().map(String::as_str)),
    );
    map.insert(
        str_val("proxy-server-nameserver"),
        string_seq(effective_proxy_server_ns.iter().map(String::as_str)),
    );

    let mut ff_map = Mapping::new();
    insert_bool(&mut ff_map, "geoip", dns.fallback_filter.geoip && has_geoip);
    insert_str(&mut ff_map, "geoip-code", &dns.fallback_filter.geoip_code);
    // `fallback-filter.geosite` is deprecated in Mihomo and triggers a warning on every start/reload;
    // geosite DNS routing is already handled by `nameserver-policy` above.
    ff_map.insert(
        str_val("ipcidr"),
        string_seq(dns.fallback_filter.ipcidr.iter().map(String::as_str)),
    );
    ff_map.insert(
        str_val("domain"),
        string_seq(dns.fallback_filter.domain.iter().map(String::as_str)),
    );
    map.insert(str_val("fallback-filter"), Value::Mapping(ff_map));

    map
}

fn normalize_campus_policy_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Campus direct entries may be Mihomo rule lines such as `DOMAIN-SUFFIX,campus.edu,DIRECT`
    // or `IP-CIDR,10.0.0.0/8,DIRECT,no-resolve`. Only extract domain payload from DOMAIN /
    // DOMAIN-SUFFIX rules; reject all other comma-bearing rules so Mihomo never splits them
    // into stray `nameserver-policy` keys.
    let candidate = if trimmed.contains(',') {
        let mut parts = trimmed.split(',').map(str::trim);
        let rule_type = parts.next().unwrap_or_default();
        let payload = parts.next().unwrap_or_default();
        if rule_type.eq_ignore_ascii_case("DOMAIN") {
            payload
        } else if rule_type.eq_ignore_ascii_case("DOMAIN-SUFFIX") {
            return normalize_campus_policy_domain(&format!("+.{payload}"));
        } else {
            return None;
        }
    } else {
        trimmed
    };
    if candidate.is_empty()
        || candidate.contains(',')
        || candidate.contains("://")
        || candidate.contains('/')
        || candidate.contains(':')
        || candidate.chars().any(char::is_whitespace)
        || crate::preaccel::parse_server_ip(candidate).is_some()
    {
        return None;
    }
    let normalized = candidate.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    if let Some(suffix) = normalized
        .strip_prefix("*.")
        .or_else(|| normalized.strip_prefix("+."))
    {
        let clean = suffix.trim_start_matches('.');
        if clean.is_empty() || clean.starts_with("geosite:") {
            return None;
        }
        return Some(format!("+.{clean}"));
    }
    if normalized.starts_with("geosite:") {
        return None;
    }
    Some(normalized)
}

fn is_domestic_default_nameserver(entry: &str) -> bool {
    let raw = entry.split('#').next().unwrap_or(entry).trim();
    if raw.is_empty() {
        return false;
    }
    let host = if raw.contains("://") {
        match Url::parse(raw) {
            Ok(u) => u
                .host_str()
                .map(|h| {
                    h.trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_ascii_lowercase()
                })
                .unwrap_or_default(),
            Err(_) => return false,
        }
    } else if let Ok(ip) = raw.parse::<IpAddr>() {
        ip.to_string()
    } else if let Ok(sock) = raw.parse::<SocketAddr>() {
        sock.ip().to_string()
    } else {
        raw.split(':').next().unwrap_or("").trim().to_ascii_lowercase()
    };

    matches!(
        host.as_str(),
        "223.5.5.5"
            | "223.6.6.6"
            | "1.12.12.12"
            | "119.29.29.29"
            | "119.28.28.28"
            | "120.53.53.53"
            | "114.114.114.114"
            | "114.114.115.115"
            | "180.76.76.76"
            | "180.184.1.1"
            | "180.184.2.2"
            | "1.2.4.8"
            | "210.2.4.8"
            | "dns.alidns.com"
            | "doh.pub"
            | "dot.pub"
            | "dns.pub"
    )
}

/// Decide whether `tun.device` should be emitted into Mihomo YAML for the given target OS.
///
/// On macOS, kernel utun interfaces strictly require `utun[0-9]*` naming (e.g. `utun9`).
/// Emitting non-utun names such as `"CatCloud"` causes Mihomo to fail loading the config on
/// macOS; omitting `device` lets Mihomo auto-allocate a valid `utun[0-9]*` device.
pub fn should_emit_tun_device_name(target_os: &str, device_name: &str) -> bool {
    let trimmed = device_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    if target_os.eq_ignore_ascii_case("macos") {
        trimmed
            .strip_prefix("utun")
            .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit()))
    } else {
        true
    }
}

/// Standard private / LAN / link-local / CGNAT CIDR blocks excluded from TUN routing so
/// LAN discovery traffic (e.g. Windows Delivery Optimization `:7680`), local NAS/printers,
/// and campus portal gateways bypass TUN directly over the physical interface without
/// triggering `dial DIRECT ... i/o timeout` log storms under `strict-route: true`.
const TUN_PRIVATE_ROUTE_EXCLUDE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// Official Cloudflare Tunnel (`cloudflared`) edge IPv4 prefixes excluded from TUN routing by
/// default so local `cloudflared` connectors bypass Wintun directly over the physical NIC instead
/// of looping or stalling inside TUN.
pub const TUN_CLOUDFLARE_TUNNEL_ROUTE_EXCLUDE_CIDRS: &[&str] = &[
    "198.41.192.0/24",
    "198.41.200.0/24",
];

fn parse_cidr_range(cidr: &str) -> Option<(IpAddr, u8)> {
    let trimmed = cidr.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip = ip_part.trim().parse::<IpAddr>().ok()?;
        let prefix = prefix_part.trim().parse::<u8>().ok()?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return None;
        }
        Some((ip, prefix))
    } else {
        let ip = trimmed.parse::<IpAddr>().ok()?;
        let prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Some((ip, prefix))
    }
}

fn cidrs_overlap(a: &str, b: &str) -> bool {
    let (Some((ip_a, p_a)), Some((ip_b, p_b))) = (parse_cidr_range(a), parse_cidr_range(b)) else {
        return false;
    };
    let min_prefix = p_a.min(p_b);
    match (ip_a, ip_b) {
        (IpAddr::V4(v4_a), IpAddr::V4(v4_b)) => {
            if min_prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - min_prefix);
            (u32::from(v4_a) & mask) == (u32::from(v4_b) & mask)
        }
        (IpAddr::V6(v6_a), IpAddr::V6(v6_b)) => {
            if min_prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - min_prefix);
            (u128::from(v6_a) & mask) == (u128::from(v6_b) & mask)
        }
        _ => false,
    }
}

/// Candidate non-default IPv4 `/30` subnets for CatCloud's Wintun adapter (`tun.inet4-address`).
///
/// Starting at `198.19.0.1/30` avoids colliding with third-party Clash / Mihomo / TAG clients
/// that default to `198.18.0.1/30` (`set ipv4 address: The object already exists`), while staying
/// inside RFC 2544 (`198.18.0.0/15`) so existing Fake-IP/LAN filters remain 100% compatible.
const TUN_INET4_ADDRESS_CANDIDATES: &[&str] = &[
    "198.19.0.1/30",
    "198.19.254.1/30",
    "198.18.254.1/30",
    "172.19.0.1/30",
];

/// Pick a safe non-overlapping `tun.inet4-address` `/30` CIDR against the active `fake-ip-range`
/// (avoiding both Mihomo's default `198.18.0.1/30` collision and any user-customized Fake-IP pool).
pub fn pick_safe_tun_inet4_address(fake_ip_range: &str) -> &'static str {
    let trimmed = fake_ip_range.trim();
    if trimmed.is_empty() {
        return TUN_INET4_ADDRESS_CANDIDATES[0];
    }
    for &candidate in TUN_INET4_ADDRESS_CANDIDATES {
        if !cidrs_overlap(candidate, trimmed) {
            return candidate;
        }
    }
    TUN_INET4_ADDRESS_CANDIDATES[0]
}

/// Derive the physical IPv4 `/30` Wintun/TUN adapter address exactly the way Mihomo v1.19.34 does
/// (`netip.PrefixFrom(dns.FakeIPRange.Addr(), 30)` — `RawTun.Inet4Address` is commented out upstream):
/// e.g. `"198.19.0.1/16"` -> `"198.19.0.1/30"`. Falls back to `"198.19.0.1/30"` for blank or non-IPv4 input.
pub fn derive_tun_inet4_from_fake_ip_range(fake_ip_range: &str) -> String {
    let trimmed = fake_ip_range.trim();
    if let Some((IpAddr::V4(v4), _prefix)) = parse_cidr_range(trimmed) {
        let octets = v4.octets();
        // When a user enters a network address ending in `.0` (e.g. `198.19.0.0/16`), normalize host
        // octet to `.1` so the derived `/30` address is a valid host interface address.
        let host_ip = if octets[3] == 0 {
            std::net::Ipv4Addr::new(octets[0], octets[1], octets[2], 1)
        } else {
            v4
        };
        return format!("{host_ip}/30");
    }
    "198.19.0.1/30".to_string()
}

/// Returns `true` when `entry` is a strict single-host public IP CIDR (`/32` for IPv4 or `/128`
/// for IPv6, excluding non-routable/private/loopback/fake-IP ranges) of the exact form emitted by
/// [`collect_public_relay_exclude_cidrs`].
pub fn is_public_relay_host_cidr(entry: &str) -> bool {
    let trimmed = entry.trim();
    let Some((ip_str, prefix_str)) = trimmed.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    if crate::preaccel::entry_geo::is_non_routable_or_fake_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(_) => prefix_str == "32",
        IpAddr::V6(_) => prefix_str == "128",
    }
}

/// Collect deduplicated public literal IP CIDRs (`/32` for IPv4, `/128` for IPv6) from enabled
/// domestic pre-acceleration relays so host traffic to those relay servers (including co-hosted
/// services or SSH) bypasses Wintun directly over the physical NIC (MTU 1500, zero TUN copy).
pub fn collect_public_relay_exclude_cidrs(relays: &[&PreAccelRelay]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for relay in relays {
        if !relay.enabled {
            continue;
        }
        let raw = relay
            .server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let Ok(ip) = raw.parse::<IpAddr>() else {
            continue;
        };
        if crate::preaccel::entry_geo::is_non_routable_or_fake_ip(ip) {
            continue;
        }
        let cidr = match ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        };
        if seen.insert(cidr.clone()) {
            out.push(cidr);
        }
    }
    out
}

/// Build the `tun.route-exclude-address` CIDR list, automatically omitting any subnet
/// that overlaps with any configured Fake-IP range (`fake-ip-range` and/or `fake-ip-range6`) so
/// custom IPv4/IPv6 Fake-IP pools are never routed outside TUN.
pub fn build_tun_route_exclude_addresses_for_ranges(fake_ip_ranges: &[&str]) -> Vec<&'static str> {
    let active_ranges: Vec<&str> = fake_ip_ranges
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    TUN_PRIVATE_ROUTE_EXCLUDE_CIDRS
        .iter()
        .chain(TUN_CLOUDFLARE_TUNNEL_ROUTE_EXCLUDE_CIDRS.iter())
        .copied()
        .filter(|cidr| !active_ranges.iter().any(|range| cidrs_overlap(cidr, range)))
        .collect()
}

/// Build `tun.route-exclude-address` combining standard private/LAN CIDRs with public literal
/// domestic relay CIDRs (`/32` / `/128`), deduplicated and filtered against active Fake-IP ranges.
pub fn build_tun_route_exclude_addresses_with_relays(
    fake_ip_ranges: &[&str],
    relay_cidrs: &[String],
) -> Vec<String> {
    build_tun_route_exclude_addresses_with_extras(fake_ip_ranges, relay_cidrs, &[])
}

/// Build `tun.route-exclude-address` combining standard private/LAN CIDRs, public literal domestic
/// relay CIDRs (`/32` / `/128`), and validated user-configured bypass CIDRs, deduplicated and
/// strictly filtered against all active Fake-IP ranges.
pub fn build_tun_route_exclude_addresses_with_extras(
    fake_ip_ranges: &[&str],
    relay_cidrs: &[String],
    user_cidrs: &[String],
) -> Vec<String> {
    build_tun_route_exclude_addresses_with_all_extras(fake_ip_ranges, relay_cidrs, user_cidrs, &[])
}

/// Returns true when automatic domestic IM (QQ/WeChat) L3 TUN bypass CIDRs are eligible to be
/// injected into `tun.route-exclude-address` under the current configuration.
pub fn is_effective_domestic_im_tun_bypass_enabled(cfg: &AppConfig) -> bool {
    cfg.tun.bypass_domestic_im_tun
        && cfg.tun.auto_route
        && cfg.rules_override.domestic_direct_enabled
        && !cfg.rules_override.custom_rules_only
}

/// Build `tun.route-exclude-address` combining standard private/LAN CIDRs, public literal domestic
/// relay CIDRs (`/32` / `/128`), validated user-configured bypass CIDRs, and validated dynamic
/// domestic IM bypass CIDRs (`/24`), deduplicated and strictly filtered against all active Fake-IP
/// ranges.
pub fn build_tun_route_exclude_addresses_with_all_extras(
    fake_ip_ranges: &[&str],
    relay_cidrs: &[String],
    user_cidrs: &[String],
    im_bypass_cidrs: &[String],
) -> Vec<String> {
    let active_ranges: Vec<&str> = fake_ip_ranges
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let mut out: Vec<String> = build_tun_route_exclude_addresses_for_ranges(&active_ranges)
        .into_iter()
        .map(ToString::to_string)
        .collect();
    let mut seen: HashSet<String> = out.iter().cloned().collect();
    for cidr in relay_cidrs {
        let trimmed = cidr.trim();
        if trimmed.is_empty() || active_ranges.iter().any(|range| cidrs_overlap(trimmed, range)) {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    for raw_extra in user_cidrs.iter().chain(im_bypass_cidrs.iter()) {
        let Ok(canonical) = crate::config::normalize_tun_route_exclude_entry(raw_extra) else {
            continue;
        };
        if active_ranges
            .iter()
            .any(|range| cidrs_overlap(&canonical, range))
        {
            continue;
        }
        if seen.insert(canonical.clone()) {
            out.push(canonical);
        }
    }
    out
}

/// Build the `tun.route-exclude-address` CIDR list for a single `fake_ip_range` CIDR.
pub fn build_tun_route_exclude_addresses(fake_ip_range: &str) -> Vec<&'static str> {
    build_tun_route_exclude_addresses_for_ranges(&[fake_ip_range])
}

/// Evaluate whether effective TUN LAN private-CIDR bypass is active for diagnostics reporting,
/// honoring `tun_active`, `cfg.tun.auto_route`, and any explicit merge/inline override YAML
/// for `tun.route-exclude-address` or `dns.fake-ip-range`/`fake-ip-range6`.
pub fn is_effective_tun_lan_bypass_enabled(cfg: &AppConfig, tun_active: bool) -> bool {
    if !tun_active || !cfg.tun.auto_route {
        return false;
    }
    let mut v4_range = cfg.dns.fake_ip_range.trim().to_string();
    let mut v6_range: Option<String> = None;
    let mut explicit_private_lan_bypass: Option<bool> = None;

    let mut inspect_override_yaml = |raw_yaml: &str| {
        let clean = raw_yaml.strip_prefix('\u{feff}').unwrap_or(raw_yaml);
        if let Ok(mut parsed) = serde_yaml_ng::from_str::<Value>(clean) {
            let _ = parsed.apply_merge();
            if let Some(tun_map) = parsed.get("tun").and_then(Value::as_mapping) {
                if let Some(explicit) = tun_map.get("route-exclude-address") {
                    let covers_private_lan = explicit.as_sequence().is_some_and(|seq| {
                        seq.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .any(|cidr| {
                                TUN_PRIVATE_ROUTE_EXCLUDE_CIDRS
                                    .iter()
                                    .any(|priv_cidr| cidrs_overlap(cidr, priv_cidr))
                            })
                    });
                    explicit_private_lan_bypass = Some(covers_private_lan);
                }
            }
            if let Some(dns_map) = parsed.get("dns").and_then(Value::as_mapping) {
                if let Some(v4) = dns_map.get("fake-ip-range").and_then(Value::as_str) {
                    v4_range = v4.trim().to_string();
                }
                if let Some(v6) = dns_map.get("fake-ip-range6").and_then(Value::as_str) {
                    let trimmed = v6.trim();
                    if !trimmed.is_empty() {
                        v6_range = Some(trimmed.to_string());
                    }
                }
            }
        }
    };

    // Mirror compiler.rs precedence: `override_merge_path` (when MergePatch | Both) first,
    // then `inline_override_yaml` so inline overrides always take final precedence.
    if matches!(
        cfg.rules_override.override_mode,
        crate::models::OverrideMode::MergePatch | crate::models::OverrideMode::Both
    ) {
        if let Some(merge_path) = cfg
            .rules_override
            .override_merge_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Ok(raw) = std::fs::read_to_string(merge_path) {
                inspect_override_yaml(&raw);
            }
        }
    }
    if let Some(inline_yaml) = cfg
        .rules_override
        .inline_override_yaml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        inspect_override_yaml(inline_yaml);
    }

    if let Some(explicit) = explicit_private_lan_bypass {
        return explicit;
    }

    let mut ranges: Vec<&str> = Vec::with_capacity(2);
    if !v4_range.is_empty() {
        ranges.push(v4_range.as_str());
    }
    if let Some(ref v6) = v6_range {
        ranges.push(v6.as_str());
    }
    TUN_PRIVATE_ROUTE_EXCLUDE_CIDRS
        .iter()
        .any(|cidr| !ranges.iter().any(|range| cidrs_overlap(cidr, range)))
}

/// Resolve all effective own TUN adapter names (including user override / live `runtime.yaml`
/// `tun.device`) and the effective IPv4 TUN address CIDR (respecting explicit override
/// `tun.inet4-address` or `dns.fake-ip-range`) for third-party TUN conflict detection.
pub fn resolve_effective_tun_device_and_inet4(
    cfg: &AppConfig,
    runtime_yaml_path: Option<&std::path::Path>,
) -> (Vec<String>, String) {
    let mut own_names: Vec<String> = Vec::new();
    let mut push_name = |raw: &str| {
        let t = raw.trim();
        if !t.is_empty() && !own_names.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            own_names.push(t.to_string());
        }
    };
    push_name(&cfg.tun.device_name);
    push_name("CatCloud");
    // Include Wintun phantom self-heal rotation slots (`CatCloud2..4` and custom base `2..4`)
    // so a transient adapter swap never falsely triggers third-party TUN conflict detection.
    for slot in 2..=4u8 {
        push_name(&format!("CatCloud{slot}"));
    }
    let trimmed_dev = cfg.tun.device_name.trim();
    if !trimmed_dev.is_empty() {
        let digits_start = trimmed_dev
            .rfind(|c: char| !c.is_ascii_digit())
            .map(|idx| idx + 1)
            .unwrap_or(0);
        let base = trimmed_dev[..digits_start].trim();
        if !base.is_empty() && !base.eq_ignore_ascii_case("CatCloud") {
            push_name(base);
            for slot in 2..=4u8 {
                push_name(&format!("{base}{slot}"));
            }
        }
    }

    let mut effective_fake_ip = cfg.dns.fake_ip_range.clone();

    let mut inspect_yaml_doc = |doc: &Value, apply_fake_ip: bool| {
        if apply_fake_ip {
            if let Some(dns_map) = doc.get("dns").and_then(Value::as_mapping) {
                if let Some(v4) = dns_map
                    .get("fake-ip-range")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    effective_fake_ip = v4.to_string();
                }
            }
        }
        if let Some(tun_map) = doc.get("tun").and_then(Value::as_mapping) {
            if let Some(dev) = tun_map.get("device").and_then(Value::as_str) {
                push_name(dev);
            }
        }
    };

    if let Some(path) = runtime_yaml_path {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let clean = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
            if let Ok(mut doc) = serde_yaml_ng::from_str::<Value>(clean) {
                let _ = doc.apply_merge();
                // Inspect live runtime.yaml for custom `tun.device` without letting an old
                // compiled `fake-ip-range` override the newly chosen config's CIDR.
                inspect_yaml_doc(&doc, false);
            }
        }
    }

    // Mirror compiler.rs override precedence strictly: only apply merge overrides when
    // `override_mode` is `MergePatch | Both`, loading `override_merge_path` first and
    // `inline_override_yaml` second so inline overrides take precedence.
    let merge_overrides_active = matches!(
        cfg.rules_override.override_mode,
        crate::models::OverrideMode::MergePatch | crate::models::OverrideMode::Both
    );
    if merge_overrides_active {
        if let Some(merge_path) = cfg
            .rules_override
            .override_merge_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Ok(raw) = std::fs::read_to_string(merge_path) {
                let clean = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
                if let Ok(mut doc) = serde_yaml_ng::from_str::<Value>(clean) {
                    let _ = doc.apply_merge();
                    inspect_yaml_doc(&doc, true);
                }
            }
        }
        if let Some(inline_yaml) = cfg
            .rules_override
            .inline_override_yaml
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let clean = inline_yaml.strip_prefix('\u{feff}').unwrap_or(inline_yaml);
            if let Ok(mut doc) = serde_yaml_ng::from_str::<Value>(clean) {
                let _ = doc.apply_merge();
                inspect_yaml_doc(&doc, true);
            }
        }
    }

    // Mihomo v1.19.34 derives the active IPv4 TUN address strictly from `dns.fake-ip-range`
    // (`/30` prefix), ignoring top-level `tun.inet4-address`.
    let target_cidr = derive_tun_inet4_from_fake_ip_range(&effective_fake_ip);
    (own_names, target_cidr)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn build_tun_section(cfg: &AppConfig, effective_mtu: u16) -> Mapping {
    build_tun_section_with_relays(cfg, effective_mtu, &[])
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn build_tun_section_with_relays(
    cfg: &AppConfig,
    effective_mtu: u16,
    relay_exclude_cidrs: &[String],
) -> Mapping {
    build_tun_section_with_relays_and_im_bypass(cfg, effective_mtu, relay_exclude_cidrs, &[])
}

pub(super) fn build_tun_section_with_relays_and_im_bypass(
    cfg: &AppConfig,
    effective_mtu: u16,
    relay_exclude_cidrs: &[String],
    im_bypass_cidrs: &[String],
) -> Mapping {
    let tun = &cfg.tun;
    let mut map = Mapping::new();
    insert_bool(&mut map, "enable", tun.enabled);
    insert_str(&mut map, "stack", tun.stack_mode.as_str());
    if should_emit_tun_device_name(std::env::consts::OS, &tun.device_name) {
        insert_str(&mut map, "device", tun.device_name.trim());
    }
    let safe_inet4 = derive_tun_inet4_from_fake_ip_range(&cfg.dns.fake_ip_range);
    map.insert(
        str_val("inet4-address"),
        string_seq(std::iter::once(safe_inet4.as_str())),
    );
    insert_bool(&mut map, "auto-route", tun.auto_route);
    insert_bool(&mut map, "auto-detect-interface", tun.auto_detect_interface);
    insert_bool(&mut map, "strict-route", tun.strict_route);
    insert_bool(&mut map, "endpoint-independent-nat", false);
    insert_u64(&mut map, "mtu", u64::from(effective_mtu));
    let effective_im_cidrs: &[String] = if is_effective_domestic_im_tun_bypass_enabled(cfg) {
        im_bypass_cidrs
    } else {
        &[]
    };
    let route_exclude = build_tun_route_exclude_addresses_with_all_extras(
        &[&cfg.dns.fake_ip_range],
        relay_exclude_cidrs,
        &cfg.tun.route_exclude_addresses,
        effective_im_cidrs,
    );
    if !route_exclude.is_empty() {
        map.insert(
            str_val("route-exclude-address"),
            string_seq(route_exclude.iter().map(String::as_str)),
        );
    }
    map.insert(
        str_val("dns-hijack"),
        string_seq(tun.dns_hijack.iter().map(String::as_str)),
    );
    map
}

pub(super) fn build_relay_proxy_mapping(relay: &PreAccelRelay, unique_name: &str) -> CatResult<Mapping> {
    let value = crate::preaccel::generator::compile_relay_to_mihomo_yaml(relay, unique_name)?;
    match value {
        Value::Mapping(map) => Ok(map),
        _ => Err(CatError::Validation(format!(
            "compiled domestic pre-acceleration relay `{unique_name}` did not produce a YAML mapping"
        ))),
    }
}

/// Tightened default AnyTLS idle-session maintenance thresholds (seconds).
///
/// Checking every 10s and retiring idle sessions after 15s keeps the maximum idle residence
/// below ~24s, preventing stale/NAT-reaped TCP sessions from bursting `failed to create session`
/// errors during short pauses while still honoring explicit positive overrides from subscriptions.
pub const ANYTLS_DEFAULT_IDLE_CHECK_INTERVAL_SEC: u64 = 10;
pub const ANYTLS_DEFAULT_IDLE_TIMEOUT_SEC: u64 = 15;

/// Normalize transport parameters on TCP-based business proxy mappings to prevent TFO stalls and
/// idle zombie-session drops (`anytls`, `trojan`, `vless`, `vmess`, `ss`, `shadowsocks`, `ssr`).
///
/// Strictly whitelisted to TCP protocols so UDP-based transports (`hysteria2`, `hy2`, `tuic`,
/// `wireguard`, etc.) are never mutated.
pub fn sanitize_business_node_transport(map: &mut Mapping, fallback_protocol: &str) {
    let proto = map
        .get("type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_protocol.trim())
        .to_ascii_lowercase();

    if !matches!(
        proto.as_str(),
        "anytls" | "trojan" | "vless" | "vmess" | "ss" | "shadowsocks" | "ssr"
    ) {
        return;
    }

    insert_bool(map, "tfo", false);

    if proto == "anytls" {
        insert_u64(map, "min-idle-session", 0);
        let has_valid_check = map
            .get("idle-session-check-interval")
            .and_then(Value::as_u64)
            .is_some_and(|v| v > 0);
        if !has_valid_check {
            insert_u64(
                map,
                "idle-session-check-interval",
                ANYTLS_DEFAULT_IDLE_CHECK_INTERVAL_SEC,
            );
        }
        let has_valid_timeout = map
            .get("idle-session-timeout")
            .and_then(Value::as_u64)
            .is_some_and(|v| v > 0);
        if !has_valid_timeout {
            insert_u64(
                map,
                "idle-session-timeout",
                ANYTLS_DEFAULT_IDLE_TIMEOUT_SEC,
            );
        }
    }
}

pub fn build_node_proxy_mapping(node: &ProxyNode, unique_name: &str) -> CatResult<Mapping> {
    let mut map = match serde_yaml_ng::to_value(&node.raw_config)? {
        Value::Mapping(m) => m,
        _ => Mapping::new(),
    };

    // Normalize both canonical `dialer-proxy` (trimmed) and underscore `dialer_proxy` alias.
    let existing_canonical = map
        .get("dialer-proxy")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string());
    match existing_canonical {
        Some(ref trimmed) if !trimmed.is_empty() => {
            insert_str(&mut map, "dialer-proxy", trimmed);
        }
        Some(_) => {
            map.shift_remove("dialer-proxy");
        }
        None => {}
    }
    if let Some(alias_val) = map.shift_remove("dialer_proxy") {
        let has_canonical = map
            .get("dialer-proxy")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_canonical {
            if let Some(alias_str) = alias_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                insert_str(&mut map, "dialer-proxy", alias_str);
            }
        }
    }

    insert_str(&mut map, "name", unique_name);
    if !map.contains_key("type") && !node.protocol.trim().is_empty() {
        insert_str(&mut map, "type", &node.protocol.trim().to_ascii_lowercase());
    }
    if !map.contains_key("server") && !node.server.trim().is_empty() {
        insert_str(&mut map, "server", node.server.trim());
    }
    if !map.contains_key("port") && node.port > 0 {
        insert_u64(&mut map, "port", u64::from(node.port));
    }

    sanitize_business_node_transport(&mut map, &node.protocol);

    Ok(map)
}
