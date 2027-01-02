use super::rules::{extract_mihomo_rule_target, is_builtin_mihomo_rule_target};
use super::types::{
    CompiledDialerBinding, CompiledRoutingTopology, PREACCEL_FALLBACK_GROUP_NAME,
    PREACCEL_LB_GROUP_NAME, PREACCEL_SELECT_GROUP_NAME,
};
use crate::preaccel::generator::PREACCEL_LB_AVOID_GROUP_PREFIX;
use crate::models::{MultiGroup, MultiGroupMode, MultiGroupState, PreAccelRelay, ProxyNode};
use serde_yaml_ng::{Mapping, Value};
use std::collections::{HashMap, HashSet};

pub(super) struct RoutingTopologyInput<'a> {
    pub(super) value: &'a Value,
    pub(super) nodes: &'a [&'a ProxyNode],
    pub(super) groups: &'a [&'a MultiGroup],
    pub(super) node_names: &'a HashMap<String, String>,
    pub(super) group_names: &'a HashMap<String, String>,
    pub(super) chain_only_group_ids: &'a HashSet<String>,
    pub(super) effective_active_group_id: Option<&'a str>,
    pub(super) relay_names: &'a [String],
    pub(super) affinity_group_names: &'a [String],
}

#[derive(Clone, Copy)]
enum FinalEntry<'a> {
    Proxy(&'a Mapping),
    Group(&'a Mapping),
}

struct FinalRoutes<'a> {
    entries: HashMap<&'a str, Option<FinalEntry<'a>>>,
}

impl<'a> FinalRoutes<'a> {
    fn new(value: &'a Value) -> Self {
        let mut entries = HashMap::new();
        for (key, is_group) in [("proxies", false), ("proxy-groups", true)] {
            for item in sequence(value.get(key)).filter_map(Value::as_mapping) {
                let Some(name) = string_field(item, "name").filter(|name| !name.trim().is_empty())
                else {
                    continue;
                };
                let entry = if is_group {
                    FinalEntry::Group(item)
                } else {
                    FinalEntry::Proxy(item)
                };
                entries
                    .entry(name)
                    .and_modify(|previous| *previous = None)
                    .or_insert(Some(entry));
            }
        }
        Self { entries }
    }

    fn entry(&self, name: &str) -> Option<FinalEntry<'a>> {
        if is_builtin_mihomo_rule_target(name) || name == "GLOBAL" {
            return None;
        }
        self.entries.get(name).copied().flatten()
    }

    fn proxy(&self, name: &str) -> Option<&'a Mapping> {
        match self.entry(name)? {
            FinalEntry::Proxy(proxy)
                if string_field(proxy, "type").is_some_and(|kind| {
                    !kind.is_empty() && !is_builtin_mihomo_rule_target(kind)
                }) =>
            {
                Some(proxy)
            }
            _ => None,
        }
    }

    fn group(&self, name: &str) -> Option<&'a Mapping> {
        match self.entry(name)? {
            FinalEntry::Group(group)
                if string_field(group, "type").is_some_and(|kind| !kind.trim().is_empty()) =>
            {
                Some(group)
            }
            _ => None,
        }
    }
}

fn sequence(values: Option<&Value>) -> impl Iterator<Item = &Value> {
    values.and_then(Value::as_sequence).into_iter().flatten()
}

fn string_field<'a>(mapping: &'a Mapping, key: &str) -> Option<&'a str> {
    mapping.get(key).and_then(Value::as_str)
}

fn member_names(group: &Mapping) -> impl Iterator<Item = &str> {
    sequence(group.get("proxies")).filter_map(Value::as_str)
}

fn fingerprint(mut mapping: Mapping) -> Option<String> {
    mapping.shift_remove("dialer-proxy");
    mapping.shift_remove("name");
    let bytes = serde_json::to_vec(&mapping).ok()?;
    Some(super::types::sha256_hex(&bytes))
}

impl CompiledRoutingTopology {
    pub fn matches_probe_node(&self, node: &ProxyNode) -> bool {
        let Some(name) = self.node_names.get(&node.id) else {
            return false;
        };
        let Some(expected) = self.proxy_fingerprints.get(name) else {
            return false;
        };
        super::proxies_net::build_node_proxy_mapping(node, name)
            .ok()
            .and_then(fingerprint)
            .as_ref()
            == Some(expected)
    }

    pub fn matches_probe_relay(&self, name: &str, relay: &PreAccelRelay) -> bool {
        let Some(expected) = self.proxy_fingerprints.get(name) else {
            return false;
        };
        super::proxies_net::build_relay_proxy_mapping(relay, name)
            .ok()
            .and_then(fingerprint)
            .as_ref()
            == Some(expected)
    }
}

pub(super) fn build_routing_topology(input: RoutingTopologyInput<'_>) -> CompiledRoutingTopology {
    let routes = FinalRoutes::new(input.value);
    let mut topology = CompiledRoutingTopology::default();
    topology.node_names.extend(
        input
            .node_names
            .iter()
            .filter(|(_, name)| routes.proxy(name).is_some())
            .map(|(id, name)| (id.clone(), name.clone())),
    );
    for name in topology.node_names.values().chain(input.relay_names.iter()) {
        let Some(proxy) = routes.proxy(name) else {
            continue;
        };
        if proxy.contains_key("dialer-proxy") && input.relay_names.contains(name) {
            continue;
        }
        if let Some(digest) = fingerprint(proxy.clone()) {
            topology.proxy_fingerprints.insert(name.clone(), digest);
        }
    }
    let node_ids_by_name: HashMap<&str, &str> = topology
        .node_names
        .iter()
        .map(|(id, name)| (name.as_str(), id.as_str()))
        .collect();

    for &group in input.groups {
        let Some(name) = input.group_names.get(group.id.trim()) else {
            continue;
        };
        let Some(final_group) = routes.group(name) else {
            continue;
        };
        topology.group_names.insert(group.id.clone(), name.clone());
        if string_field(final_group, "type") == Some("select") {
            topology.select_group_ids.insert(group.id.clone());
        }
        let mut seen = HashSet::new();
        let members = if group.mode != MultiGroupMode::Manual
            && group.state == MultiGroupState::CircuitOpen
        {
            Vec::new()
        } else {
            member_names(final_group)
                .filter_map(|name| node_ids_by_name.get(name).copied())
                .filter(|id| seen.insert(*id))
                .map(str::to_owned)
                .collect()
        };
        topology.group_members.insert(group.id.clone(), members);
    }

    let mut front_groups = Vec::new();
    let mut business_groups = Vec::new();
    let mut groups_by_name = HashMap::new();
    for &group in input.groups {
        if let Some(name) = topology.group_names.get(&group.id).map(String::as_str) {
            groups_by_name.insert(name, group);
            if input.chain_only_group_ids.contains(group.id.trim()) {
                front_groups.push(name);
            }
            if group.independent_routing || input.effective_active_group_id == Some(group.id.trim())
            {
                business_groups.push(name);
            }
        }
    }
    business_groups.extend(
        sequence(input.value.get("rules"))
            .filter_map(Value::as_str)
            .filter_map(extract_mihomo_rule_target),
    );

    let domestic = DomesticGroups::new(&routes, input.relay_names, input.affinity_group_names);
    for &node in input.nodes {
        let binding = if let Some(proxy) = topology
            .node_names
            .get(&node.id)
            .and_then(|name| routes.proxy(name))
        {
            if let Some(target) = string_field(proxy, "dialer-proxy") {
                if groups_by_name.contains_key(target) {
                    front_groups.push(target);
                }
            }
            resolve_binding(
                node,
                proxy,
                &routes,
                &node_ids_by_name,
                &groups_by_name,
                &topology,
                &domestic,
            )
        } else {
            unresolved("节点在最终配置中不存在、重名或已被覆写为非真实代理")
        };
        if let CompiledDialerBinding::ChainGroup { group_id, .. } = &binding {
            topology
                .chain_group_dependents
                .entry(group_id.clone())
                .or_default()
                .push(node.id.clone());
        }
        topology.bindings.insert(node.id.clone(), binding);
    }
    for landings in topology.chain_group_dependents.values_mut() {
        landings.sort_unstable();
        landings.dedup();
    }

    let business = group_reachability(
        &routes,
        &groups_by_name,
        &topology.group_names,
        business_groups,
    );
    topology.chain_only_group_ids = group_reachability(
        &routes,
        &groups_by_name,
        &topology.group_names,
        front_groups,
    )
    .difference(&business)
    .filter_map(|name| groups_by_name.get(name).map(|group| group.id.clone()))
    .collect();
    topology
}

fn group_reachability<'a>(
    routes: &FinalRoutes<'a>,
    groups_by_name: &HashMap<&'a str, &MultiGroup>,
    group_names: &'a HashMap<String, String>,
    mut pending: Vec<&'a str>,
) -> HashSet<&'a str> {
    let mut reached = HashSet::new();
    while let Some(name) = pending.pop() {
        let Some(group) = routes.group(name) else {
            continue;
        };
        if reached.insert(name) {
            pending.extend(member_names(group));
            if let Some(fallback) = groups_by_name
                .get(name)
                .and_then(|group| group.fallback_pool_id.as_deref())
                .and_then(|id| group_names.get(id.trim()))
            {
                pending.push(fallback);
            }
        }
    }
    reached
}

fn resolve_binding(
    node: &ProxyNode,
    proxy: &Mapping,
    routes: &FinalRoutes<'_>,
    node_ids_by_name: &HashMap<&str, &str>,
    groups_by_name: &HashMap<&str, &MultiGroup>,
    topology: &CompiledRoutingTopology,
    domestic: &DomesticGroups<'_>,
) -> CompiledDialerBinding {
    let expects_chain = node.has_effective_chain_dialer();
    let target = match proxy.get("dialer-proxy") {
        None | Some(Value::Null) => {
            return if expects_chain {
                unresolved("仍配置了前置接力，但最终节点未保留有效 dialer-proxy")
            } else {
                CompiledDialerBinding::Direct
            };
        }
        Some(value) => match value.as_str().filter(|target| !target.trim().is_empty()) {
            Some(target) => target,
            None => return unresolved("最终 dialer-proxy 为空或不是名称"),
        },
    };

    if target == "DIRECT" && !expects_chain {
        return CompiledDialerBinding::Direct;
    }
    if let Some(&target_id) = node_ids_by_name.get(target) {
        return if target_id == node.id {
            unresolved("前置接力指回当前节点")
        } else {
            CompiledDialerBinding::ChainNode {
                node_id: target_id.to_owned(),
                proxy_name: target.to_owned(),
            }
        };
    }
    if let Some(group) = groups_by_name.get(target) {
        let is_select_group = topology.select_group_ids.contains(&group.id);
        let members = &topology.group_members[&group.id];
        let selectable_head = !is_select_group
            || routes
                .group(target)
                .and_then(|group| group.get("proxies"))
                .and_then(Value::as_sequence)
                .and_then(|members| members.first())
                .and_then(Value::as_str)
                .is_some_and(|name| node_ids_by_name.contains_key(name));
        return if members.is_empty() || !selectable_head || members.contains(&node.id) {
            unresolved("前置组为空、已熔断、默认选中内置或未知目标，或成员含当前落地")
        } else {
            CompiledDialerBinding::ChainGroup {
                group_id: group.id.clone(),
                group_name: target.to_owned(),
                is_select_group,
            }
        };
    }
    if target == PREACCEL_SELECT_GROUP_NAME && domestic.global {
        return CompiledDialerBinding::GlobalPreAccel;
    }
    if domestic.affinity.contains(target) {
        return CompiledDialerBinding::AffinityPreAccel(target.to_owned());
    }
    unresolved("最终前置名称无法唯一解析为可用的节点、组或国内云入口")
}

fn unresolved(reason: &str) -> CompiledDialerBinding {
    CompiledDialerBinding::Unresolved {
        reason: reason.to_owned(),
    }
}

struct DomesticGroups<'a> {
    global: bool,
    affinity: HashSet<&'a str>,
}

impl<'a> DomesticGroups<'a> {
    fn new(routes: &FinalRoutes<'_>, relays: &[String], affinity_groups: &'a [String]) -> Self {
        let relays: HashSet<&str> = relays
            .iter()
            .map(String::as_str)
            .filter(|name| routes.proxy(name).is_some())
            .collect();
        let relay = |name: &str| relays.contains(name);
        let load_balance = domestic_group(routes, PREACCEL_LB_GROUP_NAME, "load-balance", relay);
        let avoid_load_balance = |name: &str| {
            name.starts_with(PREACCEL_LB_AVOID_GROUP_PREFIX)
                && name != PREACCEL_LB_AVOID_GROUP_PREFIX
                && domestic_group(routes, name, "load-balance", relay)
        };
        let relay_or_balance =
            |name: &str| relay(name) || (load_balance && name == PREACCEL_LB_GROUP_NAME);
        let fallback = domestic_group(
            routes,
            PREACCEL_FALLBACK_GROUP_NAME,
            "fallback",
            relay_or_balance,
        );
        let global = domestic_group(routes, PREACCEL_SELECT_GROUP_NAME, "select", |name| {
            relay_or_balance(name)
                || avoid_load_balance(name)
                || (fallback && name == PREACCEL_FALLBACK_GROUP_NAME)
        });
        let affinity = affinity_groups
            .iter()
            .map(String::as_str)
            .filter(|name| domestic_group(routes, name, "fallback", relay))
            .collect();
        Self { global, affinity }
    }
}

fn domestic_group(
    routes: &FinalRoutes<'_>,
    name: &str,
    kind: &str,
    is_domestic_member: impl Fn(&str) -> bool,
) -> bool {
    let Some(group) = routes.group(name) else {
        return false;
    };
    if string_field(group, "type") != Some(kind)
        || sequence(group.get("use")).next().is_some()
        || [
            "include-all",
            "include-all-proxies",
            "include-all-providers",
        ]
        .iter()
        .any(|key| group.get(*key).and_then(Value::as_bool) == Some(true))
    {
        return false;
    }
    let mut has_relay = false;
    for member in sequence(group.get("proxies")) {
        match member.as_str() {
            Some("DIRECT") if kind != "load-balance" => {}
            Some(name) if is_domestic_member(name) => has_relay = true,
            _ => return false,
        }
    }
    has_relay
}

#[cfg(test)]
#[path = "routing_topology_tests.rs"]
mod tests;
