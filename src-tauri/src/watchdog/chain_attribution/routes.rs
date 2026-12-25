use std::collections::{HashMap, HashSet};

use catcloud_core::core_adapter::config_compiler::{
    CompiledDialerBinding, CompiledRoutingTopology,
};
use catcloud_core::models::{
    AppConfig, MultiGroup, PreAccelRelay, ProxyMode, ProxyNode, RouteTargetMode,
    SubscriptionUnavailableReason, collect_unavailable_subscription_ids,
};
use catcloud_core::preaccel::generator::build_compiled_relay_id_to_proxy_name;
use catcloud_core::preaccel::{
    PREACCEL_FALLBACK_GROUP, PREACCEL_LB_GROUP, PREACCEL_SELECT_GROUP, normalize_relay_host_key,
};
use catcloud_core::storage::Storage;

use crate::commands::AppState;
use crate::watchdog::chain_probe::ProbePath;

use super::controller::{ControllerSnapshot, ProxyView};

const MAX_CANDIDATE_SCAN: usize = 12;
const MAX_RAW_MEMBER_SCAN: usize = 64;
const MAX_SHARED_LANDINGS: usize = 4;

#[derive(Clone)]
pub(super) struct NamedCloud {
    pub relay: PreAccelRelay,
    pub name: String,
}

pub(super) struct CloudEntry {
    pub affinity: bool,
    pub group_name: String,
    pub current: Option<NamedCloud>,
    pub alternatives: Vec<NamedCloud>,
}

pub(super) struct Route {
    pub landing: ProxyNode,
    pub front: Option<ProxyNode>,
    pub front_group: Option<String>,
    pub entry: Option<CloudEntry>,
    pub observed_groups: HashSet<String>,
}

impl Route {
    pub(super) fn cloud(&self) -> Option<&NamedCloud> {
        self.entry.as_ref().and_then(|entry| entry.current.as_ref())
    }

    pub(super) fn path(&self, key: String) -> ProbePath {
        ProbePath {
            key,
            cloud: self.cloud().map(|cloud| cloud.relay.clone()),
            front: self.front.clone(),
            landing: self.landing.clone(),
        }
    }

    pub(super) fn first_hop_path(&self, key: String) -> Option<ProbePath> {
        Some(ProbePath {
            key,
            cloud: self.cloud().map(|cloud| cloud.relay.clone()),
            front: None,
            landing: self.front.as_ref()?.clone(),
        })
    }
}

pub(super) enum OriginGroupSpec<'a> {
    /// Caller did not specify a source group (e.g., manual node-only diagnosis); fall back to
    /// matching primary first, then independent groups.
    Unspecified,
    /// Caller knows the exact originating business group ID; validate strictly against that group
    /// in live selector and NEVER silently fall back to another group on mismatch/drift.
    BusinessGroup(&'a str),
    /// Pure-front relay pool initiated the check via a dependent business landing node; look up
    /// references from the specified dependent business group (if provided) without conflating
    /// origin identity.
    PureFrontDependent {
        dependent_business_group_id: Option<&'a str>,
    },
}

pub(super) enum BusinessGroupLookup<'a> {
    Confirmed(&'a str, &'a str, &'a ProxyView),
    OriginUnconfirmed,
    None,
}

pub(super) struct Routes {
    pub current: Route,
    pub fronts: Vec<Route>,
    pub references: Vec<Route>,
    pub business_group: Option<String>,
    pub business_group_name: Option<String>,
    pub origin_route_unconfirmed: bool,
    pub has_business_backup_candidates: bool,
    pub shared_landings: Option<Vec<ProxyNode>>,
    pub unavailable_subs: HashMap<String, SubscriptionUnavailableReason>,
}

struct Resolver<'a> {
    db: &'a Storage,
    topology: &'a CompiledRoutingTopology,
    live: &'a ControllerSnapshot,
    relays: HashMap<String, NamedCloud>,
}

pub(super) fn build(
    st: &AppState,
    cfg: &AppConfig,
    topology: &CompiledRoutingTopology,
    live: &ControllerSnapshot,
    node_id: &str,
    origin_spec: OriginGroupSpec<'_>,
) -> Result<Routes, &'static str> {
    let db = st.storage.try_lock().map_err(|_| "节点资料暂不可读")?;
    let subs = db
        .list_subscriptions()
        .map_err(|_| "订阅资料暂不可读")?;
    let unavailable_subs = collect_unavailable_subscription_ids(&subs, chrono::Utc::now());
    let mut relays = db
        .list_preaccel_relays(true)
        .map_err(|_| "国内云资料暂不可读")?;
    relays.sort_by(|left, right| {
        left.priority
            .cmp(&right.priority)
            .then_with(|| left.id.cmp(&right.id))
    });
    let names = build_compiled_relay_id_to_proxy_name(&relays);
    let relays = relays
        .into_iter()
        .filter_map(|relay| {
            let name = names.get(&relay.id)?.clone();
            Some((name.clone(), NamedCloud { relay, name }))
        })
        .collect();
    let resolver = Resolver {
        db: &db,
        topology,
        live,
        relays,
    };
    let landing = resolver.node(node_id).ok_or("落地未生效或资料不可用")?;
    let current = resolver.route(&landing, None)?;
    let mut fronts = Vec::new();
    let mut shared_landings = None;
    if let (Some(group_id), Some(front)) = (&current.front_group, &current.front) {
        let group = resolver
            .select_group(group_id)
            .ok_or("无法确认前置组实时成员")?;
        for id in resolver
            .members(group_id, group)
            .filter(|id| *id != front.id.as_str())
            .take(MAX_RAW_MEMBER_SCAN)
        {
            if let Ok(route) = resolver.route(&landing, Some(id)) {
                if route
                    .front
                    .as_ref()
                    .is_some_and(|f| unavailable_subs.contains_key(&f.sub_id))
                {
                    continue;
                }
                fronts.push(route);
                if fronts.len() >= MAX_CANDIDATE_SCAN {
                    break;
                }
            }
        }
        shared_landings = resolver.protected_landings(group_id, node_id, &unavailable_subs);
    }
    let groups = db.list_multi_groups().map_err(|_| "业务组资料暂不可读")?;
    let business_lookup = resolver.business_group(cfg, &groups, node_id, origin_spec);
    let mut references = Vec::new();
    let mut has_business_backup_candidates = false;
    let (business_group, business_group_name, origin_route_unconfirmed) = match business_lookup {
        BusinessGroupLookup::Confirmed(group_id, group_name, proxy) => {
            has_business_backup_candidates = resolver
                .members(group_id, proxy)
                .any(|id| id != node_id && resolver.node(id).is_some());
            for id in resolver
                .members(group_id, proxy)
                .filter(|id| *id != node_id)
                .take(MAX_RAW_MEMBER_SCAN)
            {
                if let Some(node) = resolver.node(id) {
                    if unavailable_subs.contains_key(&node.sub_id) {
                        continue;
                    }
                    if distinct_endpoint(&landing, &node) {
                        if let Ok(route) = resolver.route(&node, None) {
                            if route
                                .front
                                .as_ref()
                                .is_some_and(|f| unavailable_subs.contains_key(&f.sub_id))
                            {
                                continue;
                            }
                            references.push(route);
                            if references.len() >= MAX_CANDIDATE_SCAN {
                                break;
                            }
                        }
                    }
                }
            }
            (
                Some(group_id.to_owned()),
                Some(group_name.to_owned()),
                false,
            )
        }
        BusinessGroupLookup::OriginUnconfirmed => (None, None, true),
        BusinessGroupLookup::None => (None, None, false),
    };
    Ok(Routes {
        current,
        fronts,
        references,
        business_group,
        business_group_name,
        origin_route_unconfirmed,
        has_business_backup_candidates,
        shared_landings,
        unavailable_subs,
    })
}

impl Resolver<'_> {
    fn node(&self, id: &str) -> Option<ProxyNode> {
        let compiled_name = self.topology.node_names.get(id)?;
        let live_proxy = self.live.proxies.get(compiled_name)?;
        if live_proxy.kind.is_empty() || !live_proxy.all.is_empty() {
            return None;
        }
        self.db
            .get_node(id)
            .ok()
            .flatten()
            .filter(|node| node.enabled && self.topology.matches_probe_node(node))
    }

    fn select_group(&self, id: &str) -> Option<&ProxyView> {
        if !self.topology.select_group_ids.contains(id) {
            return None;
        }
        let group = self.live.proxies.get(self.topology.group_names.get(id)?)?;
        group.kind.eq_ignore_ascii_case("Selector").then_some(group)
    }

    fn members<'a>(&'a self, id: &str, live: &'a ProxyView) -> impl Iterator<Item = &'a str> + 'a {
        self.topology
            .group_members
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|id| {
                let name = self.topology.node_names.get(id)?;
                live.all.contains(name).then_some(id.as_str())
            })
    }

    fn route(
        &self,
        landing: &ProxyNode,
        alternate_front_id: Option<&str>,
    ) -> Result<Route, &'static str> {
        use CompiledDialerBinding as Binding;
        let mut observed_groups = HashSet::new();
        let mut front_group = None;
        let front = match self.topology.bindings.get(&landing.id) {
            Some(Binding::ChainNode {
                node_id,
                proxy_name,
            }) => {
                if self.topology.node_names.get(node_id) != Some(proxy_name) {
                    return Err("单前置与当前编译代理不一致");
                }
                Some(self.node(node_id).ok_or("单前置未生效或资料不可用")?)
            }
            Some(Binding::ChainGroup {
                group_id,
                group_name,
                is_select_group: true,
            }) => {
                if self.topology.group_names.get(group_id) != Some(group_name) {
                    return Err("前置组与当前编译组不一致");
                }
                let live = self
                    .select_group(group_id)
                    .ok_or("前置组不是生效的单选组")?;
                let active = live.selected().ok_or("前置组当前选择未确认")?;
                let id = self
                    .members(group_id, live)
                    .find(|id| match alternate_front_id {
                        Some(alternate) => *id == alternate,
                        None => self
                            .topology
                            .node_names
                            .get(*id)
                            .is_some_and(|name| name == active),
                    })
                    .ok_or("前置不是已生效的真实代理")?;
                observed_groups.insert(group_name.clone());
                front_group = Some(group_id.clone());
                Some(self.node(id).ok_or("前置资料暂不可用")?)
            }
            Some(Binding::ChainGroup { .. }) => return Err("负载均衡前置没有唯一实际跳点"),
            Some(Binding::Unresolved { .. }) | None => return Err("编译绑定未解析"),
            _ => None,
        };
        let first_hop = front.as_ref().unwrap_or(landing);
        let entry = match self.topology.bindings.get(&first_hop.id) {
            Some(Binding::Direct) => None,
            Some(Binding::GlobalPreAccel) => {
                Some(self.cloud_entry(PREACCEL_SELECT_GROUP, false, &mut observed_groups)?)
            }
            Some(Binding::AffinityPreAccel(group)) => {
                Some(self.cloud_entry(group, true, &mut observed_groups)?)
            }
            _ => return Err("多级前置或首跳绑定不明，不能做等价路径对照"),
        };
        Ok(Route {
            landing: landing.clone(),
            front,
            front_group,
            entry,
            observed_groups,
        })
    }

    fn cloud_entry(
        &self,
        name: &str,
        affinity: bool,
        groups: &mut HashSet<String>,
    ) -> Result<CloudEntry, &'static str> {
        let root = self
            .live
            .proxies
            .get(name)
            .ok_or("国内云组未在控制器中生效")?;
        let expected_kind = if affinity { "Fallback" } else { "Selector" };
        if !root.kind.eq_ignore_ascii_case(expected_kind) {
            return Err("国内云组类型与编译绑定不一致");
        }
        let mut group = root;
        groups.insert(name.to_owned());
        let mut selected = group.selected().ok_or("国内云实时选择未确认")?;
        if !affinity && selected == PREACCEL_FALLBACK_GROUP {
            groups.insert(selected.to_owned());
            group = self
                .live
                .proxies
                .get(selected)
                .filter(|proxy| proxy.kind.eq_ignore_ascii_case("Fallback"))
                .ok_or("全局国内云备援组未生效")?;
            selected = group.selected().ok_or("全局国内云备援选择未确认")?;
        }
        if selected == PREACCEL_LB_GROUP {
            return Err("国内云处于负载均衡，不能把单个流量样本绑定到某朵云");
        }
        let current = if selected == "DIRECT" {
            None
        } else {
            Some(
                self.cloud_proxy(selected)
                    .ok_or("当前国内云不是可验证的单个代理")?
                    .clone(),
            )
        };
        let mut alternatives: Vec<NamedCloud> = Vec::new();
        for member in root.all.iter().chain(&group.all) {
            if let Some(cloud) = self.cloud_proxy(member) {
                let host = normalize_relay_host_key(&cloud.relay.server);
                if current
                    .as_ref()
                    .is_some_and(|current| normalize_relay_host_key(&current.relay.server) == host)
                    || alternatives
                        .iter()
                        .any(|alt| normalize_relay_host_key(&alt.relay.server) == host)
                {
                    continue;
                }
                alternatives.push(cloud.clone());
            }
        }
        Ok(CloudEntry {
            affinity,
            group_name: name.to_owned(),
            current,
            alternatives,
        })
    }

    fn cloud_proxy(&self, name: &str) -> Option<&NamedCloud> {
        let proxy = self.live.proxies.get(name)?;
        if self
            .topology
            .node_names
            .values()
            .any(|node_name| node_name == name)
            || !proxy.all.is_empty()
        {
            return None;
        }
        self.relays
            .get(name)
            .filter(|cloud| self.topology.matches_probe_relay(name, &cloud.relay))
    }

    fn business_group<'a>(
        &'a self,
        cfg: &'a AppConfig,
        groups: &'a [MultiGroup],
        landing_id: &str,
        origin_spec: OriginGroupSpec<'_>,
    ) -> BusinessGroupLookup<'a> {
        let select_active = |id: &str| -> Option<(&'a str, &'a str, &'a ProxyView)> {
            let node_name = self.topology.node_names.get(landing_id)?;
            let (stored_id, group_name) = self.topology.group_names.get_key_value(id)?;
            if self.topology.chain_only_group_ids.contains(stored_id.as_str()) {
                return None;
            }
            let group = self.select_group(stored_id.as_str())?;
            if group.selected()? != node_name.as_str()
                || !self
                    .members(stored_id.as_str(), group)
                    .any(|member_id| member_id == landing_id)
            {
                return None;
            }
            Some((stored_id.as_str(), group_name.as_str(), group))
        };

        if cfg.proxy_mode != ProxyMode::Rule {
            return match origin_spec {
                OriginGroupSpec::BusinessGroup(_) => BusinessGroupLookup::OriginUnconfirmed,
                _ => BusinessGroupLookup::None,
            };
        }

        let is_independent_business_group = |gid: &str| {
            !self.topology.chain_only_group_ids.contains(gid)
                && groups
                    .iter()
                    .any(|g| g.id == gid && g.independent_routing)
        };

        if cfg.route_mode == RouteTargetMode::Single {
            return match origin_spec {
                OriginGroupSpec::BusinessGroup(req_gid) => {
                    let req_gid = req_gid.trim();
                    if req_gid.is_empty() || !is_independent_business_group(req_gid) {
                        return BusinessGroupLookup::OriginUnconfirmed;
                    }
                    match select_active(req_gid) {
                        Some((id, name, view)) => BusinessGroupLookup::Confirmed(id, name, view),
                        None => BusinessGroupLookup::OriginUnconfirmed,
                    }
                }
                OriginGroupSpec::PureFrontDependent {
                    dependent_business_group_id: Some(dep_gid),
                } => {
                    let dep_gid = dep_gid.trim();
                    match (!dep_gid.is_empty() && is_independent_business_group(dep_gid))
                        .then(|| select_active(dep_gid))
                        .flatten()
                    {
                        Some((id, name, view)) => BusinessGroupLookup::Confirmed(id, name, view),
                        None => BusinessGroupLookup::None,
                    }
                }
                OriginGroupSpec::Unspecified
                | OriginGroupSpec::PureFrontDependent {
                    dependent_business_group_id: None,
                } => {
                    let found = groups
                        .iter()
                        .filter(|group| {
                            group.independent_routing
                                && !self.topology.chain_only_group_ids.contains(&group.id)
                        })
                        .find_map(|group| select_active(group.id.as_str()));
                    match found {
                        Some((id, name, view)) => BusinessGroupLookup::Confirmed(id, name, view),
                        None => BusinessGroupLookup::None,
                    }
                }
            };
        }

        match origin_spec {
            OriginGroupSpec::BusinessGroup(req_gid) => {
                let req_gid = req_gid.trim();
                if req_gid.is_empty() {
                    return BusinessGroupLookup::OriginUnconfirmed;
                }
                match select_active(req_gid) {
                    Some((id, name, view)) => BusinessGroupLookup::Confirmed(id, name, view),
                    None => BusinessGroupLookup::OriginUnconfirmed,
                }
            }
            OriginGroupSpec::PureFrontDependent {
                dependent_business_group_id: Some(dep_gid),
            } => {
                let dep_gid = dep_gid.trim();
                match (!dep_gid.is_empty()).then(|| select_active(dep_gid)).flatten() {
                    Some((id, name, view)) => BusinessGroupLookup::Confirmed(id, name, view),
                    None => BusinessGroupLookup::None,
                }
            }
            OriginGroupSpec::Unspecified
            | OriginGroupSpec::PureFrontDependent {
                dependent_business_group_id: None,
            } => {
                let primary = cfg
                    .active_group_id
                    .as_deref()
                    .filter(|id| {
                        self.topology.group_names.contains_key(*id)
                            && !self.topology.chain_only_group_ids.contains(*id)
                    })
                    .or_else(|| {
                        groups.iter().map(|group| group.id.as_str()).find(|id| {
                            self.topology.group_names.contains_key(*id)
                                && !self.topology.chain_only_group_ids.contains(*id)
                        })
                    });
                let found = primary.and_then(select_active).or_else(|| {
                    groups
                        .iter()
                        .filter(|group| {
                            group.independent_routing
                                && !self.topology.chain_only_group_ids.contains(&group.id)
                        })
                        .find_map(|group| select_active(group.id.as_str()))
                });
                match found {
                    Some((id, name, view)) => BusinessGroupLookup::Confirmed(id, name, view),
                    None => BusinessGroupLookup::None,
                }
            }
        }
    }

    fn protected_landings(
        &self,
        group_id: &str,
        landing_id: &str,
        unavailable_subs: &HashMap<String, SubscriptionUnavailableReason>,
    ) -> Option<Vec<ProxyNode>> {
        let mut dependents: Vec<&str> = self
            .topology
            .chain_group_dependents
            .get(group_id)?
            .iter()
            .map(String::as_str)
            .collect();
        dependents.extend(self.topology.bindings.iter().filter_map(
            |(id, binding)| match binding {
                CompiledDialerBinding::ChainGroup {
                    group_id: bound, ..
                } if bound == group_id => Some(id.as_str()),
                _ => None,
            },
        ));
        dependents.sort_unstable();
        dependents.dedup();
        if !dependents.contains(&landing_id) || dependents.len() > MAX_SHARED_LANDINGS + 1 {
            return None;
        }
        let has_more_hops = self
            .topology
            .bindings
            .values()
            .any(|binding| match binding {
                CompiledDialerBinding::ChainNode { node_id, .. } => {
                    dependents.contains(&node_id.as_str())
                }
                CompiledDialerBinding::ChainGroup {
                    group_id: target, ..
                } => self
                    .topology
                    .group_members
                    .get(target)
                    .is_some_and(|members| {
                        members.iter().any(|id| dependents.contains(&id.as_str()))
                    }),
                _ => false,
            });
        if has_more_hops {
            return None;
        }
        dependents.into_iter().filter(|id| *id != landing_id).map(|id| {
            if !matches!(self.topology.bindings.get(id), Some(CompiledDialerBinding::ChainGroup {
                group_id: target, is_select_group: true, ..
            }) if target == group_id) {
                return None;
            }
            self.node(id)
                .filter(|node| !unavailable_subs.contains_key(&node.sub_id))
        }).collect()
    }
}

pub(super) fn distinct_endpoint(left: &ProxyNode, right: &ProxyNode) -> bool {
    !left.server.trim().is_empty()
        && !right.server.trim().is_empty()
        && (normalize_relay_host_key(&left.server) != normalize_relay_host_key(&right.server)
            || left.port != right.port)
}

pub(super) fn distinct_normalized_host(left: &ProxyNode, right: &ProxyNode) -> bool {
    let lh = normalize_relay_host_key(&left.server);
    let rh = normalize_relay_host_key(&right.server);
    !lh.is_empty() && !rh.is_empty() && lh != rh
}
