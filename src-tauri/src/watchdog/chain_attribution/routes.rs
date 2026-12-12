use std::collections::{HashMap, HashSet};

use catcloud_core::core_adapter::config_compiler::{
    CompiledDialerBinding, CompiledRoutingTopology,
};
use catcloud_core::models::{
    AppConfig, MultiGroup, PreAccelRelay, ProxyMode, ProxyNode, RouteTargetMode,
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

pub(super) struct Routes {
    pub current: Route,
    pub fronts: Vec<Route>,
    pub references: Vec<Route>,
    pub business_group: Option<String>,
    pub business_group_name: Option<String>,
    pub shared_landings: Option<Vec<ProxyNode>>,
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
) -> Result<Routes, &'static str> {
    let db = st.storage.try_lock().map_err(|_| "节点资料暂不可读")?;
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
            .take(MAX_CANDIDATE_SCAN)
        {
            if let Ok(route) = resolver.route(&landing, Some(id)) {
                fronts.push(route);
            }
        }
        shared_landings = resolver.protected_landings(group_id, node_id);
    }
    let groups = db.list_multi_groups().map_err(|_| "业务组资料暂不可读")?;
    let business = resolver.business_group(cfg, &groups, node_id);
    let mut references = Vec::new();
    if let Some((group_id, _, proxy)) = &business {
        for id in resolver
            .members(group_id, proxy)
            .filter(|id| *id != node_id)
            .take(MAX_CANDIDATE_SCAN)
        {
            if let Some(node) = resolver.node(id) {
                if distinct_endpoint(&landing, &node) {
                    if let Ok(route) = resolver.route(&node, None) {
                        references.push(route);
                    }
                }
            }
        }
    }
    let (business_group, business_group_name) = business.map_or((None, None), |(id, name, _)| {
        (Some(id.to_owned()), Some(name.to_owned()))
    });
    Ok(Routes {
        current,
        fronts,
        references,
        business_group,
        business_group_name,
        shared_landings,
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
    ) -> Option<(&'a str, &'a str, &'a ProxyView)> {
        if cfg.route_mode == RouteTargetMode::Single || cfg.proxy_mode != ProxyMode::Rule {
            return None;
        }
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
        let node_name = self.topology.node_names.get(landing_id)?;
        let select_active = |id: &'a str| {
            let group = self.select_group(id)?;
            if group.selected()? != node_name.as_str()
                || !self.members(id, group).any(|id| id == landing_id)
            {
                return None;
            }
            Some((id, self.topology.group_names.get(id)?.as_str(), group))
        };
        primary.and_then(select_active).or_else(|| {
            groups
                .iter()
                .filter(|group| {
                    group.independent_routing
                        && !self.topology.chain_only_group_ids.contains(&group.id)
                })
                .find_map(|group| select_active(group.id.as_str()))
        })
    }

    fn protected_landings(&self, group_id: &str, landing_id: &str) -> Option<Vec<ProxyNode>> {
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
        }).collect()
    }
}

pub(super) fn distinct_endpoint(left: &ProxyNode, right: &ProxyNode) -> bool {
    !left.server.trim().is_empty()
        && !right.server.trim().is_empty()
        && (normalize_relay_host_key(&left.server) != normalize_relay_host_key(&right.server)
            || left.port != right.port)
}
