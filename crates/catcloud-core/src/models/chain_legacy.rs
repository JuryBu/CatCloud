use crate::models::group::{MultiGroup, MultiGroupState};
use crate::models::node::{
    ChainDialerTarget, MAX_EXPLICIT_CHAIN_DIALER_HOPS, ProxyNode, resolve_group_chain_relay_node,
};
use crate::preaccel::generator::is_preaccel_dialer_target;
use std::collections::{HashMap, HashSet};

/// Return `true` when `name` represents a custom legacy Clash/Mihomo `dialer-proxy` target rather
/// than an empty value, `DIRECT`, or a CatCloud-managed domestic pre-acceleration group.
///
/// Intentionally keeps non-`DIRECT` built-in targets such as `REJECT` classified as custom so
/// routing topology and isolated probe sandboxes fail closed instead of silently downgrading them
/// to direct connections (matching `routing_topology::resolve_binding`).
pub fn is_custom_legacy_dialer_proxy_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && !trimmed.eq_ignore_ascii_case("DIRECT")
        && !is_preaccel_dialer_target(trimmed)
}

/// Extract a custom legacy `dialer-proxy` / `dialer_proxy` target name from a node's `raw_config`.
///
/// Checks `"dialer-proxy"` first, then falls back to `"dialer_proxy"`, filtering out empty values,
/// `"DIRECT"`, and CatCloud pre-acceleration targets.
pub fn extract_legacy_raw_dialer_proxy(raw_config: &serde_json::Value) -> Option<&str> {
    let obj = raw_config.as_object()?;
    for key in ["dialer-proxy", "dialer_proxy"] {
        if let Some(raw) = obj.get(key).and_then(serde_json::Value::as_str) {
            let trimmed = raw.trim();
            if is_custom_legacy_dialer_proxy_name(trimmed) {
                return Some(trimmed);
            }
            if !trimmed.is_empty() {
                // Explicit DIRECT or pre-accel marker on primary key takes precedence over a
                // stale secondary alias key.
                return None;
            }
        }
    }
    None
}

/// Remove both `"dialer-proxy"` and `"dialer_proxy"` keys from `raw_config` when it is a JSON
/// object, returning `true` if at least one key was removed.
pub fn strip_raw_dialer_proxy_keys(raw_config: &mut serde_json::Value) -> bool {
    let Some(obj) = raw_config.as_object_mut() else {
        return false;
    };
    let removed_hyphen = obj.remove("dialer-proxy").is_some();
    let removed_underscore = obj.remove("dialer_proxy").is_some();
    removed_hyphen || removed_underscore
}

/// Canonical route display name for a [`MultiGroup`] matching compiler/storage lookup semantics.
pub(crate) fn canonical_group_route_name(group: &MultiGroup) -> &str {
    let trimmed = group.name.trim();
    if trimmed.is_empty() {
        group.id.trim()
    } else {
        trimmed
    }
}

/// Deterministic resolution outcome when mapping a legacy `raw_config["dialer-proxy"]` name to a
/// structured [`ChainDialerTarget`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyDialerResolveResult {
    /// Unambiguously resolved to an enabled non-self node or a unique multi-group.
    Resolved(ChainDialerTarget),
    /// The target name matches the owning node's own name (self-loop).
    SelfReference,
    /// Multiple nodes/groups matched the target name (or node/group name collision).
    Ambiguous { reason: String },
    /// No enabled non-self node or multi-group matched the target name.
    NotFound,
}

impl LegacyDialerResolveResult {
    pub fn into_target(self) -> Option<ChainDialerTarget> {
        match self {
            Self::Resolved(target) => Some(target),
            Self::SelfReference | Self::Ambiguous { .. } | Self::NotFound => None,
        }
    }
}

/// Pre-indexed read-only view over all nodes and multi-groups for O(1) resolution of structured
/// `chain_dialer` and legacy `raw_config["dialer-proxy"]` / `dialer_proxy` bindings.
pub struct ChainResolutionIndex<'a> {
    nodes_by_id: HashMap<&'a str, &'a ProxyNode>,
    groups_by_id: HashMap<&'a str, &'a MultiGroup>,
    nodes_by_name: HashMap<&'a str, Vec<&'a ProxyNode>>,
    groups_by_name: HashMap<&'a str, Vec<&'a MultiGroup>>,
}

impl<'a> ChainResolutionIndex<'a> {
    /// Build an index from slices of nodes and multi-groups.
    pub fn new(all_nodes: &'a [ProxyNode], all_groups: &'a [MultiGroup]) -> Self {
        let mut nodes_by_id: HashMap<&'a str, &'a ProxyNode> =
            HashMap::with_capacity(all_nodes.len());
        for node in all_nodes {
            let nid = node.id.trim();
            if !nid.is_empty() {
                nodes_by_id.insert(nid, node);
            }
        }
        let mut groups_by_id: HashMap<&'a str, &'a MultiGroup> =
            HashMap::with_capacity(all_groups.len());
        for group in all_groups {
            let gid = group.id.trim();
            if !gid.is_empty() {
                groups_by_id.insert(gid, group);
            }
        }
        Self::from_maps(nodes_by_id, groups_by_id)
    }

    /// Build an index from pre-merged ID maps (e.g. isolated probe sandboxes where bound node
    /// clones intentionally override `extra_nodes` entries with the same ID).
    pub fn from_maps(
        nodes_by_id: HashMap<&'a str, &'a ProxyNode>,
        groups_by_id: HashMap<&'a str, &'a MultiGroup>,
    ) -> Self {
        let mut nodes_by_name: HashMap<&'a str, Vec<&'a ProxyNode>> = HashMap::new();
        for &node in nodes_by_id.values() {
            let trimmed = node.name.trim();
            if !trimmed.is_empty() {
                nodes_by_name.entry(trimmed).or_default().push(node);
            }
        }
        for list in nodes_by_name.values_mut() {
            list.sort_by(|a, b| a.id.cmp(&b.id));
        }

        let mut groups_by_name: HashMap<&'a str, Vec<&'a MultiGroup>> = HashMap::new();
        for &group in groups_by_id.values() {
            let name = canonical_group_route_name(group);
            if !name.is_empty() {
                groups_by_name.entry(name).or_default().push(group);
            }
        }
        for list in groups_by_name.values_mut() {
            list.sort_by(|a, b| a.id.cmp(&b.id));
        }

        Self {
            nodes_by_id,
            groups_by_id,
            nodes_by_name,
            groups_by_name,
        }
    }

    pub fn nodes_by_id(&self) -> &HashMap<&'a str, &'a ProxyNode> {
        &self.nodes_by_id
    }

    pub fn groups_by_id(&self) -> &HashMap<&'a str, &'a MultiGroup> {
        &self.groups_by_id
    }

    /// Resolve a legacy `raw_config["dialer-proxy"]` / `dialer_proxy` name for `owner` without
    /// guessing across ambiguous collisions or disabled same-subscription nodes.
    ///
    /// Precedence:
    /// 1. Reject blank/built-in/pre-accel names and self-name references.
    /// 2. Look inside the owner's own subscription (`owner_sub_id`, when non-empty):
    ///    - If exactly 1 enabled non-self node matches -> `Resolved(Node)`.
    ///    - If >1 enabled non-self nodes match -> `Ambiguous`.
    ///    - If 0 enabled but >=1 disabled non-self node in the same subscription matches ->
    ///      `NotFound` (never silently jump to another subscription's node with the same name).
    /// 3. Look across all subscriptions and multi-groups:
    ///    - Unique enabled non-self node and 0 matching groups -> `Resolved(Node)`.
    ///    - Unique matching group and 0 enabled non-self nodes -> `Resolved(Group)`.
    ///    - 0 nodes and 0 groups -> `NotFound`.
    ///    - Otherwise (multiple nodes, multiple groups, or node/group name collision) -> `Ambiguous`.
    pub fn resolve_legacy_name(
        &self,
        owner_id: &str,
        owner_sub_id: &str,
        owner_name: &str,
        raw_target: &str,
    ) -> LegacyDialerResolveResult {
        let target = raw_target.trim();
        if !is_custom_legacy_dialer_proxy_name(target) {
            return LegacyDialerResolveResult::NotFound;
        }
        if !owner_name.trim().is_empty() && owner_name.trim() == target {
            return LegacyDialerResolveResult::SelfReference;
        }
        // Reject built-in Mihomo actions explicitly so no real node/group accidentally binds them.
        if matches!(
            target.to_ascii_uppercase().as_str(),
            "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
        ) {
            return LegacyDialerResolveResult::NotFound;
        }

        let owner_id_trimmed = owner_id.trim();
        let owner_sub_trimmed = owner_sub_id.trim();
        let all_named_nodes = self
            .nodes_by_name
            .get(target)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let matched_groups = self
            .groups_by_name
            .get(target)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        if !owner_sub_trimmed.is_empty() {
            let mut same_sub_enabled: Vec<&ProxyNode> = Vec::new();
            let mut same_sub_disabled = 0usize;
            for &candidate in all_named_nodes {
                if candidate.id.trim() == owner_id_trimmed {
                    continue;
                }
                if candidate.sub_id.trim() == owner_sub_trimmed {
                    if candidate.enabled {
                        same_sub_enabled.push(candidate);
                    } else {
                        same_sub_disabled += 1;
                    }
                }
            }
            if same_sub_enabled.len() == 1 {
                if !matched_groups.is_empty() {
                    return LegacyDialerResolveResult::Ambiguous {
                        reason: format!(
                            "前置名称「{target}」同时命中同订阅节点与 {} 个多选组，存在歧义",
                            matched_groups.len()
                        ),
                    };
                }
                return LegacyDialerResolveResult::Resolved(ChainDialerTarget::Node {
                    node_id: same_sub_enabled[0].id.clone(),
                });
            }
            if same_sub_enabled.len() > 1 {
                if matched_groups.len() == 1 {
                    return LegacyDialerResolveResult::Resolved(ChainDialerTarget::Group {
                        group_id: matched_groups[0].id.clone(),
                    });
                }
                return LegacyDialerResolveResult::Ambiguous {
                    reason: format!(
                        "同订阅内存在 {} 个同名启用前置节点「{}」",
                        same_sub_enabled.len(),
                        target
                    ),
                };
            }
            if same_sub_disabled > 0 {
                return LegacyDialerResolveResult::NotFound;
            }
        }

        let enabled_nodes: Vec<&ProxyNode> = all_named_nodes
            .iter()
            .copied()
            .filter(|n| n.enabled && n.id.trim() != owner_id_trimmed)
            .collect();

        match (enabled_nodes.len(), matched_groups.len()) {
            (1, 0) => LegacyDialerResolveResult::Resolved(ChainDialerTarget::Node {
                node_id: enabled_nodes[0].id.clone(),
            }),
            (0, 1) => LegacyDialerResolveResult::Resolved(ChainDialerTarget::Group {
                group_id: matched_groups[0].id.clone(),
            }),
            // When 2+ nodes collide on `target` alongside a single unique multi-group, Mihomo's
            // compiled namespace gives the canonical name exclusively to the group while renaming
            // colliding nodes (`Name (2)`, `Name (3)`), so the unique group resolves unambiguously.
            (n_cnt, 1) if n_cnt >= 2 => LegacyDialerResolveResult::Resolved(ChainDialerTarget::Group {
                group_id: matched_groups[0].id.clone(),
            }),
            (0, 0) => LegacyDialerResolveResult::NotFound,
            (n_cnt, g_cnt) if n_cnt > 0 && g_cnt > 0 => LegacyDialerResolveResult::Ambiguous {
                reason: format!(
                    "前置名称「{target}」同时命中 {n_cnt} 个启用节点与 {g_cnt} 个多选组，存在歧义"
                ),
            },
            (n_cnt, 0) => LegacyDialerResolveResult::Ambiguous {
                reason: format!("跨订阅存在 {n_cnt} 个同名启用前置节点「{target}」，存在歧义"),
            },
            (0, g_cnt) => LegacyDialerResolveResult::Ambiguous {
                reason: format!("存在 {g_cnt} 个同名多选组「{target}」，存在歧义"),
            },
            _ => LegacyDialerResolveResult::NotFound,
        }
    }

    /// Resolve a node's effective chain target: structured `node.chain_dialer` takes precedence,
    /// falling back to unambiguous resolution of `node.legacy_raw_dialer_proxy()`.
    pub fn resolve_effective_target(&self, node: &ProxyNode) -> Option<ChainDialerTarget> {
        if let Some(ref target) = node.chain_dialer {
            return Some(target.clone());
        }
        let raw_target = node.legacy_raw_dialer_proxy()?;
        self.resolve_legacy_name(&node.id, &node.sub_id, &node.name, raw_target)
            .into_target()
    }

    /// Resolve the outermost non-chained upstream relay node (within
    /// [`MAX_EXPLICIT_CHAIN_DIALER_HOPS`]) that actually carries domestic `:443` traffic for a
    /// chained landing node (supporting both structured `chain_dialer` and legacy
    /// `raw_config["dialer-proxy"]` / `dialer_proxy`).
    ///
    /// Returns `None` when `node` is not chained, when any hop is unresolved/disabled/cyclic, or
    /// when hop depth exceeds [`MAX_EXPLICIT_CHAIN_DIALER_HOPS`].
    pub fn resolve_chain_entry_relay_node(&self, node: &'a ProxyNode) -> Option<&'a ProxyNode> {
        let mut target = self.resolve_effective_target(node)?;
        let mut visiting: HashSet<&str> = HashSet::new();
        let start_id = node.id.trim();
        if !start_id.is_empty() {
            visiting.insert(start_id);
        }

        for _ in 0..MAX_EXPLICIT_CHAIN_DIALER_HOPS {
            let next_node: &'a ProxyNode = match target {
                ChainDialerTarget::Node { ref node_id } => {
                    let tid = node_id.trim();
                    if tid.is_empty() || visiting.contains(tid) {
                        return None;
                    }
                    let &n = self.nodes_by_id.get(tid)?;
                    if !n.enabled {
                        return None;
                    }
                    n
                }
                ChainDialerTarget::Group { ref group_id } => {
                    let gid = group_id.trim();
                    if gid.is_empty() {
                        return None;
                    }
                    let &group = self.groups_by_id.get(gid)?;
                    if group.state == MultiGroupState::CircuitOpen {
                        return None;
                    }
                    resolve_group_chain_relay_node(group, &self.nodes_by_id, &visiting)?
                }
            };

            if next_node.has_effective_chain_dialer() {
                let nid = next_node.id.trim();
                if !nid.is_empty() {
                    visiting.insert(nid);
                }
                target = self.resolve_effective_target(next_node)?;
            } else {
                return Some(next_node);
            }
        }
        None
    }

    /// Resolve the effective node that faces domestic `:443` pre-acceleration:
    /// - Non-chained nodes return `node` directly.
    /// - Chained landing nodes return the resolved terminal non-chained relay node when reachable,
    ///   or fall back to `node` itself (which still reports `has_effective_chain_dialer() == true`
    ///   so callers never apply direct pre-acceleration overrides to broken chains).
    pub fn resolve_effective_domestic_entry_node(&self, node: &'a ProxyNode) -> &'a ProxyNode {
        if !node.has_effective_chain_dialer() {
            return node;
        }
        self.resolve_chain_entry_relay_node(node).unwrap_or(node)
    }
}

/// One-shot convenience wrapper around [`ChainResolutionIndex::resolve_legacy_name`].
pub fn resolve_legacy_dialer_proxy_target(
    owner: &ProxyNode,
    raw_target: &str,
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
) -> LegacyDialerResolveResult {
    ChainResolutionIndex::new(all_nodes, all_groups).resolve_legacy_name(
        &owner.id,
        &owner.sub_id,
        &owner.name,
        raw_target,
    )
}

/// One-shot convenience wrapper around [`ChainResolutionIndex::resolve_effective_target`].
pub fn resolve_effective_chain_dialer_target(
    node: &ProxyNode,
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
) -> Option<ChainDialerTarget> {
    if let Some(ref target) = node.chain_dialer {
        return Some(target.clone());
    }
    if node.legacy_raw_dialer_proxy().is_none() {
        return None;
    }
    ChainResolutionIndex::new(all_nodes, all_groups).resolve_effective_target(node)
}

/// One-shot convenience wrapper around [`ChainResolutionIndex::resolve_effective_domestic_entry_node`].
pub fn resolve_effective_domestic_entry_node_in_slice<'a>(
    node: &'a ProxyNode,
    all_nodes: &'a [ProxyNode],
    all_groups: &'a [MultiGroup],
) -> &'a ProxyNode {
    if !node.has_effective_chain_dialer() {
        return node;
    }
    ChainResolutionIndex::new(all_nodes, all_groups).resolve_effective_domestic_entry_node(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        NodeSummary, SubscriptionUnavailableReason, collect_broken_chain_node_ids,
        collect_chain_nodes_blocked_by_unavailable_subs, validate_chain_dialer_bindings,
    };

    fn mk_node(id: &str, sub_id: &str, name: &str, raw_dialer: Option<&str>) -> ProxyNode {
        let mut raw = serde_json::json!({
            "name": name,
            "type": "ss",
            "server": format!("{id}.example.invalid"),
            "port": 8443,
            "cipher": "aes-256-gcm",
            "password": "pw",
        });
        if let Some(dp) = raw_dialer {
            raw["dialer-proxy"] = serde_json::json!(dp);
        }
        ProxyNode {
            id: id.into(),
            sub_id: sub_id.into(),
            name: name.into(),
            protocol: "ss".into(),
            server: format!("{id}.example.invalid"),
            port: 8443,
            raw_config: raw,
            preaccel_eligible: true,
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn extract_and_strip_legacy_dialer_proxy_keys() {
        assert_eq!(
            extract_legacy_raw_dialer_proxy(&serde_json::json!({"dialer-proxy": " Front-A "})),
            Some("Front-A")
        );
        assert_eq!(
            extract_legacy_raw_dialer_proxy(&serde_json::json!({"dialer_proxy": "Front-B"})),
            Some("Front-B")
        );
        assert_eq!(
            extract_legacy_raw_dialer_proxy(&serde_json::json!({"dialer-proxy": "DIRECT"})),
            None
        );
        assert_eq!(
            extract_legacy_raw_dialer_proxy(
                &serde_json::json!({"dialer-proxy": "⚡ 国内预加速入口"})
            ),
            None
        );
        assert_eq!(
            extract_legacy_raw_dialer_proxy(&serde_json::json!({"dialer-proxy": "REJECT"})),
            Some("REJECT")
        );
        // Primary key set to DIRECT takes precedence over stale underscore alias.
        assert_eq!(
            extract_legacy_raw_dialer_proxy(
                &serde_json::json!({"dialer-proxy": "DIRECT", "dialer_proxy": "Front-B"})
            ),
            None
        );

        let mut raw = serde_json::json!({"dialer-proxy": "Front-A", "dialer_proxy": "Front-B", "name": "L"});
        assert!(strip_raw_dialer_proxy_keys(&mut raw));
        assert!(raw.get("dialer-proxy").is_none());
        assert!(raw.get("dialer_proxy").is_none());
        assert!(!strip_raw_dialer_proxy_keys(&mut raw));
    }

    #[test]
    fn resolution_prefers_same_sub_rejects_disabled_jump_and_handles_ambiguity() {
        let f_sub1 = mk_node("f1", "sub-1", "FrontHop", None);
        let f_sub2 = mk_node("f2", "sub-2", "FrontHop", None);
        let land_sub1 = mk_node("l1", "sub-1", "Landing-1", Some("FrontHop"));
        let land_sub3 = mk_node("l3", "sub-3", "Landing-3", Some("FrontHop"));
        let self_loop = mk_node("s1", "sub-1", "SelfNode", Some("SelfNode"));

        let nodes = vec![f_sub1.clone(), f_sub2.clone(), land_sub1.clone(), land_sub3.clone(), self_loop.clone()];
        let index = ChainResolutionIndex::new(&nodes, &[]);

        // Same-sub unique match wins even when another sub has a same-named node.
        assert_eq!(
            index.resolve_legacy_name(&land_sub1.id, &land_sub1.sub_id, &land_sub1.name, "FrontHop"),
            LegacyDialerResolveResult::Resolved(ChainDialerTarget::Node { node_id: "f1".into() })
        );
        // Cross-sub with two same-named nodes is Ambiguous.
        assert!(matches!(
            index.resolve_legacy_name(&land_sub3.id, &land_sub3.sub_id, &land_sub3.name, "FrontHop"),
            LegacyDialerResolveResult::Ambiguous { .. }
        ));
        // Self-reference is explicitly flagged.
        assert_eq!(
            index.resolve_legacy_name(&self_loop.id, &self_loop.sub_id, &self_loop.name, "SelfNode"),
            LegacyDialerResolveResult::SelfReference
        );

        // Disabled same-sub target must NOT silently jump to another sub's node.
        let mut f_sub1_disabled = f_sub1.clone();
        f_sub1_disabled.enabled = false;
        let nodes2 = vec![f_sub1_disabled, f_sub2, land_sub1.clone()];
        let index2 = ChainResolutionIndex::new(&nodes2, &[]);
        assert_eq!(
            index2.resolve_legacy_name(&land_sub1.id, &land_sub1.sub_id, &land_sub1.name, "FrontHop"),
            LegacyDialerResolveResult::NotFound
        );
    }

    #[test]
    fn legacy_node_skips_preaccel_and_propagates_broken_and_sub_block_and_cycle_validation() {
        let mut front = mk_node("front-1", "sub-a", "Front-HK", None);
        let land = mk_node("land-1", "sub-a", "Land-TW", Some("Front-HK"));
        let broken_land = mk_node("land-bad", "sub-a", "Land-Bad", Some("Missing-Hop"));

        assert!(land.has_effective_chain_dialer());
        assert!(!land.should_apply_preaccel(true));
        assert!(!land.should_apply_preaccel(false));

        let summary = NodeSummary {
            id: "land-1".into(),
            protocol: "ss".into(),
            port: 8443,
            preaccel_eligible: true,
            legacy_dialer_proxy: Some("Front-HK".into()),
            ..Default::default()
        };
        assert!(summary.has_effective_chain_dialer());
        assert!(!summary.should_apply_preaccel(true));

        let nodes = vec![front.clone(), land.clone(), broken_land.clone()];
        let broken = collect_broken_chain_node_ids(&nodes, &[]);
        assert!(broken.contains("land-bad"));
        assert!(!broken.contains("land-1"));

        let mut unavail = HashMap::new();
        unavail.insert("sub-a".to_string(), SubscriptionUnavailableReason::Exhausted);
        let blocked = collect_chain_nodes_blocked_by_unavailable_subs(&nodes, &[], &unavail);
        assert_eq!(
            blocked.get("land-1"),
            Some(&SubscriptionUnavailableReason::Exhausted)
        );

        // Trying to point `front-1` back to `land-1` must be rejected as a cycle across the legacy edge.
        let cycle_err = validate_chain_dialer_bindings(
            &nodes,
            &[],
            &["front-1".to_string()],
            Some(&ChainDialerTarget::Node {
                node_id: "land-1".into(),
            }),
        );
        assert!(cycle_err.is_err(), "expected cycle rejection across legacy edge");

        // Disabled front makes legacy landing broken too.
        front.enabled = false;
        let broken2 = collect_broken_chain_node_ids(&[front, land], &[]);
        assert!(broken2.contains("land-1"));
    }

    #[test]
    fn group_safety_guards_legacy_referencers_and_structured_ancestors_across_legacy_hops() {
        use crate::models::{MultiGroupMode, validate_group_chain_safety};

        let front = mk_node("f-1", "sub-1", "Front-1", None);
        let land_legacy = mk_node("l-grp", "sub-1", "Land-Grp", Some("HK-Relays"));
        let mut group_ok = MultiGroup {
            id: "g-hk".into(),
            name: "HK-Relays".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["f-1".into()],
            active_node_id: Some("f-1".into()),
            ..Default::default()
        };
        let nodes = vec![front.clone(), land_legacy.clone()];

        // Emptying a relay group referenced by an enabled legacy node MUST be rejected.
        let mut group_empty = group_ok.clone();
        group_empty.member_node_ids.clear();
        assert!(
            validate_group_chain_safety(&nodes, std::slice::from_ref(&group_ok), &group_empty).is_err(),
            "clearing members of a group referenced by a legacy dialer-proxy node must fail"
        );

        // Adding the legacy landing node itself into its own referenced relay group MUST be rejected.
        let mut group_self_cycle = group_ok.clone();
        group_self_cycle.member_node_ids.push("l-grp".into());
        assert!(
            validate_group_chain_safety(&nodes, std::slice::from_ref(&group_ok), &group_self_cycle).is_err(),
            "creating L -> G -> L cycle for a legacy dialer-proxy node must fail"
        );

        // Switching the group to a ConditionalPool without static members MUST be rejected.
        group_ok.mode = MultiGroupMode::ConditionalPool;
        group_ok.member_node_ids.clear();
        assert!(
            validate_group_chain_safety(&nodes, &[], &group_ok).is_err(),
            "dynamic pool without static members referenced by a legacy node must fail"
        );

        // Structured ancestor S -> intermediate legacy L -> M; trying to bind M -> P (3 hops) MUST fail!
        let node_p = mk_node("p-node", "sub-2", "HopP", None);
        let node_m = mk_node("m-node", "sub-2", "HopM", None);
        let node_l = mk_node("l-mid", "sub-2", "HopL", Some("HopM"));
        let mut node_s = mk_node("s-anc", "sub-2", "StructS", None);
        node_s.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "l-mid".into(),
        });
        let chain_nodes = vec![node_p, node_m, node_l, node_s];
        let depth_err = validate_chain_dialer_bindings(
            &chain_nodes,
            &[],
            &["m-node".to_string()],
            Some(&ChainDialerTarget::Node {
                node_id: "p-node".into(),
            }),
        );
        assert!(
            depth_err.is_err(),
            "binding M -> P must detect 3-hop overflow on structured ancestor S across legacy hop L"
        );
    }
}
