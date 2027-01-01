use crate::models::chain_legacy::{
    ChainResolutionIndex, extract_legacy_raw_dialer_proxy, is_custom_legacy_dialer_proxy_name,
};
use crate::models::group::MultiGroup;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Reserved local locked subscription ID that stores user-created cloned chain-proxy nodes so
/// upstream subscription refreshes and dedup fingerprints never overwrite them.
pub const LOCAL_CHAIN_CLONES_SUB_ID: &str = "sub-local-chain-clones";

/// Default display name for the local locked chain-clone subscription.
pub const LOCAL_CHAIN_CLONES_SUB_NAME: &str = "链式节点副本";

/// Synthetic non-HTTP placeholder URL for the local locked chain-clone subscription.
pub const LOCAL_CHAIN_CLONES_SUB_URL: &str = "local://chain-clones";

/// Maximum allowed explicit `chain_dialer` hop depth (excluding the outermost domestic `:443`
/// pre-acceleration tunnel, so `domestic :443 -> HK relay -> TW landing` counts as 1 explicit hop).
pub const MAX_EXPLICIT_CHAIN_DIALER_HOPS: usize = 2;

/// SQLite sentinel persisted in `nodes.chain_dialer_target` when a user explicitly clears a
/// node's chain proxy binding so subsequent subscription refreshes respect the manual unbind
/// instead of silently re-backfilling upstream `raw_config["dialer-proxy"]`.
pub const CHAIN_DIALER_CLEARED_SENTINEL: &str = "none";

/// Structured upstream relay target (`dialer-proxy`) bound to a landing proxy node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChainDialerTarget {
    Node { node_id: String },
    Group { group_id: String },
}

impl ChainDialerTarget {
    /// Encode as a single atomic SQLite column string (`"node:<id>"` or `"group:<id>"`).
    pub fn to_db_str(&self) -> String {
        match self {
            Self::Node { node_id } => format!("node:{}", node_id.trim()),
            Self::Group { group_id } => format!("group:{}", group_id.trim()),
        }
    }

    /// Decode from SQLite column text (`"node:<id>"` or `"group:<id>"`).
    pub fn from_db_str(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if let Some(id) = trimmed.strip_prefix("node:") {
            let id = id.trim();
            if !id.is_empty() {
                return Some(Self::Node {
                    node_id: id.to_string(),
                });
            }
        } else if let Some(id) = trimmed.strip_prefix("group:") {
            let id = id.trim();
            if !id.is_empty() {
                return Some(Self::Group {
                    group_id: id.to_string(),
                });
            }
        }
        None
    }

    /// Return `true` when the referenced target identifier is non-empty.
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Node { node_id } => !node_id.trim().is_empty(),
            Self::Group { group_id } => !group_id.trim().is_empty(),
        }
    }
}

/// Source type of a subscription or node feed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionKind {
    #[default]
    Url,
    File,
    Migrated,
    ProcessAdapter,
}

impl SubscriptionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Url => "url",
            Self::File => "file",
            Self::Migrated => "migrated",
            Self::ProcessAdapter => "process_adapter",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "url" => Self::Url,
            "file" => Self::File,
            "migrated" => Self::Migrated,
            "process_adapter" => Self::ProcessAdapter,
            _ => Self::Url,
        }
    }
}

/// Persisted subscription source metadata and traffic accounting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SubscriptionRecord {
    pub id: String,
    pub name: String,
    pub kind: SubscriptionKind,
    #[serde(alias = "source")]
    pub url_or_cmd: String,
    pub refresh_interval_sec: u64,
    pub traffic_used_bytes: u64,
    pub traffic_total_bytes: u64,
    pub expires_at: Option<String>,
    pub etag: Option<String>,
    pub last_ok_at: Option<String>,
    pub last_error: Option<String>,
    pub enabled: bool,
    /// Independent timestamp of the last successful traffic/expiry header sync (`Subscription-Userinfo`).
    #[serde(default)]
    pub traffic_updated_at: Option<String>,
    /// Independent non-fatal error notice from the last traffic-only sync (does not overwrite `last_error`).
    #[serde(default)]
    pub traffic_error: Option<String>,
    /// When `true`, protects existing nodes from being overwritten by node refreshes (traffic-only sync still allowed).
    #[serde(default)]
    pub nodes_locked: bool,
}

impl Default for SubscriptionRecord {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: SubscriptionKind::Url,
            url_or_cmd: String::new(),
            refresh_interval_sec: 3600,
            traffic_used_bytes: 0,
            traffic_total_bytes: 0,
            expires_at: None,
            etag: None,
            last_ok_at: None,
            last_error: None,
            enabled: true,
            traffic_updated_at: None,
            traffic_error: None,
            nodes_locked: false,
        }
    }
}

/// Structured reason why a subscription's nodes should be gracefully excluded from healthy
/// auto-selection and account-guard sweeps without deleting user subscriptions or group members.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionUnavailableReason {
    /// Subscription traffic quota has been exhausted (`traffic_total_bytes > 0 && used >= total`).
    Exhausted,
    /// Subscription expiry timestamp (`expires_at`) is validly parsed and `<= now`.
    Expired,
}

impl SubscriptionUnavailableReason {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Exhausted => "流量已用尽",
            Self::Expired => "订阅已到期",
        }
    }
}

impl SubscriptionRecord {
    /// Remaining traffic in bytes, saturating at zero when used exceeds total.
    pub fn remaining_bytes(&self) -> u64 {
        self.traffic_total_bytes
            .saturating_sub(self.traffic_used_bytes)
    }

    /// Return `true` strictly when the subscription reports a positive total quota and usage has
    /// reached or exceeded that quota. Subscriptions without quota (`traffic_total_bytes == 0`)
    /// or with transient `traffic_error` are never misclassified as exhausted.
    pub fn is_quota_exhausted(&self) -> bool {
        self.traffic_total_bytes > 0 && self.traffic_used_bytes >= self.traffic_total_bytes
    }

    /// Return `true` strictly when `expires_at` parses as a valid RFC 3339 timestamp and is
    /// `<= now`. Missing or malformed expiry strings are never misclassified as expired.
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .is_some_and(|exp| exp.with_timezone(&Utc) <= now)
    }

    /// Determine whether this subscription is currently unavailable (expired or quota exhausted)
    /// at `now`. Returns `None` once traffic is reset (`used < total`) and expiry is in the future.
    pub fn unavailable_reason_at(
        &self,
        now: DateTime<Utc>,
    ) -> Option<SubscriptionUnavailableReason> {
        if self.is_expired_at(now) {
            Some(SubscriptionUnavailableReason::Expired)
        } else if self.is_quota_exhausted() {
            Some(SubscriptionUnavailableReason::Exhausted)
        } else {
            None
        }
    }

    /// Convenience wrapper using `Utc::now()`.
    pub fn unavailable_reason_now(&self) -> Option<SubscriptionUnavailableReason> {
        self.unavailable_reason_at(Utc::now())
    }

    /// Return `true` when this subscription currently tracks traffic quota or expiry metadata.
    pub fn has_traffic_quota_or_expiry(&self) -> bool {
        self.traffic_total_bytes > 0
            || self.traffic_used_bytes > 0
            || self
                .expires_at
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
    }
}

/// Collect subscription IDs that are definitively expired or quota-exhausted at `now`.
pub fn collect_unavailable_subscription_ids(
    subs: &[SubscriptionRecord],
    now: DateTime<Utc>,
) -> HashMap<String, SubscriptionUnavailableReason> {
    let mut out = HashMap::new();
    for sub in subs {
        if let Some(reason) = sub.unavailable_reason_at(now) {
            out.insert(sub.id.clone(), reason);
        }
    }
    out
}

/// Collect landing node IDs whose effective chain dialer target (structured `chain_dialer` or
/// legacy `raw_config["dialer-proxy"]` / `dialer_proxy`) is broken/unavailable:
/// - `Node { node_id }`: target node ID is blank, self-looping, missing/disabled, or forms a 2-hop cycle.
/// - `Group { group_id }`: target group ID is blank, missing, `CircuitOpen`, or has no enabled non-self member.
/// - Unresolved/ambiguous/self-referencing legacy `raw_config["dialer-proxy"]` targets are also
///   classified as broken so auto-selection and watchdog failover avoid them.
pub fn collect_broken_chain_node_ids(
    nodes: &[ProxyNode],
    groups: &[MultiGroup],
) -> HashSet<String> {
    let enabled_nodes_by_id: HashMap<&str, &ProxyNode> = nodes
        .iter()
        .filter(|n| n.enabled)
        .map(|n| (n.id.as_str(), n))
        .collect();
    let groups_by_id: HashMap<&str, &MultiGroup> =
        groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let chain_index = ChainResolutionIndex::new(nodes, groups);

    let mut broken = HashSet::new();
    for node in nodes {
        if !node.has_effective_chain_dialer() {
            continue;
        }
        let Some(target) = chain_index.resolve_effective_target(node) else {
            broken.insert(node.id.clone());
            continue;
        };
        let is_broken = match target {
            ChainDialerTarget::Node { node_id } => {
                let tid = node_id.trim();
                if tid.is_empty() || tid == node.id.trim() {
                    true
                } else if let Some(front) = enabled_nodes_by_id.get(tid) {
                    // Guard direct 2-hop cycle (`A -> B -> A`), including legacy edges.
                    matches!(
                        chain_index.resolve_effective_target(front),
                        Some(ChainDialerTarget::Node { node_id: back }) if back.trim() == node.id.trim()
                    )
                } else {
                    true
                }
            }
            ChainDialerTarget::Group { group_id } => {
                let gid = group_id.trim();
                if gid.is_empty() {
                    true
                } else if let Some(group) = groups_by_id.get(gid) {
                    if group.state == crate::models::group::MultiGroupState::CircuitOpen
                        || group.member_node_ids.is_empty()
                    {
                        true
                    } else {
                        !group.member_node_ids.iter().any(|mid| {
                            let m = mid.trim();
                            m != node.id.trim() && enabled_nodes_by_id.contains_key(m)
                        })
                    }
                } else {
                    true
                }
            }
        };
        if is_broken {
            broken.insert(node.id.clone());
        }
    }
    broken
}

/// Identify landing nodes whose direct effective chain upstream (single front node, or every
/// enabled member of its front relay group — covering both structured `chain_dialer` and legacy
/// `raw_config["dialer-proxy"]` / `dialer_proxy`) belongs to an exhausted/expired subscription.
pub fn collect_chain_nodes_blocked_by_unavailable_subs(
    nodes: &[ProxyNode],
    groups: &[MultiGroup],
    unavailable_sub_ids: &HashMap<String, SubscriptionUnavailableReason>,
) -> HashMap<String, SubscriptionUnavailableReason> {
    if unavailable_sub_ids.is_empty() {
        return HashMap::new();
    }
    let enabled_nodes_by_id: HashMap<&str, &ProxyNode> = nodes
        .iter()
        .filter(|n| n.enabled)
        .map(|n| (n.id.as_str(), n))
        .collect();
    let groups_by_id: HashMap<&str, &MultiGroup> =
        groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let chain_index = ChainResolutionIndex::new(nodes, groups);

    let mut blocked = HashMap::new();
    for node in nodes {
        if !node.has_effective_chain_dialer() {
            continue;
        }
        let Some(target) = chain_index.resolve_effective_target(node) else {
            continue;
        };
        match target {
            ChainDialerTarget::Node { node_id } => {
                if let Some(front) = enabled_nodes_by_id.get(node_id.trim()) {
                    if let Some(&reason) = unavailable_sub_ids.get(&front.sub_id) {
                        blocked.insert(node.id.clone(), reason);
                    }
                }
            }
            ChainDialerTarget::Group { group_id } => {
                if let Some(group) = groups_by_id.get(group_id.trim()) {
                    if !group.member_node_ids.is_empty() {
                        let enabled_members: Vec<&ProxyNode> = group
                            .member_node_ids
                            .iter()
                            .filter(|mid| mid.trim() != node.id.trim())
                            .filter_map(|mid| enabled_nodes_by_id.get(mid.trim()).copied())
                            .collect();
                        if !enabled_members.is_empty()
                            && enabled_members
                                .iter()
                                .all(|m| unavailable_sub_ids.contains_key(&m.sub_id))
                        {
                            let reason = enabled_members
                                .iter()
                                .find_map(|m| unavailable_sub_ids.get(&m.sub_id).copied())
                                .unwrap_or(SubscriptionUnavailableReason::Exhausted);
                            blocked.insert(node.id.clone(), reason);
                        }
                    }
                }
            }
        }
    }
    blocked
}

/// Point-in-time resilience classification of an explicit chain proxy's upstream front hop.
///
/// Distinct from [`ProxyNode::has_effective_chain_dialer`] (which remains the authoritative
/// topological predicate for skipping direct domestic pre-acceleration, cycle prevention, and
/// isolated probing): this classification governs whether a chained landing should retain
/// single-front demotion (`SingleFrontDemoted`) or rank on par with single-hop primaries
/// (`MultiFrontPooled`) because it rides on a healthy multi-member relay pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainFrontResilience {
    /// Non-chained direct/single-hop node.
    Direct,
    /// Chained landing backed by a non-CircuitOpen `ChainDialerTarget::Group` with `>= 2`
    /// distinct, enabled, non-self, non-broken, subscription-available static front members
    /// (intersected with live compiled group members when a routing topology is provided).
    MultiFrontPooled,
    /// Chained landing backed by a single node, unresolved legacy binding, or a front group with
    /// only `1` provably usable front member (e.g. second member disabled/exhausted/broken or
    /// omitted from compiled topology). Keeps single-front demotion protection.
    SingleFrontDemoted,
    /// Chained landing whose upstream target is broken, cyclic, CircuitOpen, or has `0` usable
    /// front members at the evaluation timestamp.
    Unavailable,
}

/// Precomputed per-node chain-front resilience index so ranking comparators perform `O(1)`
/// read-only lookups without repeatedly traversing chain graphs inside sort loops.
#[derive(Debug, Clone, Default)]
pub struct ChainFrontResilienceIndex {
    by_node_id: HashMap<String, ChainFrontResilience>,
}

impl ChainFrontResilienceIndex {
    /// Build a point-in-time resilience index from stored nodes, groups, and optional subscription
    /// availability metadata.
    pub fn build(
        all_nodes: &[ProxyNode],
        all_groups: &[MultiGroup],
        subs: Option<&[SubscriptionRecord]>,
        now_utc: DateTime<Utc>,
    ) -> Self {
        Self::build_with_compiled_group_members(all_nodes, all_groups, subs, now_utc, None)
    }

    /// Build a point-in-time resilience index that additionally intersects front-group membership
    /// against `compiled_group_members` (from `CompiledRoutingTopology::group_members`) when
    /// supplied so online watchdog ranking never upgrades a chain whose compiled front group has
    /// fewer than 2 live usable members.
    pub fn build_with_compiled_group_members(
        all_nodes: &[ProxyNode],
        all_groups: &[MultiGroup],
        subs: Option<&[SubscriptionRecord]>,
        now_utc: DateTime<Utc>,
        compiled_group_members: Option<&HashMap<String, Vec<String>>>,
    ) -> Self {
        let unavailable_subs = subs
            .map(|list| collect_unavailable_subscription_ids(list, now_utc))
            .unwrap_or_default();
        let broken_chains = collect_broken_chain_node_ids(all_nodes, all_groups);
        let blocked_chains =
            collect_chain_nodes_blocked_by_unavailable_subs(all_nodes, all_groups, &unavailable_subs);
        let enabled_nodes_by_id: HashMap<&str, &ProxyNode> = all_nodes
            .iter()
            .filter(|n| n.enabled)
            .map(|n| (n.id.as_str(), n))
            .collect();
        let groups_by_id: HashMap<&str, &MultiGroup> =
            all_groups.iter().map(|g| (g.id.as_str(), g)).collect();
        let chain_index = ChainResolutionIndex::new(all_nodes, all_groups);

        let mut by_node_id = HashMap::with_capacity(all_nodes.len());
        for node in all_nodes {
            let status = if !node.has_effective_chain_dialer() {
                ChainFrontResilience::Direct
            } else if broken_chains.contains(&node.id) || blocked_chains.contains_key(&node.id) {
                ChainFrontResilience::Unavailable
            } else {
                match chain_index.resolve_effective_target(node) {
                    None => ChainFrontResilience::Unavailable,
                    Some(ChainDialerTarget::Node { .. }) => {
                        ChainFrontResilience::SingleFrontDemoted
                    }
                    Some(ChainDialerTarget::Group { group_id }) => {
                        let gid = group_id.trim();
                        let Some(group) = groups_by_id.get(gid).copied() else {
                            by_node_id.insert(node.id.clone(), ChainFrontResilience::Unavailable);
                            continue;
                        };
                        if group.state == crate::models::group::MultiGroupState::CircuitOpen
                            || group.member_node_ids.is_empty()
                        {
                            ChainFrontResilience::Unavailable
                        } else {
                            let mut storage_usable: HashSet<&str> = HashSet::new();
                            for raw_mid in &group.member_node_ids {
                                let mid = raw_mid.trim();
                                if mid.is_empty() || mid == node.id.trim() {
                                    continue;
                                }
                                let Some(front) = enabled_nodes_by_id.get(mid).copied() else {
                                    continue;
                                };
                                if unavailable_subs.contains_key(&front.sub_id)
                                    || broken_chains.contains(mid)
                                    || blocked_chains.contains_key(mid)
                                {
                                    continue;
                                }
                                // Exclude direct 2-hop cycle where front points back to landing or group.
                                let loops_back = match chain_index.resolve_effective_target(front) {
                                    Some(ChainDialerTarget::Node { node_id: back }) => {
                                        back.trim() == node.id.trim()
                                    }
                                    Some(ChainDialerTarget::Group { group_id: back_gid }) => {
                                        back_gid.trim() == gid
                                    }
                                    None => false,
                                };
                                if loops_back {
                                    continue;
                                }
                                storage_usable.insert(front.id.as_str());
                            }
                            let effective_usable: HashSet<&str> = match compiled_group_members {
                                Some(compiled_map) => match compiled_map.get(gid) {
                                    Some(compiled_ids) => compiled_ids
                                        .iter()
                                        .map(String::as_str)
                                        .map(str::trim)
                                        .filter(|id| storage_usable.contains(id))
                                        .collect(),
                                    // Online topology provided but this group is absent from compiled
                                    // group_members: fail closed (do not promote using wider static list).
                                    None => HashSet::new(),
                                },
                                None => storage_usable.clone(),
                            };
                            let effective_usable_count = effective_usable.len();
                            // If the front group itself uses an effective in-group fallback split,
                            // only non-fallback primary fronts count toward steady-state multi-front
                            // redundancy (1 primary + 1 fallback still runs single-front in normal
                            // operation and must keep single-front demotion).
                            let steady_front_count =
                                if group.has_effective_fallback_split(&effective_usable) {
                                    effective_usable
                                        .iter()
                                        .filter(|id| !group.is_fallback_member(id))
                                        .count()
                                } else {
                                    effective_usable_count
                                };
                            let front_group_auto_switches = group.mode
                                != crate::models::group::MultiGroupMode::Manual;
                            if front_group_auto_switches && steady_front_count >= 2 {
                                ChainFrontResilience::MultiFrontPooled
                            } else if effective_usable_count >= 1 {
                                ChainFrontResilience::SingleFrontDemoted
                            } else if compiled_group_members.is_some()
                                && !storage_usable.is_empty()
                            {
                                // Live topology omitted the group while storage has usable members:
                                // keep conservative single-front demotion rather than promoting.
                                ChainFrontResilience::SingleFrontDemoted
                            } else {
                                ChainFrontResilience::Unavailable
                            }
                        }
                    }
                }
            };
            by_node_id.insert(node.id.clone(), status);
        }

        Self { by_node_id }
    }

    /// Look up the resilience classification of `node` (falling back conservatively when `node`
    /// was absent from the indexed slice).
    pub fn classify(&self, node: &ProxyNode) -> ChainFrontResilience {
        if let Some(&status) = self.by_node_id.get(&node.id) {
            status
        } else if node.has_effective_chain_dialer() {
            ChainFrontResilience::SingleFrontDemoted
        } else {
            ChainFrontResilience::Direct
        }
    }

    /// Return `true` iff `node` is a proven multi-front pooled chain landing.
    pub fn is_multi_front_pooled(&self, node: &ProxyNode) -> bool {
        self.classify(node) == ChainFrontResilience::MultiFrontPooled
    }

    /// Return `true` iff `node` should remain subject to single-front chain demotion (`false` for
    /// direct single-hop nodes AND proven multi-front pooled chains; `true` for single-node
    /// chains, single-usable-member front groups, unresolved legacy chains, and unavailable chains).
    pub fn is_single_front_demoted(&self, node: &ProxyNode) -> bool {
        matches!(
            self.classify(node),
            ChainFrontResilience::SingleFrontDemoted | ChainFrontResilience::Unavailable
        )
    }

    /// ID-based lookup helper when caller already holds `node_id` and `has_effective_chain_dialer`.
    pub fn is_single_front_demoted_by_id(&self, node_id: &str, has_effective_chain: bool) -> bool {
        match self.by_node_id.get(node_id) {
            Some(ChainFrontResilience::Direct | ChainFrontResilience::MultiFrontPooled) => false,
            Some(ChainFrontResilience::SingleFrontDemoted | ChainFrontResilience::Unavailable) => {
                true
            }
            None => has_effective_chain,
        }
    }

    /// ID-based lookup helper returning `true` iff `node_id` is a proven multi-front pooled chain.
    pub fn is_multi_front_pooled_by_id(&self, node_id: &str) -> bool {
        self.by_node_id.get(node_id) == Some(&ChainFrontResilience::MultiFrontPooled)
    }
}

/// Convenience helper: return `true` iff `node` is backed by a healthy multi-front relay group
/// with `>= 2` provably usable front members at `now_utc`.
pub fn is_multi_front_pooled_chain(
    node: &ProxyNode,
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    subs: Option<&[SubscriptionRecord]>,
    now_utc: DateTime<Utc>,
) -> bool {
    ChainFrontResilienceIndex::build(all_nodes, all_groups, subs, now_utc)
        .is_multi_front_pooled(node)
}

/// Convenience helper: return `true` iff `node` should retain single-front chain demotion.
pub fn is_single_front_chain_demoted(
    node: &ProxyNode,
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    subs: Option<&[SubscriptionRecord]>,
    now_utc: DateTime<Utc>,
) -> bool {
    ChainFrontResilienceIndex::build(all_nodes, all_groups, subs, now_utc)
        .is_single_front_demoted(node)
}

/// Normalized proxy node record stored in SQLite and fed into compilers/probes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ProxyNode {
    pub id: String,
    pub sub_id: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    #[serde(alias = "raw_json")]
    pub raw_config: serde_json::Value,
    pub region_code: String,
    pub multiplier: f64,
    pub is_443_native: bool,
    /// Intelligent entry-IP geolocation for proxy nodes:
    /// - `Some(true)`: entry IP resolves to China Mainland (`entry_is_cn = 1` via GeoIP, or `2`
    ///   when probe-verified direct fallback is also active).
    /// - `Some(false)`: entry IP resolves overseas (automatically wrapped by domestic relay).
    /// - `None`: not yet classified (conservative default: do not over-skip overseas entries).
    pub entry_is_cn: Option<bool>,
    /// True ONLY when an auto-wrapped node failed L0 through a confirmed-alive domestic relay AND
    /// passed direct fallback re-probing (`entry_is_cn = 2` in SQLite).
    ///
    /// Non-`:443` nodes must ONLY auto-skip domestic `:443` pre-acceleration when this flag is
    /// `true` (not merely on GeoIP `entry_is_cn = 1`), because ISPs such as Jiangsu Mobile still
    /// throttle non-`:443` domestic ports to ~3 Mbps unless wrapped through a `:443` relay.
    #[serde(default)]
    pub entry_direct_verified: bool,
    pub preaccel_eligible: bool,
    pub preaccel_override: Option<bool>,
    /// Optional per-host reachable relay IDs resolved from `host_relay_affinity` at query/compile time.
    #[serde(default)]
    pub affinity_relay_ids: Vec<String>,
    /// Optional explicit upstream relay node or multi-group (`dialer-proxy`) for native proxy chaining.
    /// When set, this landing node skips direct domestic `:443` wrapping so its relay hop consumes
    /// domestic pre-acceleration instead (forming a 3-hop chain cleanly).
    #[serde(default)]
    pub chain_dialer: Option<ChainDialerTarget>,
    pub tags: Vec<String>,
    pub enabled: bool,
}

impl Default for ProxyNode {
    fn default() -> Self {
        Self {
            id: String::new(),
            sub_id: String::new(),
            name: String::new(),
            protocol: String::new(),
            server: String::new(),
            port: 443,
            raw_config: serde_json::Value::Object(serde_json::Map::new()),
            region_code: "UNK".to_string(),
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
}

/// Persisted per-host domestic pre-acceleration relay reachability affinity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct HostRelayAffinity {
    /// Normalized lowercase host/IP key (trimmed, no trailing dot, no IPv6 brackets).
    pub host_key: String,
    /// Relay IDs verified by isolated probe to reach `host_key`.
    pub relay_ids: Vec<String>,
    /// Distinct relay physical host keys tested during the last affinity/direct probe.
    pub tested_relay_hosts: Vec<String>,
    /// UTC RFC3339 timestamp of the last update.
    pub updated_at: String,
}

/// Live runtime instability event category persisted in `node_instability_events`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeInstabilityEventKind {
    SessionStorm,
    TotalOutage,
}

impl NodeInstabilityEventKind {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::SessionStorm => "session_storm",
            Self::TotalOutage => "total_outage",
        }
    }

    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "session_storm" => Some(Self::SessionStorm),
            "total_outage" => Some(Self::TotalOutage),
            _ => None,
        }
    }
}

/// Aggregated 24-hour runtime instability counters for a single node.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NodeInstabilityStats {
    pub total_24h: u32,
    pub storm_24h: u32,
    pub storm_6h: u32,
    pub last_at: Option<String>,
}

/// Lightweight projection of a stored proxy node without deserializing `raw_json` or `tags_json`.
///
/// Field types mirror [`ProxyNode`] 1:1 so hot read paths (tray menu, tray visual state, runtime
/// DTO, pre-acceleration wrappability checks) avoid per-node `serde_json::Value` allocations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NodeSummary {
    pub id: String,
    pub sub_id: String,
    pub name: String,
    pub region_code: String,
    pub enabled: bool,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub multiplier: f64,
    pub is_443_native: bool,
    pub entry_is_cn: Option<bool>,
    #[serde(default)]
    pub entry_direct_verified: bool,
    pub preaccel_eligible: bool,
    pub preaccel_override: Option<bool>,
    #[serde(default)]
    pub affinity_relay_ids: Vec<String>,
    #[serde(default)]
    pub chain_dialer: Option<ChainDialerTarget>,
    /// Optional custom legacy `raw_config["dialer-proxy"]` / `dialer_proxy` target name projected
    /// from SQLite when `chain_dialer` is `None`.
    #[serde(default)]
    pub legacy_dialer_proxy: Option<String>,
    pub raw_ip_version: Option<String>,
}

impl Default for NodeSummary {
    fn default() -> Self {
        Self {
            id: String::new(),
            sub_id: String::new(),
            name: String::new(),
            region_code: "UNK".to_string(),
            enabled: true,
            protocol: String::new(),
            server: String::new(),
            port: 443,
            multiplier: 1.0,
            is_443_native: false,
            entry_is_cn: None,
            entry_direct_verified: false,
            preaccel_eligible: true,
            preaccel_override: None,
            affinity_relay_ids: Vec::new(),
            chain_dialer: None,
            legacy_dialer_proxy: None,
            raw_ip_version: None,
        }
    }
}

impl NodeSummary {
    /// Returns true for UDP/QUIC-only proxy transports (matching [`ProxyNode::is_udp_only_transport`]).
    pub fn is_udp_only_transport(&self) -> bool {
        is_udp_only_protocol(&self.protocol)
    }

    /// Return `true` when this summary has either a structured `chain_dialer` or a custom legacy
    /// `raw_config["dialer-proxy"]` / `dialer_proxy` target.
    pub fn has_effective_chain_dialer(&self) -> bool {
        self.chain_dialer.is_some()
            || self
                .legacy_dialer_proxy
                .as_deref()
                .is_some_and(is_custom_legacy_dialer_proxy_name)
    }

    /// Resolve whether domestic pre-acceleration should wrap this node (matching
    /// [`ProxyNode::should_apply_preaccel`]).
    pub fn should_apply_preaccel(&self, global_skip_443_native: bool) -> bool {
        resolve_should_apply_preaccel(
            self.has_effective_chain_dialer(),
            self.preaccel_override,
            self.preaccel_eligible,
            &self.protocol,
            self.is_443_native,
            self.entry_is_cn,
            self.entry_direct_verified,
            global_skip_443_native,
        )
    }

    /// Returns true when this summary row appears to be a subscription informational banner
    /// (matching [`is_info_proxy_node`]).
    pub fn is_info_node(&self) -> bool {
        is_info_proxy_node_name(&self.name)
    }

    /// Conservatively classify whether this summary represents an IPv6-only business proxy
    /// (matching [`is_ipv6_only_node`] without requiring full `raw_config` JSON).
    pub fn is_ipv6_only(&self) -> bool {
        is_ipv6_only_node_fields(&self.server, self.raw_ip_version.as_deref())
            || has_exclusive_ipv6_only_name(&self.name)
    }
}

fn is_udp_only_protocol(protocol: &str) -> bool {
    matches!(
        protocol.trim().to_ascii_lowercase().as_str(),
        "hysteria2" | "hy2" | "hysteria" | "tuic" | "wireguard"
    )
}

/// Shared single-source-of-truth decision for whether a business node should be wrapped by
/// domestic pre-acceleration (`NodeSummary` and `ProxyNode` both delegate here so compiled
/// configs and tray/UI MTU projections never drift apart).
///
/// Precedence:
/// 1. Explicit per-node `preaccel_override` (`Some(true)` / `Some(false)`) always wins.
/// 2. Ineligible nodes (`!preaccel_eligible`) or UDP/QUIC-only transports (`hysteria2`, `tuic`,
///    `wireguard`) are never wrapped by default.
/// 3. Native `:443` nodes verified as China Mainland domestic entries (`entry_is_cn == Some(true)`
///    or `entry_direct_verified == true`) are skipped when `global_skip_443_native == true`
///    (while overseas direct `:443` nodes stay accelerated).
/// 4. Non-`:443` nodes are ONLY auto-skipped when `entry_direct_verified == true` (probe-verified
///    relay failure + direct fallback success, SQLite `entry_is_cn = 2`). Pure GeoIP domestic IPs
///    (`entry_is_cn = 1`) on non-`:443` ports remain pre-accelerated to bypass ISP non-443 throttling.
pub(crate) fn resolve_should_apply_preaccel(
    has_chain_dialer: bool,
    preaccel_override: Option<bool>,
    preaccel_eligible: bool,
    protocol: &str,
    is_443_native: bool,
    entry_is_cn: Option<bool>,
    entry_direct_verified: bool,
    global_skip_443_native: bool,
) -> bool {
    if has_chain_dialer {
        return false;
    }
    if let Some(forced) = preaccel_override {
        return forced;
    }
    if !preaccel_eligible || is_udp_only_protocol(protocol) {
        return false;
    }
    if is_443_native {
        if global_skip_443_native && (entry_is_cn == Some(true) || entry_direct_verified) {
            return false;
        }
    } else if entry_direct_verified {
        return false;
    }
    true
}

impl ProxyNode {
    /// Returns true for UDP/QUIC-only proxy transports (such as Hysteria2, TUIC, WireGuard)
    /// that must not be wrapped by TCP-only `:443` domestic relays by default.
    pub fn is_udp_only_transport(&self) -> bool {
        is_udp_only_protocol(&self.protocol)
    }

    /// Return the custom legacy `raw_config["dialer-proxy"]` / `dialer_proxy` target name when no
    /// structured `chain_dialer` is bound on this node.
    pub fn legacy_raw_dialer_proxy(&self) -> Option<&str> {
        if self.chain_dialer.is_some() {
            return None;
        }
        extract_legacy_raw_dialer_proxy(&self.raw_config)
    }

    /// Return `true` when this node carries either a structured `chain_dialer` or a custom legacy
    /// `raw_config["dialer-proxy"]` / `dialer_proxy` binding.
    pub fn has_effective_chain_dialer(&self) -> bool {
        self.chain_dialer.is_some() || self.legacy_raw_dialer_proxy().is_some()
    }

    /// Resolve whether domestic pre-acceleration should wrap this node.
    /// Effective chain dialers (structured `chain_dialer` or custom legacy
    /// `raw_config["dialer-proxy"]`) always skip direct domestic wrapping so the upstream relay
    /// hop consumes domestic pre-acceleration instead.
    pub fn should_apply_preaccel(&self, global_skip_443_native: bool) -> bool {
        resolve_should_apply_preaccel(
            self.has_effective_chain_dialer(),
            self.preaccel_override,
            self.preaccel_eligible,
            &self.protocol,
            self.is_443_native,
            self.entry_is_cn,
            self.entry_direct_verified,
            global_skip_443_native,
        )
    }

    /// Contextless single-hop pre-acceleration helper used strictly when an isolated probe is
    /// invoked with `chain_ctx = None` and stale unresolvable legacy `raw_config["dialer-proxy"]`
    /// strings are stripped for backward compatibility. Structured `chain_dialer` still always skips.
    pub(crate) fn should_apply_preaccel_ignoring_unresolved_legacy(
        &self,
        global_skip_443_native: bool,
    ) -> bool {
        resolve_should_apply_preaccel(
            self.chain_dialer.is_some(),
            self.preaccel_override,
            self.preaccel_eligible,
            &self.protocol,
            self.is_443_native,
            self.entry_is_cn,
            self.entry_direct_verified,
            global_skip_443_native,
        )
    }
}

fn collect_enabled_static_group_members(
    group: &MultiGroup,
    enabled_node_ids: &HashSet<&str>,
) -> Vec<String> {
    let mut static_enabled: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for raw_id in &group.member_node_ids {
        let trimmed = raw_id.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("DIRECT")
            || trimmed.eq_ignore_ascii_case("REJECT")
        {
            continue;
        }
        if enabled_node_ids.contains(trimmed) && seen.insert(trimmed) {
            static_enabled.push(trimmed.to_string());
        }
    }
    static_enabled
}

/// Validate that a multi-group is safe to act as an upstream chain relay (`ChainDialerTarget::Group`).
///
/// Requires at least one static, enabled, non-builtin (`DIRECT`/`REJECT`) member node so dynamic
/// all-node `ConditionalPool` groups or empty groups can never form hidden self-cycles or silently
/// downgrade a chained landing node to direct/reject traffic.
pub fn validate_chain_relay_group_members(
    group: &MultiGroup,
    enabled_node_ids: &HashSet<&str>,
) -> Result<Vec<String>, String> {
    let static_enabled = collect_enabled_static_group_members(group, enabled_node_ids);
    if static_enabled.is_empty() {
        let label = if group.name.trim().is_empty() {
            group.id.as_str()
        } else {
            group.name.trim()
        };
        return Err(format!(
            "前置多选组「{label}」必须包含至少 1 个已启用的静态成员节点（暂不支持空组或无静态成员的动态条件池作为前置接力）"
        ));
    }
    Ok(static_enabled)
}

/// Deterministically resolve the effective single upstream relay node for a `ChainDialerTarget::Group`
/// (used by isolated probe sandboxes and per-host relay affinity bucketing).
pub fn resolve_group_chain_relay_node<'a>(
    group: &MultiGroup,
    nodes_by_id: &HashMap<&str, &'a ProxyNode>,
    exclude_node_ids: &HashSet<&str>,
) -> Option<&'a ProxyNode> {
    let static_members: Vec<&str> = group
        .member_node_ids
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|id| {
            !id.is_empty()
                && !id.eq_ignore_ascii_case("DIRECT")
                && !id.eq_ignore_ascii_case("REJECT")
                && !exclude_node_ids.contains(*id)
        })
        .collect();
    if let Some(active_id) = group
        .active_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if static_members.contains(&active_id) {
            if let Some(&node) = nodes_by_id.get(active_id) {
                if node.enabled {
                    return Some(node);
                }
            }
        }
    }
    for member_id in static_members {
        if let Some(&node) = nodes_by_id.get(member_id) {
            if node.enabled {
                return Some(node);
            }
        }
    }
    None
}

fn validate_full_chain_graph(
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    chain_overrides: &HashMap<String, Option<ChainDialerTarget>>,
    group_override: Option<&MultiGroup>,
) -> Result<(), String> {
    let enabled_node_ids: HashSet<&str> = all_nodes
        .iter()
        .filter(|n| n.enabled)
        .map(|n| n.id.as_str())
        .collect();
    let node_name_by_id: HashMap<&str, &str> = all_nodes
        .iter()
        .map(|n| {
            let label = if n.name.trim().is_empty() {
                n.id.as_str()
            } else {
                n.name.trim()
            };
            (n.id.as_str(), label)
        })
        .collect();

    let mut groups_by_id: HashMap<&str, &MultiGroup> = HashMap::new();
    for g in all_groups {
        groups_by_id.insert(g.id.as_str(), g);
    }
    if let Some(ov) = group_override {
        groups_by_id.insert(ov.id.as_str(), ov);
    }

    let nodes_by_id_for_index: HashMap<&str, &ProxyNode> = all_nodes
        .iter()
        .filter(|n| !n.id.trim().is_empty())
        .map(|n| (n.id.as_str(), n))
        .collect();
    let chain_index = ChainResolutionIndex::from_maps(nodes_by_id_for_index, groups_by_id.clone());

    // Build effective chain bindings for every node and validate referenced targets.
    let mut effective_chains: HashMap<&str, ChainDialerTarget> = HashMap::new();
    let mut directly_modified_ids: HashSet<&str> = HashSet::new();
    let mut legacy_only_node_ids: HashSet<&str> = HashSet::new();
    let mut static_members_by_group: HashMap<&str, Vec<String>> = HashMap::new();

    for node in all_nodes {
        let (binding, is_legacy_only): (Option<ChainDialerTarget>, bool) =
            match chain_overrides.get(&node.id) {
                Some(ov) => (ov.clone(), false),
                None => match node.chain_dialer.as_ref() {
                    Some(target) => (Some(target.clone()), false),
                    None => (chain_index.resolve_effective_target(node), true),
                },
            };
        let Some(target) = binding else {
            continue;
        };
        if !target.is_valid() {
            if !is_legacy_only {
                return Err("前置接力目标 ID 不能为空".to_string());
            }
            continue;
        }
        let is_being_modified = chain_overrides.contains_key(&node.id)
            || (node.enabled
                && group_override.is_some_and(|ov| {
                    matches!(&target, ChainDialerTarget::Group { group_id } if group_id == &ov.id)
                }));

        match &target {
            ChainDialerTarget::Node { node_id } => {
                if node_id == &node.id {
                    if !is_legacy_only {
                        let label = node_name_by_id.get(node.id.as_str()).copied().unwrap_or(&node.id);
                        return Err(format!("节点「{label}」不能将自身设为前置接力"));
                    }
                    continue;
                }
                if is_being_modified && !enabled_node_ids.contains(node_id.as_str()) {
                    return Err(format!("前置节点 `{node_id}` 不存在或已停用"));
                }
            }
            ChainDialerTarget::Group { group_id } => {
                let Some(group) = groups_by_id.get(group_id.as_str()).copied() else {
                    if is_being_modified {
                        return Err(format!("前置多选组 `{group_id}` 不存在"));
                    }
                    continue;
                };
                if !static_members_by_group.contains_key(group.id.as_str()) {
                    match validate_chain_relay_group_members(group, &enabled_node_ids) {
                        Ok(members) => {
                            static_members_by_group.insert(group.id.as_str(), members);
                        }
                        Err(err) => {
                            if is_being_modified {
                                return Err(err);
                            }
                            static_members_by_group.insert(group.id.as_str(), Vec::new());
                        }
                    }
                }
            }
        }

        if is_being_modified {
            directly_modified_ids.insert(node.id.as_str());
        }
        if is_legacy_only {
            legacy_only_node_ids.insert(node.id.as_str());
        }
        effective_chains.insert(node.id.as_str(), target);
    }

    // Also include synthetic/new target nodes in `chain_overrides` that are not yet persisted in `all_nodes`
    // (for example, validating a newly cloned node before insertion).
    let mut synthetic_targets: Vec<(&str, ChainDialerTarget)> = Vec::new();
    for (ov_id, ov_target) in chain_overrides {
        if node_name_by_id.contains_key(ov_id.as_str()) {
            continue;
        }
        if let Some(target) = ov_target.as_ref() {
            if !target.is_valid() {
                return Err("前置接力目标 ID 不能为空".to_string());
            }
            synthetic_targets.push((ov_id.as_str(), target.clone()));
            match target {
                ChainDialerTarget::Node { node_id } => {
                    if node_id == ov_id {
                        return Err(format!("节点 `{ov_id}` 不能将自身设为前置接力"));
                    }
                    if !enabled_node_ids.contains(node_id.as_str()) {
                        return Err(format!("前置节点 `{node_id}` 不存在或已停用"));
                    }
                }
                ChainDialerTarget::Group { group_id } => {
                    let Some(group) = groups_by_id.get(group_id.as_str()).copied() else {
                        return Err(format!("前置多选组 `{group_id}` 不存在"));
                    };
                    if !static_members_by_group.contains_key(group.id.as_str()) {
                        let members = validate_chain_relay_group_members(group, &enabled_node_ids)?;
                        static_members_by_group.insert(group.id.as_str(), members);
                    }
                }
            }
        }
    }
    for (sid, target) in synthetic_targets {
        directly_modified_ids.insert(sid);
        effective_chains.insert(sid, target);
    }

    // Scope DFS roots to the affected upstream cone of modified nodes/groups so unrelated
    // pre-existing broken/cyclic legacy chains never globally lock out healthy edits or backfills,
    // while still catching every cycle or depth overflow introduced for downstream dependents.
    let dfs_root_ids: HashSet<&str> = if directly_modified_ids.is_empty() && group_override.is_none() {
        effective_chains.keys().copied().collect()
    } else {
        let mut rev_node_parents: HashMap<&str, Vec<&str>> = HashMap::new();
        for (&child_id, target) in &effective_chains {
            match target {
                ChainDialerTarget::Node { node_id } => {
                    if let Some((&canonical_target, _)) =
                        node_name_by_id.get_key_value(node_id.as_str())
                    {
                        rev_node_parents
                            .entry(canonical_target)
                            .or_default()
                            .push(child_id);
                    }
                }
                ChainDialerTarget::Group { group_id } => {
                    if let Some(members) = static_members_by_group.get(group_id.as_str()) {
                        for m_id in members {
                            if let Some((&canonical_m, _)) =
                                node_name_by_id.get_key_value(m_id.as_str())
                            {
                                rev_node_parents
                                    .entry(canonical_m)
                                    .or_default()
                                    .push(child_id);
                            }
                        }
                    }
                }
            }
        }
        let mut affected: HashSet<&str> = directly_modified_ids.clone();
        let mut queue: Vec<&str> = affected.iter().copied().collect();
        while let Some(curr) = queue.pop() {
            if let Some(parents) = rev_node_parents.get(curr) {
                for &p in parents {
                    if affected.insert(p) {
                        queue.push(p);
                    }
                }
            }
        }
        // Keep all directly modified nodes (including enabled legacy group referencers when
        // editing a group) and all structured ancestors reached across intermediate legacy hops,
        // while excluding unbackfilled legacy-only ancestors so pre-existing bad/over-depth
        // legacy nodes never block healthy lower-hop backfills or unrelated edits.
        affected.retain(|id| {
            directly_modified_ids.contains(id) || !legacy_only_node_ids.contains(id)
        });
        affected
    };

    // DFS across explicit chain bindings (node -> node, node -> group -> static_member_nodes)
    // to reject any direct/indirect cycle and enforce explicit chain hop depth <= MAX_EXPLICIT_CHAIN_DIALER_HOPS.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum VisitState {
        Visiting,
        Done(usize),
    }

    fn dfs_depth<'a>(
        node_id: &'a str,
        effective_chains: &HashMap<&'a str, ChainDialerTarget>,
        static_members_by_group: &HashMap<&'a str, Vec<String>>,
        groups_by_id: &HashMap<&'a str, &'a MultiGroup>,
        node_name_by_id: &HashMap<&'a str, &'a str>,
        states: &mut HashMap<&'a str, VisitState>,
        stack: &mut Vec<String>,
    ) -> Result<usize, String> {
        if let Some(&state) = states.get(node_id) {
            return match state {
                VisitState::Done(depth) => Ok(depth),
                VisitState::Visiting => {
                    let label = node_name_by_id.get(node_id).copied().unwrap_or(node_id);
                    let mut path = stack.clone();
                    path.push(label.to_string());
                    Err(format!(
                        "检测到链式代理循环依赖：{}，已拒绝保存",
                        path.join(" → ")
                    ))
                }
            };
        }

        let Some(target) = effective_chains.get(node_id) else {
            states.insert(node_id, VisitState::Done(0));
            return Ok(0);
        };

        let self_label = node_name_by_id.get(node_id).copied().unwrap_or(node_id);
        states.insert(node_id, VisitState::Visiting);
        stack.push(self_label.to_string());

        let mut max_child_depth = 0usize;
        match target {
            ChainDialerTarget::Node { node_id: next_id } => {
                if let Some((&canonical_id, _)) = node_name_by_id.get_key_value(next_id.as_str()) {
                    let d = dfs_depth(
                        canonical_id,
                        effective_chains,
                        static_members_by_group,
                        groups_by_id,
                        node_name_by_id,
                        states,
                        stack,
                    )?;
                    max_child_depth = max_child_depth.max(d);
                }
            }
            ChainDialerTarget::Group { group_id } => {
                if let Some(members) = static_members_by_group.get(group_id.as_str()) {
                    let group_label = groups_by_id
                        .get(group_id.as_str())
                        .map(|g| {
                            if g.name.trim().is_empty() {
                                g.id.as_str()
                            } else {
                                g.name.trim()
                            }
                        })
                        .unwrap_or(group_id.as_str());
                    stack.push(format!("[组:{group_label}]"));
                    for m_id in members {
                        if let Some((&canonical_id, _)) =
                            node_name_by_id.get_key_value(m_id.as_str())
                        {
                            let d = dfs_depth(
                                canonical_id,
                                effective_chains,
                                static_members_by_group,
                                groups_by_id,
                                node_name_by_id,
                                states,
                                stack,
                            )?;
                            max_child_depth = max_child_depth.max(d);
                        }
                    }
                    stack.pop();
                }
            }
        }

        stack.pop();
        let depth = 1 + max_child_depth;
        if depth > MAX_EXPLICIT_CHAIN_DIALER_HOPS {
            return Err(format!(
                "节点「{self_label}」的显式前置接力层级超过上限（最多允许 {MAX_EXPLICIT_CHAIN_DIALER_HOPS} 跳显式前置，不含国内 443 提速），已拒绝保存"
            ));
        }
        states.insert(node_id, VisitState::Done(depth));
        Ok(depth)
    }

    let mut states: HashMap<&str, VisitState> = HashMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut sorted_ids: Vec<&str> = dfs_root_ids.into_iter().collect();
    sorted_ids.sort_unstable();
    for &nid in &sorted_ids {
        dfs_depth(
            nid,
            &effective_chains,
            &static_members_by_group,
            &groups_by_id,
            &node_name_by_id,
            &mut states,
            &mut stack,
        )?;
    }

    // Unified cycle check across explicit chain bindings (`node -> node | group`), enabled static
    // group members + enabled `active_node_id` (`group -> member`), and cross-pool fallback edges
    // (`group -> fallback_pool_id`). Deliberately separate from `dfs_depth` so `fallback_pool_id`
    // never inflates explicit chain hop counts (`MAX_EXPLICIT_CHAIN_DIALER_HOPS`) while catching
    // every 1-hop / N-hop cross-layer cycle (including dynamic pools with `member_node_ids = []`).
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum CycleVertex<'a> {
        Node(&'a str),
        Group(&'a str),
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CycleState {
        Visiting,
        Done,
    }

    let mut cycle_members_by_group: HashMap<&str, Vec<String>> =
        HashMap::with_capacity(groups_by_id.len());
    for (&gid, &group) in &groups_by_id {
        let mut members = if let Some(existing) = static_members_by_group.get(gid) {
            existing.clone()
        } else {
            collect_enabled_static_group_members(group, &enabled_node_ids)
        };
        if let Some(active_id) = group
            .active_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && !s.eq_ignore_ascii_case("DIRECT")
                    && !s.eq_ignore_ascii_case("REJECT")
            })
        {
            if enabled_node_ids.contains(active_id)
                && !members.iter().any(|existing| existing.as_str() == active_id)
            {
                members.push(active_id.to_string());
            }
        }
        cycle_members_by_group.insert(gid, members);
    }

    fn vertex_label<'a>(
        vertex: CycleVertex<'a>,
        groups_by_id: &HashMap<&'a str, &'a MultiGroup>,
        node_name_by_id: &HashMap<&'a str, &'a str>,
    ) -> String {
        match vertex {
            CycleVertex::Node(nid) => node_name_by_id.get(nid).copied().unwrap_or(nid).to_string(),
            CycleVertex::Group(gid) => {
                let g_label = groups_by_id
                    .get(gid)
                    .map(|g| {
                        if g.name.trim().is_empty() {
                            g.id.as_str()
                        } else {
                            g.name.trim()
                        }
                    })
                    .unwrap_or(gid);
                format!("[组:{g_label}]")
            }
        }
    }

    fn dfs_unified_cycle<'a>(
        vertex: CycleVertex<'a>,
        effective_chains: &HashMap<&'a str, ChainDialerTarget>,
        cycle_members_by_group: &HashMap<&'a str, Vec<String>>,
        groups_by_id: &HashMap<&'a str, &'a MultiGroup>,
        node_name_by_id: &HashMap<&'a str, &'a str>,
        states: &mut HashMap<CycleVertex<'a>, CycleState>,
        stack: &mut Vec<String>,
    ) -> Result<(), String> {
        if let Some(&state) = states.get(&vertex) {
            return match state {
                CycleState::Done => Ok(()),
                CycleState::Visiting => {
                    let mut path = stack.clone();
                    path.push(vertex_label(vertex, groups_by_id, node_name_by_id));
                    Err(format!(
                        "检测到链式代理循环依赖：{}，已拒绝保存",
                        path.join(" → ")
                    ))
                }
            };
        }

        states.insert(vertex, CycleState::Visiting);
        stack.push(vertex_label(vertex, groups_by_id, node_name_by_id));

        match vertex {
            CycleVertex::Node(nid) => {
                if let Some(target) = effective_chains.get(nid) {
                    match target {
                        ChainDialerTarget::Node { node_id: next_id } => {
                            if let Some((&canonical_id, _)) = node_name_by_id
                                .get_key_value(next_id.as_str())
                                .or_else(|| node_name_by_id.get_key_value(next_id.trim()))
                            {
                                dfs_unified_cycle(
                                    CycleVertex::Node(canonical_id),
                                    effective_chains,
                                    cycle_members_by_group,
                                    groups_by_id,
                                    node_name_by_id,
                                    states,
                                    stack,
                                )?;
                            }
                        }
                        ChainDialerTarget::Group { group_id } => {
                            if let Some((&canonical_gid, _)) = groups_by_id
                                .get_key_value(group_id.as_str())
                                .or_else(|| groups_by_id.get_key_value(group_id.trim()))
                            {
                                dfs_unified_cycle(
                                    CycleVertex::Group(canonical_gid),
                                    effective_chains,
                                    cycle_members_by_group,
                                    groups_by_id,
                                    node_name_by_id,
                                    states,
                                    stack,
                                )?;
                            }
                        }
                    }
                }
            }
            CycleVertex::Group(gid) => {
                if let Some(members) = cycle_members_by_group.get(gid) {
                    for m_id in members {
                        if let Some((&canonical_id, _)) =
                            node_name_by_id.get_key_value(m_id.as_str())
                        {
                            dfs_unified_cycle(
                                CycleVertex::Node(canonical_id),
                                effective_chains,
                                cycle_members_by_group,
                                groups_by_id,
                                node_name_by_id,
                                states,
                                stack,
                            )?;
                        }
                    }
                }
                if let Some(fallback_id) = groups_by_id
                    .get(gid)
                    .and_then(|g| g.fallback_pool_id.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some((&canonical_fb, _)) = groups_by_id.get_key_value(fallback_id) {
                        dfs_unified_cycle(
                            CycleVertex::Group(canonical_fb),
                            effective_chains,
                            cycle_members_by_group,
                            groups_by_id,
                            node_name_by_id,
                            states,
                            stack,
                        )?;
                    }
                }
            }
        }

        stack.pop();
        states.insert(vertex, CycleState::Done);
        Ok(())
    }

    let mut cycle_states: HashMap<CycleVertex<'_>, CycleState> = HashMap::new();
    let mut cycle_stack: Vec<String> = Vec::new();
    for &nid in &sorted_ids {
        dfs_unified_cycle(
            CycleVertex::Node(nid),
            &effective_chains,
            &cycle_members_by_group,
            &groups_by_id,
            &node_name_by_id,
            &mut cycle_states,
            &mut cycle_stack,
        )?;
    }
    if let Some(ov) = group_override {
        if let Some((&canonical_gid, _)) = groups_by_id.get_key_value(ov.id.as_str()) {
            dfs_unified_cycle(
                CycleVertex::Group(canonical_gid),
                &effective_chains,
                &cycle_members_by_group,
                &groups_by_id,
                &node_name_by_id,
                &mut cycle_states,
                &mut cycle_stack,
            )?;
        }
    } else if directly_modified_ids.is_empty() {
        let mut sorted_gids: Vec<&str> = groups_by_id.keys().copied().collect();
        sorted_gids.sort_unstable();
        for gid in sorted_gids {
            dfs_unified_cycle(
                CycleVertex::Group(gid),
                &effective_chains,
                &cycle_members_by_group,
                &groups_by_id,
                &node_name_by_id,
                &mut cycle_states,
                &mut cycle_stack,
            )?;
        }
    }

    Ok(())
}

/// Shared validator for setting or clearing `chain_dialer` on one or more nodes (used by both
/// desktop IPC and CLI). Rejects missing/disabled relays, empty/dynamic relay groups, direct or
/// indirect cycles, and explicit chain depths greater than [`MAX_EXPLICIT_CHAIN_DIALER_HOPS`].
pub fn validate_chain_dialer_bindings(
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    target_node_ids: &[String],
    new_target: Option<&ChainDialerTarget>,
) -> Result<(), String> {
    if target_node_ids.is_empty() {
        return Ok(());
    }
    let Some(target) = new_target else {
        return Ok(());
    };
    let mut overrides: HashMap<String, Option<ChainDialerTarget>> =
        HashMap::with_capacity(target_node_ids.len());
    for nid in target_node_ids {
        let trimmed = nid.trim();
        if !trimmed.is_empty() {
            overrides.insert(trimmed.to_string(), Some(target.clone()));
        }
    }
    validate_full_chain_graph(all_nodes, all_groups, &overrides, None)
}

/// Shared validator for multi-group create/update/member edits: whenever any enabled node
/// references `candidate_group.id` as its `ChainDialerTarget::Group`, verifies that the updated
/// group still has non-empty static enabled members, introduces no cycle, and stays within the
/// explicit chain hop limit.
pub fn validate_group_chain_safety(
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    candidate_group: &MultiGroup,
) -> Result<(), String> {
    let mut groups_by_id: HashMap<&str, &MultiGroup> = all_groups
        .iter()
        .filter(|g| !g.id.trim().is_empty())
        .map(|g| (g.id.as_str(), g))
        .collect();
    groups_by_id.insert(candidate_group.id.as_str(), candidate_group);
    let nodes_by_id: HashMap<&str, &ProxyNode> = all_nodes
        .iter()
        .filter(|n| !n.id.trim().is_empty())
        .map(|n| (n.id.as_str(), n))
        .collect();
    let chain_index = ChainResolutionIndex::from_maps(nodes_by_id, groups_by_id);

    let is_referenced_as_chain = all_nodes.iter().any(|n| {
        n.enabled
            && matches!(
                chain_index.resolve_effective_target(n),
                Some(ChainDialerTarget::Group { group_id }) if group_id == candidate_group.id
            )
    });
    let candidate_id_trimmed = candidate_group.id.trim();
    let has_own_fallback = candidate_group
        .fallback_pool_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let is_referenced_as_fallback = !candidate_id_trimmed.is_empty()
        && all_groups.iter().any(|g| {
            g.id.trim() != candidate_id_trimmed
                && g.fallback_pool_id
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|fb| fb == candidate_id_trimmed)
        });
    if !is_referenced_as_chain && !has_own_fallback && !is_referenced_as_fallback {
        return Ok(());
    }
    let empty_overrides: HashMap<String, Option<ChainDialerTarget>> = HashMap::new();
    validate_full_chain_graph(all_nodes, all_groups, &empty_overrides, Some(candidate_group))
}

/// Validate the full persisted chain and fallback-pool topology across all enabled nodes and
/// multi-groups (cycles, hop-depth ceiling, and referenced relay-group static member invariants).
pub fn validate_chain_topology(
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
) -> Result<(), String> {
    let empty_overrides: HashMap<String, Option<ChainDialerTarget>> = HashMap::new();
    validate_full_chain_graph(all_nodes, all_groups, &empty_overrides, None)
}

fn is_info_proxy_node_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }

    const ZH_INFO_KEYWORDS: &[&str] = &[
        "剩余流量",
        "到期",
        "官网",
        "公告",
        "维护",
        "重置",
        "教程",
        "过期",
        "套餐",
        "客服",
        "通知",
        "交流群",
        "电报群",
        "通知群",
        "售后群",
        "用户群",
        "群组",
        "tg群",
        "qq群",
        "官方群",
    ];
    let lower = trimmed.to_ascii_lowercase();
    if ZH_INFO_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
        return true;
    }
    if lower.contains("群") && !lower.contains("集群") {
        return true;
    }

    // ASCII word-boundary matching prevents false positives on unrelated substrings.
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .collect();
    for tok in tokens {
        if matches!(
            tok,
            "info" | "notice" | "website" | "official" | "maintenance" | "reset" | "renew"
        ) || tok.starts_with("expire")
            || tok.starts_with("traffic")
            || tok.starts_with("remaining")
        {
            return true;
        }
    }

    false
}

/// Return `true` when `node` appears to be a subscription metadata/informational banner row
/// (e.g. remaining traffic, expiry notice, official website, maintenance alert) rather than a
/// usable proxy endpoint.
pub fn is_info_proxy_node(node: &ProxyNode) -> bool {
    is_info_proxy_node_name(&node.name)
}

/// Pick a sensible default proxy node ID for fresh/fallback selections (avoiding disabled rows,
/// informational traffic/expiry banners, and obscure high-multiplier regions such as `AD 3x`).
///
/// Ranking precedence:
/// 1. Healthy / untested nodes ahead of confirmed failed (`ok == false`) snapshots;
/// 2. Preferred mainstream regions (`TW`/`HK`/`SG`/`JP`/`US`/`KR`) > other mainstream regions >
///    obscure/unknown regions;
/// 3. Low billing multiplier (`<= 1.5x` > `< 3.0x` > `>= 3.0x`);
/// 4. Confirmed healthy probe snapshot ahead of untested;
/// 5. Preferred region order (`TW` -> `HK` -> `SG` -> `JP` -> `US` -> `KR`), lower latency,
///    lower exact multiplier, then deterministic name/ID order.
pub fn pick_smart_default_node_id(
    nodes: &[ProxyNode],
    snapshots: Option<&HashMap<String, ProbeSnapshot>>,
) -> Option<String> {
    fn preferred_region_rank(code: &str) -> Option<u8> {
        match code {
            "TW" => Some(0),
            "HK" => Some(1),
            "SG" => Some(2),
            "JP" => Some(3),
            "US" => Some(4),
            "KR" => Some(5),
            _ => None,
        }
    }

    fn region_tier(code: &str) -> u8 {
        if preferred_region_rank(code).is_some() {
            0
        } else if matches!(
            code,
            "GB" | "UK"
                | "DE"
                | "FR"
                | "NL"
                | "CA"
                | "AU"
                | "MY"
                | "TH"
                | "VN"
                | "PH"
                | "ID"
                | "IN"
                | "CH"
                | "SE"
                | "NO"
                | "FI"
                | "IT"
                | "ES"
        ) {
            1
        } else {
            2
        }
    }

    fn multiplier_tier(mult: f64) -> u8 {
        if !mult.is_finite() || mult < 0.0 {
            2
        } else if mult <= 1.5 + 1e-9 {
            0
        } else if mult < 3.0 - 1e-9 {
            1
        } else {
            2
        }
    }

    let mut best: Option<((u8, u8, u8, u8, u8, u8, u32, u64, String, String), &str)> = None;

    for node in nodes {
        if !node.enabled || node.id.trim().is_empty() || is_info_proxy_node(node) {
            continue;
        }

        let code = node.region_code.trim().to_ascii_uppercase();
        let r_tier = region_tier(&code);
        let r_sub = preferred_region_rank(&code).unwrap_or(u8::MAX);
        let m_tier = multiplier_tier(node.multiplier);
        let mult_milli = if node.multiplier.is_finite() && node.multiplier >= 0.0 {
            (node.multiplier * 1000.0).round() as u64
        } else {
            u64::MAX
        };

        let snap = snapshots.and_then(|map| map.get(&node.id));
        let real_snap = snap.filter(|s| s.has_real_probe_data());
        let instab_tier = node_instability_tier(snap);
        let (dead_rank, probe_rank, latency_rank) = match real_snap {
            Some(s) if s.ok => {
                let lat = s
                    .latency_ms
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .map(|v| v.round() as u32)
                    .unwrap_or(u32::MAX / 2);
                (0u8, 0u8, lat)
            }
            Some(_) => (1u8, 2u8, u32::MAX),
            None => (0u8, 1u8, u32::MAX),
        };

        let key = (
            dead_rank,
            instab_tier,
            r_tier,
            m_tier,
            probe_rank,
            r_sub,
            latency_rank,
            mult_milli,
            node.name.trim().to_ascii_lowercase(),
            node.id.clone(),
        );

        let replace = match &best {
            None => true,
            Some((cur_key, _)) => key < *cur_key,
        };
        if replace {
            best = Some((key, node.id.as_str()));
        }
    }

    best.map(|(_, id)| id.to_string())
}

/// Conservatively classify whether a proxy endpoint is IPv6-only from its `server` and
/// optional Mihomo `ip-version` directive (without deserializing full `raw_config` JSON):
///
/// 1. `server` parses as `IpAddr::V6` (with or without `[...]` brackets);
/// 2. `raw_ip_version` explicitly specifies `"ipv6"` or `"ipv6-only"`;
/// 3. `server` hostname carries a dedicated IPv6 label (`ipv6.` / `v6.` / `-ipv6.` / `-v6.` /
///    `.ipv6.` / `.v6.`) and does NOT contain `"dual"` or `"v4"`.
pub fn is_ipv6_only_node_fields(server: &str, raw_ip_version: Option<&str>) -> bool {
    let clean_server = server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');

    // 1. Literal IPv6 server address.
    if let Ok(IpAddr::V6(_)) = clean_server.parse::<IpAddr>() {
        return true;
    }

    // 2. Explicit Mihomo `ip-version: ipv6` directive.
    if let Some(ip_ver) = raw_ip_version {
        let normalized_ver = ip_ver.trim().to_ascii_lowercase();
        if matches!(normalized_ver.as_str(), "ipv6" | "ipv6-only") {
            return true;
        }
    }

    // 3. Dedicated IPv6-only DNS label in server hostname (excluding dual-stack / v4 markers).
    let server_lower = clean_server.to_ascii_lowercase();
    !server_lower.is_empty()
        && !server_lower.contains("dual")
        && !server_lower.contains("v4")
        && (server_lower.starts_with("ipv6.")
            || server_lower.starts_with("v6.")
            || server_lower.contains(".ipv6.")
            || server_lower.contains(".v6.")
            || server_lower.contains("-ipv6.")
            || server_lower.contains("-v6."))
}

fn has_exclusive_ipv6_only_name(name: &str) -> bool {
    let name_lower = name.trim().to_ascii_lowercase();
    const EXCLUSIVE_V6_NAME_MARKERS: &[&str] = &[
        "ipv6-only",
        "ipv6 only",
        "ipv6_only",
        "ipv6only",
        "v6-only",
        "v6 only",
        "v6_only",
        "v6only",
        "纯ipv6",
        "纯 ipv6",
        "纯v6",
        "纯 v6",
        "仅ipv6",
        "仅 ipv6",
        "仅v6",
        "仅 v6",
        "only-ipv6",
        "only ipv6",
        "only-v6",
        "only v6",
    ];
    EXCLUSIVE_V6_NAME_MARKERS
        .iter()
        .any(|marker| name_lower.contains(marker))
}

/// Conservatively classify whether `node` is an IPv6-only business proxy that would fail when
/// chained through an IPv4-only domestic relay (strictly avoiding false positives on dual-stack
/// nodes such as `"HK-01-IPv6"`):
///
/// 1. `node.server` (or fallback `raw_config["server"]`) parses as `IpAddr::V6`;
/// 2. `raw_config["ip-version"]` explicitly specifies `"ipv6"` (or `"ipv6-only"`);
/// 3. `server` hostname carries a dedicated IPv6 label (`ipv6.` / `v6.` / `-ipv6.` / `-v6.` /
///    `.ipv6.` / `.v6.`) and does NOT contain `"dual"` or `"v4"`;
/// 4. `node.name` contains an exclusive IPv6-only marker (`ipv6-only` / `ipv6 only` / `v6-only` /
///    `纯ipv6` / `仅ipv6`, etc.).
pub fn is_ipv6_only_node(node: &ProxyNode) -> bool {
    let raw_server = {
        let s = node.server.trim();
        if !s.is_empty() {
            s
        } else {
            node.raw_config
                .get("server")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .unwrap_or("")
        }
    };
    let raw_ip_version = node
        .raw_config
        .get("ip-version")
        .and_then(serde_json::Value::as_str);

    is_ipv6_only_node_fields(raw_server, raw_ip_version)
        || has_exclusive_ipv6_only_name(&node.name)
}

/// Supported built-in and extensible probe kinds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    #[default]
    Latency,
    Upload,
    Download,
    Keepalive,
    GoogleCn,
    UnlockRegex,
    ExternalCmd,
}

impl ProbeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Latency => "latency",
            Self::Upload => "upload",
            Self::Download => "download",
            Self::Keepalive => "keepalive",
            Self::GoogleCn => "google_cn",
            Self::UnlockRegex => "unlock_regex",
            Self::ExternalCmd => "external_cmd",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "latency" => Self::Latency,
            "upload" => Self::Upload,
            "download" => Self::Download,
            "keepalive" => Self::Keepalive,
            "google_cn" => Self::GoogleCn,
            "unlock_regex" => Self::UnlockRegex,
            "external_cmd" => Self::ExternalCmd,
            _ => Self::Latency,
        }
    }
}

/// Extensible probe definition stored in `probe_definitions`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProbeDefinition {
    pub id: String,
    pub name: String,
    pub kind: ProbeKind,
    pub target_url: String,
    pub method: String,
    pub expected_status: Option<u16>,
    pub body_regex: Option<String>,
    pub payload_bytes: Option<u64>,
    pub timeout_ms: u64,
    pub builtin: bool,
}

impl Default for ProbeDefinition {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: ProbeKind::Latency,
            target_url: String::new(),
            method: "GET".to_string(),
            expected_status: Some(204),
            body_regex: None,
            payload_bytes: None,
            timeout_ms: 8000,
            builtin: false,
        }
    }
}

/// Canonical Windsurf / Devin / Codeium domains shared by dedicated WSF split-routing templates
/// and built-in AI routing presets.
pub const DEFAULT_WSF_ROUTING_DOMAINS: &[&str] = &[
    "codeium.com",
    "codeiumdata.com",
    "windsurf.com",
    "devin.ai",
    "cognition.ai",
    "exafunction.com",
];

/// Default public AI service domains included in CatCloud built-in AI routing presets
/// (covers OpenAI, Anthropic, Google AI / Antigravity / Cloud Code / OAuth, Windsurf/Devin/Codeium,
/// Cursor, Perplexity, xAI, and GitHub Copilot endpoints; intentionally excludes `play.googleapis.com`).
pub const DEFAULT_AI_ROUTING_DOMAINS: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "auth.openai.com",
    "auth0.openai.com",
    "auth0.com",
    "sora.com",
    "chat.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "clau.de",
    "statsig.anthropic.com",
    "sentry.io",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "ggpht.com",
    "accounts.google.com",
    "oauth2.googleapis.com",
    "apis.google.com",
    "gemini.google.com",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "antigravity.google",
    "antigravity.google.com",
    "antigravity-unleash.goog",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "autopush-cloudcode-pa.sandbox.googleapis.com",
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "aiplatform.googleapis.com",
    "alkalimakersuite-pa.clients6.google.com",
    "proactivebackend-pa.googleapis.com",
    "ai.google.dev",
    "makersuite.google.com",
    "deepmind.com",
    "deepmind.google",
    "labs.google",
    "notebooklm.google.com",
    "jules.google.com",
    "codeium.com",
    "codeiumdata.com",
    "windsurf.com",
    "devin.ai",
    "cognition.ai",
    "exafunction.com",
    "statsigapi.net",
    "featuregates.org",
    "cursor.sh",
    "cursor.com",
    "cursor-cdn.com",
    "perplexity.ai",
    "x.ai",
    "grok.com",
    "githubcopilot.com",
];

impl ProbeDefinition {
    /// Standard sanitized built-in probe suite seeded into fresh databases.
    pub fn builtin_defaults() -> Vec<Self> {
        vec![
            Self {
                id: "builtin_latency".to_string(),
                name: "Standard Latency 204".to_string(),
                kind: ProbeKind::Latency,
                target_url: "https://cp.cloudflare.com/generate_204".to_string(),
                method: "GET".to_string(),
                expected_status: Some(204),
                body_regex: None,
                payload_bytes: None,
                timeout_ms: 5000,
                builtin: true,
            },
            Self {
                id: "builtin_google_cn".to_string(),
                name: "Google Region Cleanliness".to_string(),
                kind: ProbeKind::GoogleCn,
                target_url: "https://www.google.com/generate_204".to_string(),
                method: "GET".to_string(),
                expected_status: Some(204),
                body_regex: None,
                payload_bytes: None,
                timeout_ms: 6000,
                builtin: true,
            },
            Self {
                id: "builtin_upload".to_string(),
                name: "Cloudflare Upload Throughput".to_string(),
                kind: ProbeKind::Upload,
                target_url: "https://speed.cloudflare.com/__up".to_string(),
                method: "POST".to_string(),
                expected_status: Some(200),
                body_regex: None,
                payload_bytes: Some(2 * 1024 * 1024),
                timeout_ms: 12000,
                builtin: true,
            },
            Self {
                id: "builtin_download".to_string(),
                name: "Cloudflare Download Throughput".to_string(),
                kind: ProbeKind::Download,
                target_url: "https://speed.cloudflare.com/__down?bytes=2097152".to_string(),
                method: "GET".to_string(),
                expected_status: Some(200),
                body_regex: None,
                payload_bytes: Some(2 * 1024 * 1024),
                timeout_ms: 12000,
                builtin: true,
            },
            Self {
                id: "builtin_keepalive_60s".to_string(),
                name: "Silent 60s Keep-Alive Blackhole Check".to_string(),
                kind: ProbeKind::Keepalive,
                target_url: "https://cp.cloudflare.com/generate_204".to_string(),
                method: "GET".to_string(),
                expected_status: Some(204),
                body_regex: None,
                payload_bytes: None,
                timeout_ms: 65000,
                builtin: true,
            },
            Self {
                id: "builtin_unlock_windsurf".to_string(),
                name: "Windsurf / Devin AI 纯净解锁".to_string(),
                kind: ProbeKind::UnlockRegex,
                target_url: "https://server.codeium.com/exa.api_server_pb.ApiServerService/GetChatMessage".to_string(),
                method: "POST".to_string(),
                expected_status: None,
                body_regex: None,
                payload_bytes: None,
                timeout_ms: 9000,
                builtin: true,
            },
            Self {
                id: "builtin_unlock_claude".to_string(),
                name: "Claude / Anthropic 解锁".to_string(),
                kind: ProbeKind::UnlockRegex,
                target_url: "https://api.anthropic.com/v1/messages".to_string(),
                method: "POST".to_string(),
                expected_status: None,
                body_regex: None,
                payload_bytes: None,
                timeout_ms: 8000,
                builtin: true,
            },
            Self {
                id: "builtin_unlock_chatgpt".to_string(),
                name: "ChatGPT / OpenAI 解锁".to_string(),
                kind: ProbeKind::UnlockRegex,
                target_url: "https://api.openai.com/v1/models".to_string(),
                method: "GET".to_string(),
                expected_status: None,
                body_regex: None,
                payload_bytes: None,
                timeout_ms: 8000,
                builtin: true,
            },
            Self {
                id: "builtin_unlock_gemini".to_string(),
                name: "Gemini / Google AI 解锁".to_string(),
                kind: ProbeKind::UnlockRegex,
                target_url: "https://generativelanguage.googleapis.com/v1beta/models".to_string(),
                method: "GET".to_string(),
                expected_status: None,
                body_regex: None,
                payload_bytes: None,
                timeout_ms: 8000,
                builtin: true,
            },
        ]
    }
}

/// Single execution record persisted in `probe_results`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct ProbeResultRecord {
    pub node_id: String,
    pub probe_id: String,
    pub tested_at: String,
    pub ok: bool,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    pub up_mbps: Option<f64>,
    pub down_mbps: Option<f64>,
    pub cf_loc: Option<String>,
    pub yt_gl: Option<String>,
    pub google_clean: Option<bool>,
    pub keepalive_60s_ok: Option<bool>,
    pub unlocked_map: HashMap<String, bool>,
    pub detail: Option<String>,
    #[serde(default)]
    pub ip_clean: Option<bool>,
    #[serde(default)]
    pub ip_risk_level: Option<String>,
    #[serde(default)]
    pub ip_asn: Option<String>,
    #[serde(default)]
    pub ip_risk_flags: Option<String>,
}

/// Aggregated per-node probe view consumed by the strategy formula engine and UI.
/// Contains per-probe maps for `probe_up("id")`, `probe_down("id")`,
/// `probe_ping("id")`, and `probe_ok("id")` lookups.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct ProbeSnapshot {
    pub node_id: String,
    pub tested_at: String,
    pub ok: bool,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    pub up_mbps: Option<f64>,
    pub down_mbps: Option<f64>,
    pub cf_loc: Option<String>,
    pub yt_gl: Option<String>,
    pub google_clean: Option<bool>,
    pub google_risk_mismatch: bool,
    pub keepalive_60s_ok: Option<bool>,
    #[serde(default)]
    pub ip_clean: Option<bool>,
    #[serde(default)]
    pub ip_risk_level: Option<String>,
    #[serde(default)]
    pub ip_asn: Option<String>,
    #[serde(default)]
    pub ip_risk_flags: Option<String>,
    pub unlocked_sites: HashMap<String, bool>,
    pub per_probe_ok: HashMap<String, bool>,
    pub per_probe_up_mbps: HashMap<String, f64>,
    pub per_probe_down_mbps: HashMap<String, f64>,
    pub per_probe_ping_ms: HashMap<String, f64>,
    pub per_probe_detail: HashMap<String, String>,
    #[serde(default)]
    pub per_probe_tested_at: HashMap<String, String>,
    #[serde(default)]
    pub recent_google_dirty_count: u32,
    #[serde(default)]
    pub last_google_dirty_at: Option<String>,
    #[serde(default)]
    pub recent_instability_count: u32,
    #[serde(default)]
    pub recent_storm_count: u32,
    #[serde(default)]
    pub recent_6h_storm_count: u32,
    #[serde(default)]
    pub last_instability_at: Option<String>,
}

/// Minimum elapsed observation time (30 minutes) after a single isolated 6h session storm
/// before a freshly re-verified healthy node can rehabilitate back to `instability_tier == 0`.
pub const SINGLE_STORM_REHAB_MIN_AGE_SECS: i64 = 30 * 60;

/// Minimum sustained upload speed (Mbps) required when a node carries upload measurements
/// in order to rehabilitate from a single isolated 6h session storm back to `instability_tier == 0`.
pub const SINGLE_STORM_REHAB_MIN_UP_MBPS: f64 = 6.0;

/// Minimum download speed (Mbps) required when a node carries download measurements in order
/// to rehabilitate from a single isolated 6h session storm back to `instability_tier == 0`.
pub const SINGLE_STORM_REHAB_MIN_DOWN_MBPS: f64 = 2.0;

/// Shared instability ranking tier derived from persisted 24-hour runtime watchdog events:
/// - `0`: stable (no recent 6h session storm and < 2 instability events in 24h; OR a single
///   isolated 24h/6h storm whose recovery window `>= 30m` has elapsed AND that passed a fresh
///   healthy probe strictly after `last_instability_at` without throughput degradation)
/// - `1`: unstable observation tier (repeat offender `>= 2` instability events in 24h, `>= 2`
///   storms in 6h, or an unrehabilitated recent 6h session storm)
pub fn node_instability_tier(snap: Option<&ProbeSnapshot>) -> u8 {
    node_instability_tier_at(snap, Utc::now())
}

/// Deterministic timestamp-parameterized implementation of [`node_instability_tier`].
pub fn node_instability_tier_at(snap: Option<&ProbeSnapshot>, now_utc: DateTime<Utc>) -> u8 {
    let Some(s) = snap else {
        return 0;
    };
    // Chronic / repeat offenders (>= 2 events in 24h or >= 2 storms in 6h) always remain Tier 1.
    if s.recent_instability_count >= 2 || s.recent_6h_storm_count >= 2 {
        return 1;
    }
    if s.recent_6h_storm_count == 0 {
        return 0;
    }
    // Single isolated 6h storm (`recent_instability_count <= 1 && recent_6h_storm_count == 1`):
    // allow rehabilitation back to Tier 0 only after the 30-minute observation window AND a fresh
    // post-storm healthy probe proves the node has genuinely recovered (eliminating survivor bias
    // against high-traffic primary nodes that encountered one upstream redial).
    if is_single_storm_rehabilitated(s, now_utc) {
        0
    } else {
        1
    }
}

fn is_single_storm_rehabilitated(s: &ProbeSnapshot, now_utc: DateTime<Utc>) -> bool {
    if !s.ok {
        return false;
    }
    let Some(last_inst_utc) = s.last_instability_at.as_deref().and_then(parse_tested_at_utc) else {
        return false;
    };
    let rehab_ready_at =
        last_inst_utc + chrono::Duration::seconds(SINGLE_STORM_REHAB_MIN_AGE_SECS);
    if now_utc < rehab_ready_at {
        return false;
    }
    if s.per_probe_ok.get("builtin_upload") == Some(&false)
        || s.per_probe_ok.get("builtin_download") == Some(&false)
        || s.per_probe_ok.get("builtin_latency") == Some(&false)
        || s.per_probe_ok.get("builtin_keepalive_60s") == Some(&false)
    {
        return false;
    }
    if let Some(up) = s.up_mbps {
        if !up.is_finite() || up < SINGLE_STORM_REHAB_MIN_UP_MBPS {
            return false;
        }
    }
    if let Some(down) = s.down_mbps {
        if !down.is_finite() || down < SINGLE_STORM_REHAB_MIN_DOWN_MBPS {
            return false;
        }
    }
    let probe_tested_after_cooldown = |pid: &str| -> bool {
        s.per_probe_ok.get(pid) == Some(&true)
            && s.per_probe_tested_at
                .get(pid)
                .and_then(|ts| parse_tested_at_utc(ts))
                .is_some_and(|ts| ts >= rehab_ready_at)
    };
    let has_upload_record =
        s.up_mbps.is_some() || s.per_probe_tested_at.contains_key("builtin_upload");
    if has_upload_record {
        // Require a fresh passing upload probe taken AFTER the 30-minute cooldown with valid >= 6 Mbps speed.
        s.up_mbps
            .is_some_and(|u| u.is_finite() && u >= SINGLE_STORM_REHAB_MIN_UP_MBPS)
            && probe_tested_after_cooldown("builtin_upload")
    } else {
        // Without upload records, never rehabilitate on lightweight 204 latency alone (half-dead
        // nodes frequently flash green on 204): require a post-cooldown passing download (>= 2 Mbps)
        // or 60s keepalive probe.
        let dl_ok = probe_tested_after_cooldown("builtin_download")
            && s.down_mbps
                .is_some_and(|d| d.is_finite() && d >= SINGLE_STORM_REHAB_MIN_DOWN_MBPS);
        let ka_ok = probe_tested_after_cooldown("builtin_keepalive_60s")
            && s.keepalive_60s_ok != Some(false);
        dl_ok || ka_ok
    }
}

impl ProbeSnapshot {
    /// Return `true` when this snapshot carries at least one real probe measurement
    /// (distinguishing probed snapshots from pure runtime-instability synthetic snapshots).
    pub fn has_real_probe_data(&self) -> bool {
        !self.tested_at.trim().is_empty()
            || self.ok
            || self.latency_ms.is_some()
            || self.up_mbps.is_some()
            || self.down_mbps.is_some()
            || self.google_clean.is_some()
            || self.keepalive_60s_ok.is_some()
            || self.ip_clean.is_some()
            || self
                .ip_risk_level
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
            || !self.per_probe_ok.is_empty()
            || !self.unlocked_sites.is_empty()
    }

    /// Synthesize a minimal snapshot for a node that has persisted 24-hour instability events
    /// even when it has never been speed-tested (`probe_results` empty), so unprobed storm nodes
    /// cannot bypass 24-hour anti-reselection guards without ever masquerading as probed/ok.
    pub fn synthetic_for_instability(node_id: &str, stats: &NodeInstabilityStats) -> Self {
        Self {
            node_id: node_id.to_string(),
            tested_at: String::new(),
            ok: false,
            recent_instability_count: stats.total_24h,
            recent_storm_count: stats.storm_24h,
            recent_6h_storm_count: stats.storm_6h,
            last_instability_at: stats.last_at.clone(),
            ..Self::default()
        }
    }

    /// Single source of truth: return `true` when this snapshot's `gemini` unlock failure was
    /// strictly a transient Gemini web-shell `/sorry` CAPTCHA while Google cleanliness, CloudCode
    /// (`401`), IP purity, and exit country are all confirmed healthy (not CN/HK-redirected and
    /// not geo-blocked).
    pub fn is_gemini_web_sorry_captcha_only(&self) -> bool {
        if self.unlocked_sites.get("gemini") != Some(&false) {
            return false;
        }
        if self.google_clean == Some(false) {
            return false;
        }
        if self.ip_risk_level.as_deref() == Some("proxy_risk") {
            return false;
        }
        if self
            .yt_gl
            .as_deref()
            .is_some_and(crate::probe::is_blocked_country)
        {
            return false;
        }
        if self.yt_gl.as_deref().is_none_or(|s| s.trim().is_empty())
            && self.google_clean != Some(true)
            && self
                .cf_loc
                .as_deref()
                .is_some_and(crate::probe::is_blocked_country)
        {
            return false;
        }
        self.per_probe_detail
            .get("builtin_unlock_gemini")
            .is_some_and(|detail| crate::probe::is_gemini_web_sorry_captcha_only(detail))
    }

    /// Return `true` when this snapshot's `gemini` unlock failure was a web-only `/sorry` CAPTCHA
    /// recorded with `google_clean=NONE` (Stage 1 Google cleanliness unconfirmed) while the
    /// snapshot has no confirmed Google-dirty (`Some(false)`), `proxy_risk`, or blocked geo tags.
    ///
    /// Deliberately kept SEPARATE from [`ProbeSnapshot::is_gemini_web_sorry_captcha_only`] so a
    /// stale historical `self.google_clean == Some(true)` can NEVER endorse a fresh
    /// `google_clean=NONE` Gemini record to bypass 0 ms pre-switch live cleanliness checks.
    fn is_gemini_web_sorry_captcha_with_unknown_google_clean(&self) -> bool {
        if self.unlocked_sites.get("gemini") != Some(&false) {
            return false;
        }
        if self.google_clean == Some(false) {
            return false;
        }
        if self.ip_risk_level.as_deref() == Some("proxy_risk") {
            return false;
        }
        if self
            .yt_gl
            .as_deref()
            .is_some_and(crate::probe::is_blocked_country)
        {
            return false;
        }
        if self.yt_gl.as_deref().is_none_or(|s| s.trim().is_empty())
            && self
                .cf_loc
                .as_deref()
                .is_some_and(crate::probe::is_blocked_country)
        {
            return false;
        }
        self.per_probe_detail
            .get("builtin_unlock_gemini")
            .is_some_and(|detail| {
                crate::probe::is_gemini_web_sorry_captcha_with_unknown_google_clean(detail)
            })
    }

    /// Ranking-only demotion predicate: return `true` for ANY web-only Gemini `/sorry` CAPTCHA
    /// snapshot (both Stage 1 verified `google_clean=true` and unconfirmed `google_clean=NONE`).
    ///
    /// IMPORTANT: Use ONLY for ranking/tie-break demotion so CAPTCHA-hit nodes stay behind
    /// fully clean nodes. NEVER use this as positive cleanliness evidence or to bypass 0ms
    /// pre-switch live checks — use [`ProbeSnapshot::is_gemini_web_sorry_captcha_only`] for that.
    pub fn is_gemini_web_sorry_captcha_any(&self) -> bool {
        self.is_gemini_web_sorry_captcha_only()
            || self.is_gemini_web_sorry_captcha_with_unknown_google_clean()
    }

    /// Single source of truth: return `true` when `gemini` failed due to a genuine regional block,
    /// CN/HK redirect, CloudCode denial, or proxy-risk IP (excluding verified web-only `/sorry`
    /// CAPTCHAs and unconfirmed `google_clean=NONE` web-only `/sorry` CAPTCHAs pending recheck).
    pub fn is_gemini_hard_restricted(&self) -> bool {
        self.unlocked_sites.get("gemini") == Some(&false)
            && !self.is_gemini_web_sorry_captcha_only()
            && !self.is_gemini_web_sorry_captcha_with_unknown_google_clean()
    }

    /// Return `unlocked_sites` adjusted for strategy/hard-gate evaluation: preserves raw persisted
    /// `unlocked_sites` while treating verified web-only Gemini `/sorry` CAPTCHAs as gate-passing
    /// so `site_unlocked("gemini") == 1` never falsely evicts or circuit-breaks an otherwise clean
    /// node.
    pub fn effective_unlocked_sites(&self) -> HashMap<String, bool> {
        let mut map = self.unlocked_sites.clone();
        if self.is_gemini_web_sorry_captcha_only() {
            map.insert("gemini".to_string(), true);
        }
        map
    }
}

/// Infer the canonical [`ProbeKind`] for well-known built-in probe IDs.
pub fn infer_builtin_probe_kind(probe_id: &str) -> Option<ProbeKind> {
    let trimmed = probe_id.trim();
    match trimmed {
        "builtin_latency" => Some(ProbeKind::Latency),
        "builtin_google_cn" => Some(ProbeKind::GoogleCn),
        "builtin_upload" => Some(ProbeKind::Upload),
        "builtin_download" => Some(ProbeKind::Download),
        "builtin_keepalive_60s" => Some(ProbeKind::Keepalive),
        "builtin_unlock_windsurf"
        | "builtin_unlock_claude"
        | "builtin_unlock_chatgpt"
        | "builtin_unlock_gemini" => Some(ProbeKind::UnlockRegex),
        _ if trimmed.starts_with("builtin_unlock_") => Some(ProbeKind::UnlockRegex),
        _ => None,
    }
}

fn parse_tested_at_utc(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts.trim())
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn compare_tested_at_desc(a: &str, b: &str) -> Ordering {
    match (parse_tested_at_utc(a), parse_tested_at_utc(b)) {
        (Some(da), Some(db)) => db.cmp(&da).then_with(|| b.cmp(a)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => b.cmp(a),
    }
}

impl ProbeSnapshot {
    /// Merge latest per-probe result rows for a node into one formula-ready snapshot using the
    /// built-in probe ID -> [`ProbeKind`] mapping (compatibility wrapper around
    /// [`ProbeSnapshot::from_results_with_kinds`]).
    pub fn from_results(
        node_id: &str,
        results: &[ProbeResultRecord],
        primary_probe_id: Option<&str>,
    ) -> Self {
        let builtin_kinds: HashMap<String, ProbeKind> = ProbeDefinition::builtin_defaults()
            .into_iter()
            .map(|d| (d.id, d.kind))
            .collect();
        Self::from_results_with_kinds(node_id, results, primary_probe_id, &builtin_kinds)
    }

    /// Merge per-probe result rows for a node into one formula-ready snapshot with explicit
    /// `probe_id -> ProbeKind` semantics:
    /// - Records are sorted newest-first using RFC3339 UTC timestamp ordering (falling back to
    ///   lexicographic string comparison for non-RFC3339 timestamps).
    /// - Top-level `latency_ms` / `jitter_ms` / `loss_pct` are populated strictly from
    ///   [`ProbeKind::Latency`] records (priority: valid Latency `primary_probe_id` ->
    ///   `builtin_latency` -> latest Latency probe), never polluted by Unlock/Upload/Download/
    ///   Keepalive/GoogleCn/ExternalCmd probes.
    /// - Top-level `up_mbps` / `down_mbps` accept strictly `rec.ok == true` positive finite values
    ///   from `Upload`/`Download`/`ExternalCmd` probes.
    /// - `cf_loc` / `yt_gl` / `google_clean` / `keepalive_60s_ok` take the newest non-empty value.
    /// - In `unlocked_sites`, `builtin_unlock_gemini` strictly owns the `"gemini"` key whenever
    ///   present (never overwritten by `builtin_google_cn`, which independently maintains
    ///   `"gemini_aistudio"`).
    /// - When any `Latency` record exists, `snap.ok` strictly reflects the selected latest Latency
    ///   probe (`ok == false` clears `latency_ms = None`); only when no Latency record exists does
    ///   `snap.ok` fall back to `any_ok`.
    pub fn from_results_with_kinds(
        node_id: &str,
        results: &[ProbeResultRecord],
        primary_probe_id: Option<&str>,
        probe_kinds: &HashMap<String, ProbeKind>,
    ) -> Self {
        let mut snap = Self {
            node_id: node_id.to_string(),
            ..Default::default()
        };
        if results.is_empty() {
            return snap;
        }

        let primary_id = primary_probe_id
            .map(str::trim)
            .filter(|id| !id.is_empty());

        // Sort newest-first by parsed RFC3339 UTC timestamp (tie-break: probe_id ASC, later index first).
        let mut order: Vec<usize> = (0..results.len()).collect();
        order.sort_by(|&a, &b| {
            compare_tested_at_desc(&results[a].tested_at, &results[b].tested_at)
                .then_with(|| results[a].probe_id.cmp(&results[b].probe_id))
                .then_with(|| b.cmp(&a))
        });

        // Deduplicate to the latest record per `probe_id` while preserving newest-first order.
        let mut seen_probe_ids: HashSet<&str> = HashSet::with_capacity(results.len());
        let mut latest_records: Vec<(&ProbeResultRecord, Option<ProbeKind>)> =
            Vec::with_capacity(results.len());
        for idx in order {
            let rec = &results[idx];
            if !seen_probe_ids.insert(rec.probe_id.as_str()) {
                continue;
            }
            let kind = probe_kinds
                .get(&rec.probe_id)
                .cloned()
                .or_else(|| infer_builtin_probe_kind(&rec.probe_id));
            latest_records.push((rec, kind));
        }

        let mut any_ok = false;

        // First pass: populate per-probe maps, top-level `tested_at`, and newest-non-null metadata.
        for (rec, _) in &latest_records {
            if !rec.tested_at.trim().is_empty() {
                if snap.tested_at.trim().is_empty()
                    || compare_tested_at_desc(&rec.tested_at, &snap.tested_at) == Ordering::Less
                {
                    snap.tested_at = rec.tested_at.clone();
                }
                snap.per_probe_tested_at
                    .insert(rec.probe_id.clone(), rec.tested_at.clone());
            }
            if rec.ok {
                any_ok = true;
            }

            snap.per_probe_ok.insert(rec.probe_id.clone(), rec.ok);
            if rec.ok {
                if let Some(up) = rec.up_mbps.filter(|v| v.is_finite() && *v > 0.0) {
                    snap.per_probe_up_mbps.insert(rec.probe_id.clone(), up);
                }
                if let Some(down) = rec.down_mbps.filter(|v| v.is_finite() && *v > 0.0) {
                    snap.per_probe_down_mbps.insert(rec.probe_id.clone(), down);
                }
                if let Some(ping) = rec.latency_ms.filter(|v| v.is_finite() && *v > 0.0) {
                    snap.per_probe_ping_ms.insert(rec.probe_id.clone(), ping);
                }
            }
            if let Some(ref detail) = rec.detail {
                snap.per_probe_detail
                    .insert(rec.probe_id.clone(), detail.clone());
            }

            // Newest-non-empty wins (protected by `is_none()` because `latest_records` is DESC).
            if snap.cf_loc.is_none() {
                if let Some(ref loc) = rec.cf_loc {
                    if !loc.trim().is_empty() {
                        snap.cf_loc = Some(loc.clone());
                    }
                }
            }
            if snap.yt_gl.is_none() {
                if let Some(ref gl) = rec.yt_gl {
                    if !gl.trim().is_empty() {
                        snap.yt_gl = Some(gl.clone());
                    }
                }
            }
            if snap.google_clean.is_none() && rec.google_clean.is_some() {
                snap.google_clean = rec.google_clean;
            }
            if snap.keepalive_60s_ok.is_none() && rec.keepalive_60s_ok.is_some() {
                snap.keepalive_60s_ok = rec.keepalive_60s_ok;
            }
        }

        // Atomically populate all 4 IP purity fields from the single newest record carrying an
        // informative `ip_risk_level` (non-empty and not `"unknown"`) or explicit `ip_clean`,
        // falling back to `"unknown"` only when no informative record exists — preventing a
        // transient IP-purity API timeout (`"unknown"`) from whitewashing a historical `proxy_risk`.
        let is_informative_ip_rec = |rec: &ProbeResultRecord| -> bool {
            rec.ip_clean.is_some()
                || rec.ip_risk_level.as_deref().is_some_and(|s| {
                    let t = s.trim();
                    !t.is_empty() && !t.eq_ignore_ascii_case("unknown")
                })
        };
        let ip_source = latest_records
            .iter()
            .find(|(rec, _)| is_informative_ip_rec(rec))
            .or_else(|| {
                latest_records.iter().find(|(rec, _)| {
                    rec.ip_risk_level
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())
                        || rec.ip_clean.is_some()
                })
            });
        if let Some((ip_rec, _)) = ip_source {
            snap.ip_clean = ip_rec.ip_clean;
            snap.ip_risk_level = ip_rec
                .ip_risk_level
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            snap.ip_asn = ip_rec
                .ip_asn
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            snap.ip_risk_flags = ip_rec
                .ip_risk_flags
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
        }

        // `unlocked_sites`: `builtin_unlock_gemini` strictly owns `"gemini"` whenever present;
        // `builtin_google_cn` independently maintains `"gemini_aistudio"` and never overrides `"gemini"`.
        let dedicated_gemini = latest_records
            .iter()
            .find(|(rec, _)| rec.probe_id == "builtin_unlock_gemini");
        let gemini_owned_by_dedicated = if let Some((grec, _)) = dedicated_gemini {
            let val = grec.unlocked_map.get("gemini").copied().unwrap_or(grec.ok);
            snap.unlocked_sites.insert("gemini".to_string(), val);
            true
        } else {
            false
        };

        for (rec, _) in &latest_records {
            // Do not treat legacy pre-Stage26 Windsurf homepage HTTP-200 records
            // (`site=windsurf, status=200...` without `semantic_windsurf` or IP purity fields)
            // as verified Windsurf unlocks in `unlocked_sites` so policy hard gates align with UI.
            let is_legacy_windsurf_false_green = rec.probe_id == "builtin_unlock_windsurf"
                && rec.ip_risk_level.is_none()
                && rec.ip_clean.is_none()
                && rec
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.starts_with("site=windsurf,") && !d.contains("semantic_windsurf"));
            for (site, unlocked) in &rec.unlocked_map {
                if is_legacy_windsurf_false_green
                    && *unlocked
                    && (site == "windsurf" || site == "builtin_unlock_windsurf")
                {
                    continue;
                }
                if site == "gemini" {
                    if gemini_owned_by_dedicated {
                        continue;
                    }
                    if rec.probe_id == "builtin_google_cn" {
                        // When no dedicated `builtin_unlock_gemini` record exists yet, keep
                        // `gemini_aistudio` independent and only populate `"gemini"` if unset.
                        snap.unlocked_sites.entry(site.clone()).or_insert(*unlocked);
                        continue;
                    }
                }
                snap.unlocked_sites.entry(site.clone()).or_insert(*unlocked);
            }
        }

        // Top-level latency / jitter / loss & `ok`: strictly from `ProbeKind::Latency`.
        let latency_recs: Vec<&ProbeResultRecord> = latest_records
            .iter()
            .filter_map(|(rec, kind)| matches!(kind, Some(ProbeKind::Latency)).then_some(*rec))
            .collect();

        let chosen_latency = primary_id
            .and_then(|pid| latency_recs.iter().copied().find(|r| r.probe_id == pid))
            .or_else(|| {
                latency_recs
                    .iter()
                    .copied()
                    .find(|r| r.probe_id == "builtin_latency")
            })
            .or_else(|| latency_recs.first().copied());

        if let Some(lrec) = chosen_latency {
            snap.ok = lrec.ok;
            if lrec.ok {
                snap.latency_ms = lrec.latency_ms.filter(|v| v.is_finite() && *v > 0.0);
            } else {
                snap.latency_ms = None;
            }
            snap.jitter_ms = lrec.jitter_ms.filter(|v| v.is_finite() && *v >= 0.0);
            snap.loss_pct = lrec.loss_pct.filter(|v| v.is_finite() && *v >= 0.0);
        } else {
            snap.ok = any_ok;
        }

        // Top-level `up_mbps`: strictly `ok == true` positive values from Upload / ExternalCmd.
        let pick_up = |rec: &ProbeResultRecord, kind: &Option<ProbeKind>| -> Option<f64> {
            if !rec.ok {
                return None;
            }
            if !matches!(kind, Some(ProbeKind::Upload | ProbeKind::ExternalCmd)) {
                return None;
            }
            rec.up_mbps.filter(|v| v.is_finite() && *v > 0.0)
        };
        snap.up_mbps = primary_id
            .and_then(|pid| {
                latest_records
                    .iter()
                    .find(|(rec, _)| rec.probe_id == pid)
                    .and_then(|(rec, kind)| pick_up(rec, kind))
            })
            .or_else(|| {
                latest_records
                    .iter()
                    .find_map(|(rec, kind)| {
                        matches!(kind, Some(ProbeKind::Upload))
                            .then(|| pick_up(rec, kind))
                            .flatten()
                    })
            })
            .or_else(|| {
                latest_records
                    .iter()
                    .find_map(|(rec, kind)| {
                        matches!(kind, Some(ProbeKind::ExternalCmd))
                            .then(|| pick_up(rec, kind))
                            .flatten()
                    })
            });

        // Top-level `down_mbps`: strictly `ok == true` positive values from Download / ExternalCmd.
        let pick_down = |rec: &ProbeResultRecord, kind: &Option<ProbeKind>| -> Option<f64> {
            if !rec.ok {
                return None;
            }
            if !matches!(kind, Some(ProbeKind::Download | ProbeKind::ExternalCmd)) {
                return None;
            }
            rec.down_mbps.filter(|v| v.is_finite() && *v > 0.0)
        };
        snap.down_mbps = primary_id
            .and_then(|pid| {
                latest_records
                    .iter()
                    .find(|(rec, _)| rec.probe_id == pid)
                    .and_then(|(rec, kind)| pick_down(rec, kind))
            })
            .or_else(|| {
                latest_records
                    .iter()
                    .find_map(|(rec, kind)| {
                        matches!(kind, Some(ProbeKind::Download))
                            .then(|| pick_down(rec, kind))
                            .flatten()
                    })
            })
            .or_else(|| {
                latest_records
                    .iter()
                    .find_map(|(rec, kind)| {
                        matches!(kind, Some(ProbeKind::ExternalCmd))
                            .then(|| pick_down(rec, kind))
                            .flatten()
                    })
            });

        if let (Some(cf), Some(yt)) = (&snap.cf_loc, &snap.yt_gl) {
            snap.google_risk_mismatch = !cf.eq_ignore_ascii_case(yt);
        }

        snap
    }

    pub fn probe_up(&self, probe_id: &str) -> Option<f64> {
        self.per_probe_up_mbps.get(probe_id).copied()
    }

    pub fn probe_down(&self, probe_id: &str) -> Option<f64> {
        self.per_probe_down_mbps.get(probe_id).copied()
    }

    pub fn probe_ping(&self, probe_id: &str) -> Option<f64> {
        self.per_probe_ping_ms.get(probe_id).copied()
    }

    pub fn probe_ok(&self, probe_id: &str) -> Option<bool> {
        self.per_probe_ok.get(probe_id).copied()
    }
}

/// Multi-dimensional filter criteria for querying nodes across subscriptions.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct NodeFilter {
    /// Filter by one or more subscription IDs.
    pub sub_ids: Option<Vec<String>>,
    /// Filter by region codes (case-insensitive, e.g. `["JP", "SG"]`).
    pub region_codes: Option<Vec<String>>,
    /// Inclusive upper bound on billing multiplier (e.g. `Some(1.0)` for `<= 1x`).
    pub max_multiplier: Option<f64>,
    /// Inclusive lower bound on billing multiplier (e.g. `Some(3.0)` for `3x+`).
    pub min_multiplier: Option<f64>,
    /// Filter by proxy protocol names (case-insensitive, e.g. `["vless", "trojan"]`).
    pub protocols: Option<Vec<String>>,
    /// Filter by native 443 port flag.
    pub is_443_native: Option<bool>,
    /// Require latest Google cleanliness check to be `true`.
    pub google_clean_only: bool,
    /// Require latest 60s keep-alive check to be `true`.
    pub keepalive_60s_ok_only: bool,
    /// Require a specific unlocked site key to be `true` in latest probe results.
    pub unlocked_site: Option<String>,
    /// Filter by enabled status (`None` returns both enabled and disabled nodes).
    pub enabled_only: Option<bool>,
    /// Case-insensitive substring match across node name, server, and tags.
    pub keyword: Option<String>,
    /// Require node tags to contain all specified tags (case-insensitive).
    pub tags: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_routing_domains_and_builtin_probes_cover_required_entries() {
        assert!(!DEFAULT_AI_ROUTING_DOMAINS.contains(&"play.googleapis.com"));
        for required in [
            "openai.com",
            "chatgpt.com",
            "anthropic.com",
            "claude.ai",
            "claude.com",
            "antigravity.google",
            "antigravity.google.com",
            "cloudcode-pa.googleapis.com",
            "generativelanguage.googleapis.com",
            "windsurf.com",
            "codeium.com",
            "codeiumdata.com",
            "devin.ai",
            "cognition.ai",
            "exafunction.com",
            "cursor.com",
            "githubcopilot.com",
        ] {
            assert!(
                DEFAULT_AI_ROUTING_DOMAINS.contains(&required),
                "missing required AI routing domain `{required}`"
            );
        }
        assert_eq!(
            DEFAULT_WSF_ROUTING_DOMAINS,
            &[
                "codeium.com",
                "codeiumdata.com",
                "windsurf.com",
                "devin.ai",
                "cognition.ai",
                "exafunction.com",
            ]
        );
        for d in DEFAULT_WSF_ROUTING_DOMAINS {
            assert!(
                DEFAULT_AI_ROUTING_DOMAINS.contains(d),
                "DEFAULT_AI_ROUTING_DOMAINS missing WSF domain `{d}`"
            );
        }

        let builtins = ProbeDefinition::builtin_defaults();
        assert_eq!(builtins.len(), 9);
        let windsurf = builtins
            .iter()
            .find(|p| p.id == "builtin_unlock_windsurf")
            .expect("missing builtin_unlock_windsurf");
        assert_eq!(windsurf.name, "Windsurf / Devin AI 纯净解锁");
        assert_eq!(windsurf.kind, ProbeKind::UnlockRegex);
        assert_eq!(
            windsurf.target_url,
            "https://server.codeium.com/exa.api_server_pb.ApiServerService/GetChatMessage"
        );
        assert_eq!(windsurf.method, "POST");
        assert_eq!(windsurf.expected_status, None);
        assert_eq!(windsurf.body_regex, None);
        assert_eq!(windsurf.timeout_ms, 9000);
        assert!(windsurf.builtin);
        let claude = builtins
            .iter()
            .find(|p| p.id == "builtin_unlock_claude")
            .expect("missing builtin_unlock_claude");
        assert_eq!(claude.kind, ProbeKind::UnlockRegex);
        assert_eq!(claude.method, "POST");
        assert_eq!(claude.expected_status, None);
        assert_eq!(claude.timeout_ms, 8000);
        assert!(claude.builtin);

        let chatgpt = builtins
            .iter()
            .find(|p| p.id == "builtin_unlock_chatgpt")
            .expect("missing builtin_unlock_chatgpt");
        assert_eq!(chatgpt.kind, ProbeKind::UnlockRegex);
        assert_eq!(chatgpt.method, "GET");
        assert_eq!(chatgpt.expected_status, None);

        let gemini = builtins
            .iter()
            .find(|p| p.id == "builtin_unlock_gemini")
            .expect("missing builtin_unlock_gemini");
        assert_eq!(gemini.kind, ProbeKind::UnlockRegex);
        assert_eq!(gemini.method, "GET");
        assert_eq!(gemini.expected_status, None);
    }

    fn demo_node(id: &str, name: &str, region: &str, mult: f64, server: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: "sub-1".to_string(),
            name: name.to_string(),
            protocol: "trojan".to_string(),
            server: server.to_string(),
            port: 8443,
            region_code: region.to_string(),
            multiplier: mult,
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn pick_smart_default_node_skips_info_and_andorra_3x_prefers_mainstream_low_mult_and_healthy() {
        let mut disabled_tw = demo_node("n-tw-off", "TW 台湾 00", "TW", 1.0, "tw0.example.test");
        disabled_tw.enabled = false;

        let nodes = vec![
            demo_node("n-info-1", "剩余流量：180 GB", "UNK", 1.0, "info.example.test"),
            demo_node("n-info-2", "Expire: 2027-01-01", "TW", 1.0, "info2.example.test"),
            demo_node("n-info-3", "Official Website Info", "HK", 1.0, "info3.example.test"),
            demo_node("n-ad-3x", "AD 安道尔 | 3x AD", "AD", 3.0, "ad.example.test"),
            demo_node("n-tw-3x", "TW 台湾专线 3x", "TW", 3.0, "tw3x.example.test"),
            demo_node("n-de-1x", "DE 德国 01", "DE", 1.0, "de.example.test"),
            demo_node("n-hk-1x", "HK 香港 02", "HK", 1.0, "hk2.example.test"),
            demo_node("n-jp-1x", "JP 日本 01", "JP", 1.0, "jp1.example.test"),
            disabled_tw,
        ];

        // 1. Without probe snapshots: skips disabled, info rows, AD 3x, and TW 3x -> picks HK 1x (HK before JP).
        assert_eq!(
            pick_smart_default_node_id(&nodes, None).as_deref(),
            Some("n-hk-1x")
        );

        // 2. With probe snapshots: healthy JP 1x beats untested HK 1x!
        let mut snaps = HashMap::new();
        snaps.insert(
            "n-jp-1x".to_string(),
            ProbeSnapshot {
                node_id: "n-jp-1x".to_string(),
                ok: true,
                latency_ms: Some(42.0),
                ..Default::default()
            },
        );
        assert_eq!(
            pick_smart_default_node_id(&nodes, Some(&snaps)).as_deref(),
            Some("n-jp-1x")
        );

        // 3. When JP 1x failed (`ok == false`) and HK 1x is untested, never pick failed JP 1x.
        snaps.insert(
            "n-jp-1x".to_string(),
            ProbeSnapshot {
                node_id: "n-jp-1x".to_string(),
                ok: false,
                ..Default::default()
            },
        );
        assert_eq!(
            pick_smart_default_node_id(&nodes, Some(&snaps)).as_deref(),
            Some("n-hk-1x")
        );

        // 4. Only info / disabled nodes -> returns None safely.
        let only_info = vec![
            demo_node("i1", "官网公告维护通知", "UNK", 1.0, "x.test"),
            demo_node("i2", "Traffic Reset 1st", "TW", 1.0, "y.test"),
        ];
        assert_eq!(pick_smart_default_node_id(&only_info, None), None);
    }

    #[test]
    fn is_ipv6_only_node_classifies_strictly_without_false_positive_on_dual_stack() {
        // 1. Literal IPv6 address (with or without brackets) -> true
        assert!(is_ipv6_only_node(&demo_node(
            "v6-lit",
            "JP-01",
            "JP",
            1.0,
            "2001:db8::42"
        )));
        assert!(is_ipv6_only_node(&demo_node(
            "v6-bracket",
            "JP-02",
            "JP",
            1.0,
            "[2001:db8::43]"
        )));

        // 2. raw_config["ip-version"] == "ipv6" -> true; "dual" / "ipv4-prefer" -> false
        let mut raw_v6 = demo_node("v6-cfg", "SG-01", "SG", 1.0, "sg01.example.test");
        raw_v6.raw_config = serde_json::json!({"ip-version": "ipv6"});
        assert!(is_ipv6_only_node(&raw_v6));

        let mut raw_dual = demo_node("v6-dual-cfg", "HK-01-IPv6", "HK", 1.0, "hk01.example.test");
        raw_dual.raw_config = serde_json::json!({"ip-version": "dual"});
        assert!(!is_ipv6_only_node(&raw_dual));

        // 3. Dedicated v6 hostname labels -> true; dual/v4 labels -> false
        assert!(is_ipv6_only_node(&demo_node(
            "v6-host-1",
            "JP-01",
            "JP",
            1.0,
            "ipv6.jp.example.test"
        )));
        assert!(is_ipv6_only_node(&demo_node(
            "v6-host-2",
            "JP-02",
            "JP",
            1.0,
            "v6.jp.example.test"
        )));
        assert!(is_ipv6_only_node(&demo_node(
            "v6-host-3",
            "JP-03",
            "JP",
            1.0,
            "tokyo-ipv6.example.test"
        )));
        assert!(is_ipv6_only_node(&demo_node(
            "v6-host-4",
            "JP-04",
            "JP",
            1.0,
            "tokyo-v6.example.test"
        )));
        assert!(!is_ipv6_only_node(&demo_node(
            "dual-host-1",
            "HK-01-IPv6",
            "HK",
            1.0,
            "dual-ipv6.example.test"
        )));
        assert!(!is_ipv6_only_node(&demo_node(
            "dual-host-2",
            "HK-02-IPv6",
            "HK",
            1.0,
            "v4-v6.example.test"
        )));

        // 4. Exclusive name markers -> true; dual-stack label like `HK-01-IPv6` -> false!
        assert!(is_ipv6_only_node(&demo_node(
            "v6-name-1",
            "JP-01 IPv6-Only",
            "JP",
            1.0,
            "jp01.example.test"
        )));
        assert!(is_ipv6_only_node(&demo_node(
            "v6-name-2",
            "香港 纯IPv6 01",
            "HK",
            1.0,
            "hk01.example.test"
        )));
        assert!(is_ipv6_only_node(&demo_node(
            "v6-name-3",
            "台湾 仅IPv6 节点",
            "TW",
            1.0,
            "tw01.example.test"
        )));
        assert!(is_ipv6_only_node(&demo_node(
            "v6-name-4",
            "US v6-only 01",
            "US",
            1.0,
            "us01.example.test"
        )));
        assert!(!is_ipv6_only_node(&demo_node(
            "dual-name-1",
            "HK-01-IPv6",
            "HK",
            1.0,
            "hk01.example.test"
        )));
        assert!(!is_ipv6_only_node(&demo_node(
            "dual-name-2",
            "日本 IPv6 双栈 01",
            "JP",
            1.0,
            "jp01.example.test"
        )));
    }

    #[test]
    fn probe_snapshot_from_results_with_kinds_isolates_latency_speeds_gemini_and_rfc3339_order() {
        let mut kinds = HashMap::new();
        for def in ProbeDefinition::builtin_defaults() {
            kinds.insert(def.id, def.kind);
        }
        kinds.insert("custom_ext".to_string(), ProbeKind::ExternalCmd);
        kinds.insert("custom_unlock".to_string(), ProbeKind::UnlockRegex);

        // Simulate SQLite DESC order where Windsurf (1423ms), Upload (3500ms), Download (2800ms),
        // Keepalive (1900ms), ExternalCmd (2200ms) finished AFTER builtin_latency (38.5ms).
        let mut windsurf_map = HashMap::new();
        windsurf_map.insert("windsurf".to_string(), true);

        let mut gemini_map = HashMap::new();
        gemini_map.insert("gemini".to_string(), false);

        let mut google_cn_map = HashMap::new();
        google_cn_map.insert("google_clean".to_string(), true);
        google_cn_map.insert("gemini_aistudio".to_string(), true);
        google_cn_map.insert("gemini".to_string(), true);

        let mut custom_unlock_map = HashMap::new();
        custom_unlock_map.insert("custom_site".to_string(), true);

        let results = vec![
            // Newest: Upload failed with leaked stage1 speed (must NOT populate top-level or per-probe speed)
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "builtin_upload".into(),
                tested_at: "2026-11-27T13:00:10.500Z".into(),
                ok: false,
                latency_ms: Some(3500.0),
                up_mbps: Some(0.14),
                ..Default::default()
            },
            // Download ok (2800ms transfer duration must NOT pollute top-level latency_ms)
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "builtin_download".into(),
                tested_at: "2026-11-27T21:00:09+08:00".into(), // 13:00:09Z
                ok: true,
                latency_ms: Some(2800.0),
                down_mbps: Some(185.5),
                ..Default::default()
            },
            // ExternalCmd ok (with positive upload speed fallback)
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "custom_ext".into(),
                tested_at: "2026-11-27T13:00:08Z".into(),
                ok: true,
                latency_ms: Some(2200.0),
                up_mbps: Some(42.0),
                ..Default::default()
            },
            // Keepalive newer = true
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "builtin_keepalive_60s".into(),
                tested_at: "2026-11-27T13:00:07Z".into(),
                ok: true,
                latency_ms: Some(1900.0),
                keepalive_60s_ok: Some(true),
                ..Default::default()
            },
            // Windsurf unlock (1423ms full page load must NEVER override 38.5ms hot latency!)
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "builtin_unlock_windsurf".into(),
                tested_at: "2026-11-27T13:00:06Z".into(),
                ok: true,
                latency_ms: Some(1423.0),
                unlocked_map: windsurf_map,
                ..Default::default()
            },
            // Google CN ran AFTER builtin_unlock_gemini with AI Studio = true, MUST NOT overwrite gemini=false!
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-27T13:00:05.9Z".into(),
                ok: true,
                latency_ms: Some(610.0),
                cf_loc: Some("JP".into()),
                yt_gl: Some("JP".into()),
                google_clean: Some(true),
                unlocked_map: google_cn_map,
                ..Default::default()
            },
            // Dedicated Gemini probe ran earlier and found API geo-blocked (gemini = false)
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "builtin_unlock_gemini".into(),
                tested_at: "2026-11-27T13:00:05.123456Z".into(),
                ok: false,
                latency_ms: Some(890.0),
                unlocked_map: gemini_map,
                ..Default::default()
            },
            // Custom unlock probe
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "custom_unlock".into(),
                tested_at: "2026-11-27T13:00:04Z".into(),
                ok: true,
                latency_ms: Some(777.0),
                unlocked_map: custom_unlock_map,
                ..Default::default()
            },
            // Standard L0 latency ran FIRST (earliest timestamp)
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-27T13:00:01Z".into(),
                ok: true,
                latency_ms: Some(38.5),
                jitter_ms: Some(2.1),
                loss_pct: Some(0.0),
                ..Default::default()
            },
            // Older stale google_cn record (must NEVER reverse-override newer clean JP values)
            ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "legacy_google_probe".into(),
                tested_at: "2026-11-26T00:00:00Z".into(),
                ok: false,
                cf_loc: Some("CN".into()),
                yt_gl: Some("HK".into()),
                google_clean: Some(false),
                keepalive_60s_ok: Some(false),
                ..Default::default()
            },
        ];

        let snap = ProbeSnapshot::from_results_with_kinds("n1", &results, None, &kinds);
        assert!(snap.ok);
        assert_eq!(snap.latency_ms, Some(38.5));
        assert_eq!(snap.jitter_ms, Some(2.1));
        assert_eq!(snap.loss_pct, Some(0.0));
        // Failed builtin_upload (0.14) ignored; ExternalCmd (42.0) provides valid ok up_mbps
        assert_eq!(snap.up_mbps, Some(42.0));
        assert_eq!(snap.probe_up("builtin_upload"), None);
        // Failed probe durations must NEVER pollute `per_probe_ping_ms` / `probe_ping(...)`.
        assert_eq!(snap.probe_ping("builtin_upload"), None);
        assert_eq!(snap.probe_ping("builtin_unlock_gemini"), None);
        assert_eq!(snap.probe_ping("builtin_latency"), Some(38.5));
        assert_eq!(snap.down_mbps, Some(185.5));
        assert_eq!(snap.cf_loc.as_deref(), Some("JP"));
        assert_eq!(snap.yt_gl.as_deref(), Some("JP"));
        assert_eq!(snap.google_clean, Some(true));
        assert!(!snap.google_risk_mismatch);
        assert_eq!(snap.keepalive_60s_ok, Some(true));
        // Dedicated builtin_unlock_gemini strictly owns "gemini"; google_cn independently keeps "gemini_aistudio"
        assert_eq!(snap.unlocked_sites.get("gemini"), Some(&false));
        assert_eq!(snap.unlocked_sites.get("gemini_aistudio"), Some(&true));
        assert_eq!(snap.unlocked_sites.get("windsurf"), Some(&true));
        assert_eq!(snap.tested_at, "2026-11-27T13:00:10.500Z");
        assert_eq!(
            snap.per_probe_tested_at.get("builtin_latency").map(String::as_str),
            Some("2026-11-27T13:00:01Z")
        );
        assert_eq!(
            snap.per_probe_tested_at.get("builtin_download").map(String::as_str),
            Some("2026-11-27T21:00:09+08:00")
        );

        // When Latency fails, snap.ok MUST be false and latency_ms MUST be None even if Unlock succeeded!
        let failed_lat_results = vec![
            ProbeResultRecord {
                node_id: "n2".into(),
                probe_id: "builtin_unlock_windsurf".into(),
                tested_at: "2026-11-27T13:01:00Z".into(),
                ok: true,
                latency_ms: Some(1200.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n2".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-27T13:02:00Z".into(),
                ok: false,
                latency_ms: None,
                loss_pct: Some(100.0),
                ..Default::default()
            },
        ];
        let snap_fail = ProbeSnapshot::from_results_with_kinds("n2", &failed_lat_results, None, &kinds);
        assert!(!snap_fail.ok);
        assert_eq!(snap_fail.latency_ms, None);
        assert_eq!(snap_fail.loss_pct, Some(100.0));
        assert_eq!(snap_fail.probe_ping("builtin_latency"), None);

        // Non-positive latency (0.0ms) or failed probe with elapsed latency must not enter per_probe_ping_ms.
        let edge_results = vec![
            ProbeResultRecord {
                node_id: "n3".into(),
                probe_id: "custom_lat_fail".into(),
                tested_at: "2026-11-27T13:03:00Z".into(),
                ok: false,
                latency_ms: Some(4500.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n3".into(),
                probe_id: "custom_lat_zero".into(),
                tested_at: "2026-11-27T13:03:01Z".into(),
                ok: true,
                latency_ms: Some(0.0),
                ..Default::default()
            },
        ];
        let snap_edge = ProbeSnapshot::from_results_with_kinds("n3", &edge_results, None, &kinds);
        assert_eq!(snap_edge.probe_ping("custom_lat_fail"), None);
        assert_eq!(snap_edge.probe_ping("custom_lat_zero"), None);
    }

    #[test]
    fn probe_snapshot_ip_purity_fields_are_taken_atomically_from_single_newest_record() {
        let mut kinds = HashMap::new();
        for def in ProbeDefinition::builtin_defaults() {
            kinds.insert(def.id, def.kind);
        }

        // Newer latency probe carries NO IP purity metadata; newer windsurf probe is `clean`
        // with `ip_risk_flags: None`; older custom probe had `proxy_risk` with flags & ASN.
        // The snapshot MUST atomically take all 4 fields from the single newest IP-carrying record
        // (windsurf) and MUST NEVER leak stale `ip_risk_flags` from the older record.
        let results = vec![
            ProbeResultRecord {
                node_id: "n-ip".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-28T06:02:00Z".into(),
                ok: true,
                latency_ms: Some(32.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-ip".into(),
                probe_id: "builtin_unlock_windsurf".into(),
                tested_at: "2026-11-28T06:01:00Z".into(),
                ok: true,
                ip_clean: Some(true),
                ip_risk_level: Some("clean".into()),
                ip_asn: Some("AS3462 HiNet".into()),
                ip_risk_flags: None,
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-ip".into(),
                probe_id: "legacy_ip_probe".into(),
                tested_at: "2026-11-28T05:00:00Z".into(),
                ok: false,
                ip_clean: Some(false),
                ip_risk_level: Some("proxy_risk".into()),
                ip_asn: Some("AS38136 Akari Networks".into()),
                ip_risk_flags: Some("proxy,datacenter".into()),
                ..Default::default()
            },
        ];

        let snap = ProbeSnapshot::from_results_with_kinds("n-ip", &results, None, &kinds);
        assert_eq!(snap.ip_clean, Some(true));
        assert_eq!(snap.ip_risk_level.as_deref(), Some("clean"));
        assert_eq!(snap.ip_asn.as_deref(), Some("AS3462 HiNet"));
        assert_eq!(snap.ip_risk_flags, None);
    }

    #[test]
    fn node_summary_helpers_and_ipv6_only_node_fields_match_proxy_node_semantics() {
        assert!(is_ipv6_only_node_fields("2001:db8::1", None));
        assert!(is_ipv6_only_node_fields("[2001:db8::2]", None));
        assert!(is_ipv6_only_node_fields("edge.example.test", Some("ipv6")));
        assert!(is_ipv6_only_node_fields("edge.example.test", Some("IPv6-Only")));
        assert!(!is_ipv6_only_node_fields("edge.example.test", Some("dual")));
        assert!(is_ipv6_only_node_fields("ipv6.tokyo.example.test", None));
        assert!(!is_ipv6_only_node_fields("dual-ipv6.tokyo.example.test", None));
        assert!(!is_ipv6_only_node_fields("198.51.100.10", None));

        let summary_v6_name = NodeSummary {
            id: "n-v6".to_string(),
            sub_id: "sub-1".to_string(),
            name: "香港 纯IPv6 01".to_string(),
            region_code: "HK".to_string(),
            enabled: true,
            protocol: "trojan".to_string(),
            server: "198.51.100.20".to_string(),
            port: 8443,
            multiplier: 1.0,
            is_443_native: false,
            entry_is_cn: None,
            entry_direct_verified: false,
            preaccel_eligible: true,
            preaccel_override: None,
            affinity_relay_ids: Vec::new(),
            chain_dialer: None,
            legacy_dialer_proxy: None,
            raw_ip_version: None,
        };
        assert!(summary_v6_name.is_ipv6_only());
        assert!(!summary_v6_name.is_info_node());
        assert!(summary_v6_name.should_apply_preaccel(true));

        let summary_hy2 = NodeSummary {
            protocol: "hysteria2".to_string(),
            name: "剩余流量：120 GB".to_string(),
            ..summary_v6_name.clone()
        };
        assert!(summary_hy2.is_udp_only_transport());
        assert!(!summary_hy2.should_apply_preaccel(false));
        assert!(summary_hy2.is_info_node());

        let summary_forced = NodeSummary {
            is_443_native: true,
            preaccel_override: Some(true),
            ..summary_hy2
        };
        assert!(summary_forced.should_apply_preaccel(true));

        // Non-443 GeoIP domestic entry (entry_is_cn = 1, entry_direct_verified = false) MUST
        // remain pre-accelerated to bypass ISP non-443 throttling; only probe-verified direct
        // fallback (entry_direct_verified = true, SQLite entry_is_cn = 2) skips pre-acceleration.
        let geo_only_cn_non443 = NodeSummary {
            port: 47203,
            is_443_native: false,
            entry_is_cn: Some(true),
            entry_direct_verified: false,
            preaccel_override: None,
            ..summary_v6_name.clone()
        };
        assert!(geo_only_cn_non443.should_apply_preaccel(true));
        assert!(geo_only_cn_non443.should_apply_preaccel(false));

        let direct_verified_non443 = NodeSummary {
            entry_direct_verified: true,
            ..geo_only_cn_non443.clone()
        };
        assert!(!direct_verified_non443.should_apply_preaccel(true));
        assert!(!direct_verified_non443.should_apply_preaccel(false));

        // Native 443 GeoIP domestic entry still skips under skip_443_native = true.
        let geo_cn_443 = NodeSummary {
            port: 443,
            is_443_native: true,
            entry_is_cn: Some(true),
            entry_direct_verified: false,
            preaccel_override: None,
            ..summary_v6_name
        };
        assert!(!geo_cn_443.should_apply_preaccel(true));
        assert!(geo_cn_443.should_apply_preaccel(false));
    }

    #[test]
    fn chain_dialer_roundtrip_preaccel_skip_and_cycle_validation() {
        let n_target = ChainDialerTarget::Node {
            node_id: "hk-1".to_string(),
        };
        assert_eq!(n_target.to_db_str(), "node:hk-1");
        assert_eq!(ChainDialerTarget::from_db_str("node:hk-1"), Some(n_target.clone()));

        let g_target = ChainDialerTarget::Group {
            group_id: "grp-hk".to_string(),
        };
        assert_eq!(g_target.to_db_str(), "group:grp-hk");
        assert_eq!(ChainDialerTarget::from_db_str("group:grp-hk"), Some(g_target.clone()));
        assert_eq!(ChainDialerTarget::from_db_str("node:   "), None);
        assert_eq!(ChainDialerTarget::from_db_str("unknown:1"), None);

        // Chained landing node must NEVER apply direct domestic pre-acceleration even with override=Some(true).
        let hk = ProxyNode {
            id: "hk-1".to_string(),
            name: "香港前置".to_string(),
            protocol: "vless".to_string(),
            server: "hk.example.test".to_string(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let tw = ProxyNode {
            id: "tw-1".to_string(),
            name: "台湾家宽".to_string(),
            protocol: "ss".to_string(),
            server: "tw.example.test".to_string(),
            port: 8388,
            enabled: true,
            preaccel_override: Some(true),
            chain_dialer: Some(n_target.clone()),
            ..Default::default()
        };
        assert!(!tw.should_apply_preaccel(false));
        assert!(!tw.should_apply_preaccel(true));

        let tw_summary = NodeSummary {
            id: "tw-1".to_string(),
            preaccel_override: Some(true),
            chain_dialer: Some(n_target.clone()),
            ..Default::default()
        };
        assert!(!tw_summary.should_apply_preaccel(false));

        let relay_group = MultiGroup {
            id: "grp-hk".to_string(),
            name: "香港前置组".to_string(),
            member_node_ids: vec!["hk-1".to_string()],
            active_node_id: Some("hk-1".to_string()),
            ..Default::default()
        };
        let empty_cond_group = MultiGroup {
            id: "grp-empty".to_string(),
            name: "空动态组".to_string(),
            mode: crate::models::group::MultiGroupMode::ConditionalPool,
            ..Default::default()
        };

        // Valid single-node and static-group chain bindings pass.
        let nodes = vec![hk.clone(), tw.clone()];
        let groups = vec![relay_group.clone(), empty_cond_group.clone()];
        assert!(validate_chain_dialer_bindings(&nodes, &groups, &["tw-1".to_string()], Some(&n_target)).is_ok());
        assert!(validate_chain_dialer_bindings(&nodes, &groups, &["tw-1".to_string()], Some(&g_target)).is_ok());

        // Reject self-cycle, 2-node cycle, empty/dynamic relay group, and group reverse-cycle.
        assert!(validate_chain_dialer_bindings(&nodes, &groups, &["hk-1".to_string()], Some(&n_target)).is_err());
        assert!(
            validate_chain_dialer_bindings(
                &nodes,
                &groups,
                &["hk-1".to_string()],
                Some(&ChainDialerTarget::Node {
                    node_id: "tw-1".to_string()
                })
            )
            .is_err()
        );
        assert!(
            validate_chain_dialer_bindings(
                &nodes,
                &groups,
                &["tw-1".to_string()],
                Some(&ChainDialerTarget::Group {
                    group_id: "grp-empty".to_string()
                })
            )
            .is_err()
        );

        let tw_bound_to_group = ProxyNode {
            chain_dialer: Some(g_target.clone()),
            ..tw.clone()
        };
        let mut cyclic_group = relay_group.clone();
        cyclic_group.member_node_ids.push("tw-1".to_string());
        assert!(validate_group_chain_safety(&[hk.clone(), tw_bound_to_group], &groups, &cyclic_group).is_err());

        // Reject >2 explicit chain hops (n3 -> n2 -> tw -> hk).
        let n2 = ProxyNode {
            id: "n2".to_string(),
            name: "中继2".to_string(),
            chain_dialer: Some(ChainDialerTarget::Node {
                node_id: "tw-1".to_string(),
            }),
            ..Default::default()
        };
        let n3 = ProxyNode {
            id: "n3".to_string(),
            name: "落地3".to_string(),
            ..Default::default()
        };
        assert!(
            validate_chain_dialer_bindings(
                &[hk, tw, n2, n3],
                &groups,
                &["n3".to_string()],
                Some(&ChainDialerTarget::Node {
                    node_id: "n2".to_string()
                })
            )
            .is_err()
        );
    }

    #[test]
    fn chain_graph_detects_fallback_pool_cycles_without_counting_fallback_as_chain_hops() {
        let f1 = ProxyNode {
            id: "f1".to_string(),
            name: "前置F1".to_string(),
            enabled: true,
            ..Default::default()
        };
        let f2 = ProxyNode {
            id: "f2".to_string(),
            name: "兜底F2".to_string(),
            enabled: true,
            ..Default::default()
        };
        let f3 = ProxyNode {
            id: "f3".to_string(),
            name: "独立前置F3".to_string(),
            enabled: true,
            ..Default::default()
        };
        let n1_cyclic = ProxyNode {
            id: "n1".to_string(),
            name: "落地N1".to_string(),
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Group {
                group_id: "g1".to_string(),
            }),
            ..Default::default()
        };
        let g1_cyclic = MultiGroup {
            id: "g1".to_string(),
            name: "前置组G1".to_string(),
            member_node_ids: vec!["f1".to_string()],
            fallback_pool_id: Some("g2".to_string()),
            ..Default::default()
        };
        let g2_cyclic = MultiGroup {
            id: "g2".to_string(),
            name: "兜底组G2".to_string(),
            member_node_ids: vec!["n1".to_string()],
            ..Default::default()
        };

        // Case 1: N1 -chain-> G1 -fallback-> G2 -member-> N1 must be rejected by validate_full_chain_graph,
        // validate_chain_dialer_bindings, and validate_group_chain_safety (editing either G1 or G2).
        let cyclic_nodes = vec![f1.clone(), n1_cyclic.clone()];
        let cyclic_groups = vec![g1_cyclic.clone(), g2_cyclic.clone()];
        let empty_overrides = HashMap::new();
        let err = validate_full_chain_graph(&cyclic_nodes, &cyclic_groups, &empty_overrides, None)
            .expect_err("N1 -> G1 -fallback-> G2 -> N1 must be rejected");
        assert!(err.contains("循环"), "unexpected error: {err}");

        let n1_unbound = ProxyNode {
            chain_dialer: None,
            ..n1_cyclic.clone()
        };
        assert!(
            validate_chain_dialer_bindings(
                &[f1.clone(), n1_unbound],
                &cyclic_groups,
                &["n1".to_string()],
                Some(&ChainDialerTarget::Group {
                    group_id: "g1".to_string()
                }),
            )
            .is_err()
        );
        let g2_clean_before = MultiGroup {
            member_node_ids: vec!["f2".to_string()],
            ..g2_cyclic.clone()
        };
        assert!(
            validate_group_chain_safety(
                &[f1.clone(), f2.clone(), n1_cyclic.clone()],
                &[g1_cyclic.clone(), g2_clean_before],
                &g2_cyclic,
            )
            .is_err(),
            "adding N1 into fallback pool G2 must be rejected as a cross-layer cycle"
        );

        // Case 2: Valid 2-hop chain (N2 -> N1 -> G1) whose upstream relay group G1 has an acyclic
        // fallback_pool_id (G1 -fallback-> G2) must remain allowed without counting fallback as an extra hop.
        let n2_two_hop = ProxyNode {
            id: "n2".to_string(),
            name: "二跳落地N2".to_string(),
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Node {
                node_id: "n1".to_string(),
            }),
            ..Default::default()
        };
        let unrelated_chained_in_g2 = ProxyNode {
            id: "l-other".to_string(),
            name: "无关链式节点".to_string(),
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Node {
                node_id: "f3".to_string(),
            }),
            ..Default::default()
        };
        let g2_acyclic = MultiGroup {
            id: "g2".to_string(),
            name: "兜底组G2".to_string(),
            member_node_ids: vec!["f2".to_string(), "l-other".to_string()],
            ..Default::default()
        };
        let valid_nodes = vec![f1, f2, f3, n1_cyclic, n2_two_hop, unrelated_chained_in_g2];
        let valid_groups = vec![g1_cyclic.clone(), g2_acyclic];
        assert!(
            validate_full_chain_graph(&valid_nodes, &valid_groups, &empty_overrides, None).is_ok(),
            "valid 2-hop chain with acyclic fallback_pool_id must pass"
        );
        assert!(
            validate_chain_dialer_bindings(
                &valid_nodes,
                &valid_groups,
                &["n2".to_string()],
                Some(&ChainDialerTarget::Node {
                    node_id: "n1".to_string()
                }),
            )
            .is_ok()
        );
        assert!(validate_group_chain_safety(&valid_nodes, &valid_groups, &g1_cyclic).is_ok());
    }

    #[test]
    fn validate_chain_graph_rejects_dynamic_pool_active_node_fallback_cycle() {
        let relay = ProxyNode {
            id: "relay-1".to_string(),
            name: "前置节点".to_string(),
            enabled: true,
            ..Default::default()
        };
        let landing_unbound = ProxyNode {
            id: "landing-1".to_string(),
            name: "落地节点".to_string(),
            enabled: true,
            ..Default::default()
        };
        let landing_bound = ProxyNode {
            chain_dialer: Some(ChainDialerTarget::Group {
                group_id: "front-pool".to_string(),
            }),
            ..landing_unbound.clone()
        };
        let front_pool = MultiGroup {
            id: "front-pool".to_string(),
            name: "前置中继组".to_string(),
            member_node_ids: vec!["relay-1".to_string()],
            fallback_pool_id: Some("dyn-pool".to_string()),
            ..Default::default()
        };
        let dyn_pool_with_active = MultiGroup {
            id: "dyn-pool".to_string(),
            name: "动态条件池".to_string(),
            mode: crate::models::MultiGroupMode::ConditionalPool,
            member_node_ids: Vec::new(),
            active_node_id: Some("landing-1".to_string()),
            ..Default::default()
        };
        let dyn_pool_empty_active = MultiGroup {
            active_node_id: None,
            ..dyn_pool_with_active.clone()
        };

        // Binding landing-1 -> front-pool while fallback dynamic pool's active_node_id is landing-1
        // must be rejected as a cross-layer cycle.
        let err = validate_chain_dialer_bindings(
            &[relay.clone(), landing_unbound],
            &[front_pool.clone(), dyn_pool_with_active.clone()],
            &["landing-1".to_string()],
            Some(&ChainDialerTarget::Group {
                group_id: "front-pool".to_string(),
            }),
        )
        .expect_err("dynamic pool active_node_id fallback cycle must be rejected");
        assert!(err.contains("循环"), "unexpected error: {err}");

        // Switching dyn-pool's active_node_id to an already-bound landing-1 must also be rejected.
        let group_err = validate_group_chain_safety(
            &[relay, landing_bound],
            &[front_pool, dyn_pool_empty_active],
            &dyn_pool_with_active,
        )
        .expect_err("updating dynamic pool active_node_id into cycle must be rejected");
        assert!(group_err.contains("循环"), "unexpected error: {group_err}");
    }

    #[test]
    fn single_isolated_storm_rehabilitates_only_after_30m_and_fresh_healthy_probe() {
        let now = Utc::now();
        let storm_at_90m = (now - chrono::Duration::minutes(90)).to_rfc3339();
        let storm_at_15m = (now - chrono::Duration::minutes(15)).to_rfc3339();
        let probe_after_storm = (now - chrono::Duration::minutes(10)).to_rfc3339();
        let probe_before_storm = (now - chrono::Duration::minutes(120)).to_rfc3339();

        // Case 1: Single isolated storm 90m ago + fresh passing upload (>= 6 Mbps) strictly after storm -> Tier 0.
        let mut rehab = ProbeSnapshot {
            node_id: "hi-net".to_string(),
            ok: true,
            up_mbps: Some(36.2),
            down_mbps: Some(28.0),
            recent_instability_count: 1,
            recent_storm_count: 1,
            recent_6h_storm_count: 1,
            last_instability_at: Some(storm_at_90m.clone()),
            ..Default::default()
        };
        rehab.per_probe_ok.insert("builtin_upload".to_string(), true);
        rehab
            .per_probe_tested_at
            .insert("builtin_upload".to_string(), probe_after_storm.clone());
        assert_eq!(node_instability_tier_at(Some(&rehab), now), 0);

        // Case 2: Same single storm only 15m ago (< 30m observation window) -> stays Tier 1.
        let mut too_soon = rehab.clone();
        too_soon.last_instability_at = Some(storm_at_15m);
        assert_eq!(node_instability_tier_at(Some(&too_soon), now), 1);

        // Case 3: Probe timestamp predates the storm -> stays Tier 1.
        let mut stale_probe = rehab.clone();
        stale_probe
            .per_probe_tested_at
            .insert("builtin_upload".to_string(), probe_before_storm);
        assert_eq!(node_instability_tier_at(Some(&stale_probe), now), 1);

        // Case 4: Repeat offender (>= 2 events in 24h) NEVER rehabilitates even after fresh probe -> stays Tier 1.
        let mut repeat = rehab.clone();
        repeat.recent_instability_count = 2;
        assert_eq!(node_instability_tier_at(Some(&repeat), now), 1);

        // Case 5: Post-storm upload degraded (< 6 Mbps) -> stays Tier 1.
        let mut slow_up = rehab.clone();
        slow_up.up_mbps = Some(3.1);
        assert_eq!(node_instability_tier_at(Some(&slow_up), now), 1);

        // Case 6: Post-storm download failed -> stays Tier 1.
        let mut bad_dl = rehab.clone();
        bad_dl
            .per_probe_ok
            .insert("builtin_download".to_string(), false);
        assert_eq!(node_instability_tier_at(Some(&bad_dl), now), 1);

        // Case 7 (counterexample): Probe ran 1m after storm (inside 30m cooldown) -> MUST stay
        // Tier 1 even after 90m have elapsed without a post-cooldown re-probe.
        let probe_1m_after_storm = (now - chrono::Duration::minutes(89)).to_rfc3339();
        let mut early_probe = rehab.clone();
        early_probe
            .per_probe_tested_at
            .insert("builtin_upload".to_string(), probe_1m_after_storm);
        assert_eq!(node_instability_tier_at(Some(&early_probe), now), 1);

        // Case 8 (counterexample): `builtin_upload` ok=true with missing `up_mbps` -> MUST stay Tier 1.
        let mut missing_up = rehab.clone();
        missing_up.up_mbps = None;
        assert_eq!(node_instability_tier_at(Some(&missing_up), now), 1);

        // Case 9 (counterexample): Latency-only 204 probe MUST NOT rehabilitate a storm node.
        let mut lat_only = ProbeSnapshot {
            node_id: "lat-only".to_string(),
            ok: true,
            latency_ms: Some(95.0),
            recent_instability_count: 1,
            recent_storm_count: 1,
            recent_6h_storm_count: 1,
            last_instability_at: Some(storm_at_90m.clone()),
            ..Default::default()
        };
        lat_only
            .per_probe_ok
            .insert("builtin_latency".to_string(), true);
        lat_only
            .per_probe_tested_at
            .insert("builtin_latency".to_string(), probe_after_storm.clone());
        assert_eq!(node_instability_tier_at(Some(&lat_only), now), 1);

        // Case 10: Without upload probes, a post-cooldown passing download (>= 2 Mbps) or 60s
        // keepalive probe DOES rehabilitate back to Tier 0.
        let mut dl_rehab = lat_only.clone();
        dl_rehab.down_mbps = Some(18.5);
        dl_rehab
            .per_probe_ok
            .insert("builtin_download".to_string(), true);
        dl_rehab
            .per_probe_tested_at
            .insert("builtin_download".to_string(), probe_after_storm.clone());
        assert_eq!(node_instability_tier_at(Some(&dl_rehab), now), 0);

        let mut ka_rehab = lat_only;
        ka_rehab.keepalive_60s_ok = Some(true);
        ka_rehab
            .per_probe_ok
            .insert("builtin_keepalive_60s".to_string(), true);
        ka_rehab
            .per_probe_tested_at
            .insert("builtin_keepalive_60s".to_string(), probe_after_storm);
        assert_eq!(node_instability_tier_at(Some(&ka_rehab), now), 0);
    }

    #[test]
    fn probe_snapshot_unknown_ip_purity_never_whitewashes_historical_proxy_risk() {
        let mut kinds = HashMap::new();
        for def in ProbeDefinition::builtin_defaults() {
            kinds.insert(def.id, def.kind);
        }

        // Newer unlock record timed out IP purity API -> `ip_risk_level = Some("unknown")`, `ip_clean = None`.
        // Older record confirmed `proxy_risk` (`ip_clean = Some(false)`).
        // Snapshot MUST retain historical `proxy_risk` instead of whitewashing it to `unknown`!
        let results = vec![
            ProbeResultRecord {
                node_id: "n-risk".into(),
                probe_id: "builtin_unlock_chatgpt".into(),
                tested_at: "2026-12-14T12:10:00Z".into(),
                ok: true,
                ip_risk_level: Some("unknown".into()),
                ip_clean: None,
                ip_asn: None,
                ip_risk_flags: None,
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-risk".into(),
                probe_id: "builtin_unlock_gemini".into(),
                tested_at: "2026-12-14T12:00:00Z".into(),
                ok: false,
                ip_risk_level: Some("proxy_risk".into()),
                ip_clean: Some(false),
                ip_asn: Some("AS12345".into()),
                ip_risk_flags: Some("proxy,vpn".into()),
                ..Default::default()
            },
        ];
        let snap = ProbeSnapshot::from_results_with_kinds("n-risk", &results, None, &kinds);
        assert_eq!(snap.ip_risk_level.as_deref(), Some("proxy_risk"));
        assert_eq!(snap.ip_clean, Some(false));
        assert_eq!(snap.ip_asn.as_deref(), Some("AS12345"));
        assert_eq!(snap.ip_risk_flags.as_deref(), Some("proxy,vpn"));

        // When a genuinely informative newer record confirms `clean`, it DOES supersede the older record.
        let mut recovered = results.clone();
        recovered.insert(
            0,
            ProbeResultRecord {
                node_id: "n-risk".into(),
                probe_id: "builtin_unlock_gemini".into(),
                tested_at: "2026-12-14T12:20:00Z".into(),
                ok: true,
                ip_risk_level: Some("clean".into()),
                ip_clean: Some(true),
                ip_asn: Some("AS3462".into()),
                ip_risk_flags: Some("clean".into()),
                ..Default::default()
            },
        );
        let snap_clean = ProbeSnapshot::from_results_with_kinds("n-risk", &recovered, None, &kinds);
        assert_eq!(snap_clean.ip_risk_level.as_deref(), Some("clean"));
        assert_eq!(snap_clean.ip_clean, Some(true));
        assert_eq!(snap_clean.ip_asn.as_deref(), Some("AS3462"));
        assert_eq!(snap_clean.ip_risk_flags.as_deref(), Some("clean"));
    }

    #[test]
    fn probe_snapshot_sorry_captcha_unknown_google_clean_never_bypasses_strict_fast_path_or_whitewashes_dirty() {
        let sorry_unknown_detail = "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS64512";

        // Case 1: Historical `google_clean=Some(true)` + fresh Gemini `google_clean=NONE + sorry_captcha`:
        // - MUST NOT satisfy strict `is_gemini_web_sorry_captcha_only()` (prevents 0ms fast-pass bypass);
        // - MUST NOT flip `effective_unlocked_sites()["gemini"]` to true;
        // - MUST return `is_gemini_hard_restricted() == false` (treated as non-hard-blocked / pending recheck).
        let mut hist_clean = ProbeSnapshot {
            node_id: "n-hist-clean".into(),
            ok: true,
            google_clean: Some(true),
            yt_gl: Some("TW".into()),
            cf_loc: Some("TW".into()),
            ip_risk_level: Some("clean".into()),
            ..Default::default()
        };
        hist_clean.unlocked_sites.insert("gemini".into(), false);
        hist_clean.per_probe_detail.insert(
            "builtin_unlock_gemini".into(),
            sorry_unknown_detail.into(),
        );
        assert!(
            !hist_clean.is_gemini_web_sorry_captcha_only(),
            "historical google_clean=Some(true) MUST NOT endorse fresh google_clean=NONE sorry_captcha"
        );
        assert_eq!(hist_clean.effective_unlocked_sites().get("gemini"), Some(&false));
        assert!(
            !hist_clean.is_gemini_hard_restricted(),
            "google_clean=NONE sorry_captcha on non-dirty node must not be flagged as hard regional block"
        );

        // Case 2: Historical `google_clean=Some(false)` -> 100% hard restricted (NEVER whitewashed!).
        let mut hist_dirty = hist_clean.clone();
        hist_dirty.google_clean = Some(false);
        assert!(!hist_dirty.is_gemini_web_sorry_captcha_only());
        assert!(
            hist_dirty.is_gemini_hard_restricted(),
            "historical google_clean=Some(false) must remain hard restricted"
        );

        // Case 3: `proxy_risk` or blocked `yt_gl` or missing `yt_gl` + blocked `cf_loc` -> hard restricted!
        let mut proxy_risk = hist_clean.clone();
        proxy_risk.ip_risk_level = Some("proxy_risk".into());
        assert!(proxy_risk.is_gemini_hard_restricted());

        let mut blocked_yt = hist_clean.clone();
        blocked_yt.yt_gl = Some("HK".into());
        assert!(blocked_yt.is_gemini_hard_restricted());

        let mut missing_yt_blocked_cf = hist_clean.clone();
        missing_yt_blocked_cf.yt_gl = None;
        missing_yt_blocked_cf.cf_loc = Some("CN".into());
        assert!(
            missing_yt_blocked_cf.is_gemini_hard_restricted(),
            "missing yt_gl + blocked cf_loc with google_clean=NONE must not be exempted even with historical google_clean=Some(true)"
        );
    }

    #[test]
    fn chain_front_resilience_distinguishes_multi_front_pool_single_front_and_exhausted_subs() {
        let now_utc = DateTime::parse_from_rfc3339("2027-01-02T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let sub_ok = SubscriptionRecord {
            id: "sub-ok".into(),
            name: "OK".into(),
            traffic_used_bytes: 10,
            traffic_total_bytes: 100,
            ..Default::default()
        };
        let sub_exh = SubscriptionRecord {
            id: "sub-exh".into(),
            name: "EXH".into(),
            traffic_used_bytes: 100,
            traffic_total_bytes: 100,
            ..Default::default()
        };
        let subs = vec![sub_ok, sub_exh];

        let mk = |id: &str, sub: &str, enabled: bool, dialer: Option<ChainDialerTarget>| ProxyNode {
            id: id.into(),
            sub_id: sub.into(),
            name: id.into(),
            protocol: "ss".into(),
            server: format!("{id}.example.invalid"),
            port: 443,
            enabled,
            chain_dialer: dialer,
            ..Default::default()
        };

        let f_ok1 = mk("f-ok1", "sub-ok", true, None);
        let f_ok2 = mk("f-ok2", "sub-ok", true, None);
        let f_exh = mk("f-exh", "sub-exh", true, None);
        let f_dis = mk("f-dis", "sub-ok", false, None);

        let direct = mk("direct", "sub-ok", true, None);
        let single_node_chain = mk(
            "chain-single-node",
            "sub-ok",
            true,
            Some(ChainDialerTarget::Node {
                node_id: "f-ok1".into(),
            }),
        );
        let pooled_2_healthy = mk(
            "chain-pool-2ok",
            "sub-ok",
            true,
            Some(ChainDialerTarget::Group {
                group_id: "g-2ok".into(),
            }),
        );
        let pooled_1ok_1exh = mk(
            "chain-pool-1ok-1exh",
            "sub-ok",
            true,
            Some(ChainDialerTarget::Group {
                group_id: "g-1ok-1exh".into(),
            }),
        );
        let pooled_1ok_1dis = mk(
            "chain-pool-1ok-1dis",
            "sub-ok",
            true,
            Some(ChainDialerTarget::Group {
                group_id: "g-1ok-1dis".into(),
            }),
        );
        let pooled_circuit_open = mk(
            "chain-pool-open",
            "sub-ok",
            true,
            Some(ChainDialerTarget::Group {
                group_id: "g-open".into(),
            }),
        );

        let groups = vec![
            MultiGroup {
                id: "g-2ok".into(),
                name: "HK2OK".into(),
                member_node_ids: vec!["f-ok1".into(), "f-ok2".into(), "f-ok1".into()],
                ..Default::default()
            },
            MultiGroup {
                id: "g-1ok-1exh".into(),
                name: "HKMixed".into(),
                member_node_ids: vec!["f-ok1".into(), "f-exh".into()],
                ..Default::default()
            },
            MultiGroup {
                id: "g-1ok-1dis".into(),
                name: "HKDis".into(),
                member_node_ids: vec!["f-ok1".into(), "f-dis".into()],
                ..Default::default()
            },
            MultiGroup {
                id: "g-open".into(),
                name: "HKOpen".into(),
                member_node_ids: vec!["f-ok1".into(), "f-ok2".into()],
                state: crate::models::group::MultiGroupState::CircuitOpen,
                ..Default::default()
            },
        ];

        let all_nodes = vec![
            f_ok1,
            f_ok2.clone(),
            f_exh,
            f_dis,
            direct.clone(),
            single_node_chain.clone(),
            pooled_2_healthy.clone(),
            pooled_1ok_1exh.clone(),
            pooled_1ok_1dis.clone(),
            pooled_circuit_open.clone(),
        ];

        let idx = ChainFrontResilienceIndex::build(&all_nodes, &groups, Some(&subs), now_utc);
        assert_eq!(idx.classify(&direct), ChainFrontResilience::Direct);
        assert!(!idx.is_single_front_demoted(&direct));

        assert_eq!(
            idx.classify(&single_node_chain),
            ChainFrontResilience::SingleFrontDemoted
        );
        assert!(idx.is_single_front_demoted(&single_node_chain));

        assert_eq!(
            idx.classify(&pooled_2_healthy),
            ChainFrontResilience::MultiFrontPooled
        );
        assert!(idx.is_multi_front_pooled(&pooled_2_healthy));
        assert!(!idx.is_single_front_demoted(&pooled_2_healthy));
        // Topological predicate MUST remain unchanged!
        assert!(pooled_2_healthy.has_effective_chain_dialer());

        // 1 healthy + 1 exhausted front MUST downgrade to SingleFrontDemoted (never promoted).
        assert_eq!(
            idx.classify(&pooled_1ok_1exh),
            ChainFrontResilience::SingleFrontDemoted
        );
        assert!(idx.is_single_front_demoted(&pooled_1ok_1exh));

        // 1 enabled + 1 disabled front MUST remain SingleFrontDemoted.
        assert_eq!(
            idx.classify(&pooled_1ok_1dis),
            ChainFrontResilience::SingleFrontDemoted
        );

        // CircuitOpen front group MUST be Unavailable and demoted.
        assert_eq!(
            idx.classify(&pooled_circuit_open),
            ChainFrontResilience::Unavailable
        );
        assert!(idx.is_single_front_demoted(&pooled_circuit_open));

        // Online compiled topology with only 1 live member MUST intersect and demote even when
        // storage has 2 healthy members.
        let mut compiled = HashMap::new();
        compiled.insert("g-2ok".to_string(), vec!["f-ok1".to_string()]);
        let online_idx = ChainFrontResilienceIndex::build_with_compiled_group_members(
            &all_nodes,
            &groups,
            Some(&subs),
            now_utc,
            Some(&compiled),
        );
        assert_eq!(
            online_idx.classify(&pooled_2_healthy),
            ChainFrontResilience::SingleFrontDemoted
        );
        assert!(online_idx.is_single_front_demoted(&pooled_2_healthy));

        // Front group with an effective in-group fallback split (1 primary + 1 fallback) only
        // runs 1 steady-state front and MUST remain SingleFrontDemoted; 2 primaries + 1 fallback
        // qualifies as MultiFrontPooled.
        let mut f_ok3 = f_ok2.clone();
        f_ok3.id = "f-ok3".into();
        f_ok3.name = "HK-OK-3".into();
        let mut pooled_1p_1fb = pooled_2_healthy.clone();
        pooled_1p_1fb.id = "land-1p-1fb".into();
        pooled_1p_1fb.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-1p-1fb".into(),
        });
        let mut pooled_2p_1fb = pooled_2_healthy.clone();
        pooled_2p_1fb.id = "land-2p-1fb".into();
        pooled_2p_1fb.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-2p-1fb".into(),
        });
        let split_groups = vec![
            MultiGroup {
                id: "g-1p-1fb".into(),
                name: "HK-1P-1FB".into(),
                member_node_ids: vec!["f-ok1".into(), "f-ok2".into()],
                fallback_member_node_ids: vec!["f-ok2".into()],
                ..Default::default()
            },
            MultiGroup {
                id: "g-2p-1fb".into(),
                name: "HK-2P-1FB".into(),
                member_node_ids: vec!["f-ok1".into(), "f-ok2".into(), "f-ok3".into()],
                fallback_member_node_ids: vec!["f-ok3".into()],
                ..Default::default()
            },
        ];
        let mut split_nodes = all_nodes.clone();
        split_nodes.extend([f_ok3, pooled_1p_1fb.clone(), pooled_2p_1fb.clone()]);
        let split_idx =
            ChainFrontResilienceIndex::build(&split_nodes, &split_groups, Some(&subs), now_utc);
        assert_eq!(
            split_idx.classify(&pooled_1p_1fb),
            ChainFrontResilience::SingleFrontDemoted
        );
        assert_eq!(
            split_idx.classify(&pooled_2p_1fb),
            ChainFrontResilience::MultiFrontPooled
        );
    }
}
