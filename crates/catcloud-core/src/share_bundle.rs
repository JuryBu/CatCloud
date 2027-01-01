use crate::error::{CatError, CatResult};
use crate::models::{
    AppConfig, ChainDialerTarget, ChainResolutionIndex, DEFAULT_COST_EFFECTIVE_FORMULA,
    DynamicFilterSpec, FallbackPolicy, LOCAL_CHAIN_CLONES_SUB_ID, LegacyDialerResolveResult,
    MultiGroup, MultiGroupMode, MultiGroupState, PreAccelDispatchStrategy, PreAccelRelay,
    ProxyNode, SwitchMode, TriggerRule, extract_legacy_raw_dialer_proxy,
    strip_raw_dialer_proxy_keys,
};
use crate::preaccel::{bundle_from_relays, parse_mmrelay_json, serialize_mmrelay_json};
use crate::storage::{ChainDialerRollbackSnapshot, Storage, SubscriptionUpdateMode};
use crate::subscription::parser::{
    node_dedup_fingerprint, normalize_protocol, parse_subscription_payload,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path};
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

/// Standard schema identifier for CatCloud `.zip` share bundles.
pub const SHARE_BUNDLE_SCHEMA: &str = "catcloud-share/v1";

/// Standard schema identifier for optional `groups.json` inside `catcloud-share/v1` ZIP archives.
pub const SHARE_GROUPS_SCHEMA: &str = "catcloud-groups/v1";

/// Standard schema identifier for optional `node_meta.json` carrying portable chain-proxy bindings,
/// clone disambiguation keys, and per-node pre-accel flags (`catcloud-node-meta/v1`).
pub const SHARE_NODE_META_SCHEMA: &str = "catcloud-node-meta/v1";

/// Standard schema identifier for optional `sync_prefs.json` carrying portable network preferences
/// (`catcloud-sync-prefs/v1`, strictly free of local paths, secrets, or appearance settings).
pub const SHARE_SYNC_PREFS_SCHEMA: &str = "catcloud-sync-prefs/v1";

fn is_false(v: &bool) -> bool {
    !*v
}

/// Maximum total uncompressed payload bytes allowed across all entries in a share ZIP (16 MiB).
pub const MAX_SHARE_ZIP_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of ZIP archive entries accepted when previewing a share bundle.
pub const MAX_SHARE_ZIP_ENTRIES: usize = 32;

/// Maximum number of proxy nodes permitted in a single share bundle.
pub const MAX_SHARE_NODES: usize = 4000;

/// Maximum compressed `.zip` file size read from disk before parsing (17 MiB headroom).
const MAX_SHARE_ZIP_FILE_BYTES: u64 = (MAX_SHARE_ZIP_UNCOMPRESSED_BYTES as u64) + 1024 * 1024;

/// Unix file type mask and symlink mode bit (`S_IFMT` / `S_IFLNK`).
const UNIX_FILE_TYPE_MASK: u32 = 0o170000;
const UNIX_SYMLINK_MODE: u32 = 0o120000;

/// Metadata manifest stored as `manifest.json` inside every `catcloud-share/v1` ZIP archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareBundleManifest {
    pub schema: String,
    pub name: String,
    pub created_at: String,
    pub node_count: usize,
    pub relay_count: usize,
    pub description: Option<String>,
    pub sanitized_notice: String,
}

/// Export request containing the selected proxy nodes and/or domestic pre-acceleration relays.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShareBundleExportRequest {
    pub name: String,
    pub description: Option<String>,
    pub nodes: Vec<ProxyNode>,
    pub relays: Vec<PreAccelRelay>,
}

/// Portable multi-group record stored inside optional `groups.json` (`catcloud-groups/v1`).
/// Member and active node references use `node_dedup_fingerprint` (`catcloud-node-fp-v1`)
/// instead of machine-local node IDs so groups merge cleanly across devices.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ShareGroupRecord {
    pub name: String,
    pub mode: MultiGroupMode,
    pub match_rules: Vec<String>,
    pub member_fingerprints: Vec<String>,
    pub dynamic_filter: Option<DynamicFilterSpec>,
    pub primary_probe_id: Option<String>,
    pub hard_gates: Vec<String>,
    pub trigger_rules: Vec<TriggerRule>,
    pub formula_expr: String,
    pub fallback_policy: FallbackPolicy,
    pub fallback_pool_name: Option<String>,
    pub recover_probe_interval_sec: u64,
    pub switch_mode: SwitchMode,
    pub cooldown_sec: u64,
    pub hysteresis_pct: f64,
    pub active_node_fingerprint: Option<String>,
    pub independent_routing: bool,
    /// Optional disambiguated member sync keys (`catcloud-node-meta/v1`) preserving distinct
    /// same-fingerprint chain clones when syncing across devices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_sync_keys: Vec<String>,
    /// Optional disambiguated active node sync key paired with `active_node_fingerprint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node_sync_key: Option<String>,
    /// Optional in-group fallback seat fingerprints (subset of `member_fingerprints`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_member_fingerprints: Vec<String>,
    /// Optional disambiguated in-group fallback seat sync keys (subset of `member_sync_keys`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_member_sync_keys: Vec<String>,
}

impl Default for ShareGroupRecord {
    fn default() -> Self {
        Self {
            name: String::new(),
            mode: MultiGroupMode::StickyBest,
            match_rules: Vec::new(),
            member_fingerprints: Vec::new(),
            dynamic_filter: None,
            primary_probe_id: None,
            hard_gates: Vec::new(),
            trigger_rules: Vec::new(),
            formula_expr: DEFAULT_COST_EFFECTIVE_FORMULA.to_string(),
            fallback_policy: FallbackPolicy::DegradeBestWarn,
            fallback_pool_name: None,
            recover_probe_interval_sec: 120,
            switch_mode: SwitchMode::ForceCloseOld,
            cooldown_sec: 60,
            hysteresis_pct: 20.0,
            active_node_fingerprint: None,
            independent_routing: false,
            member_sync_keys: Vec::new(),
            active_node_sync_key: None,
            fallback_member_fingerprints: Vec::new(),
            fallback_member_sync_keys: Vec::new(),
        }
    }
}

/// Portable upstream chain-dialer reference serialized in `node_meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShareChainDialerRef {
    Node {
        target_sync_key: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        target_exported_name: String,
    },
    Group {
        group_name: String,
    },
}

/// Portable per-node metadata entry stored in optional `node_meta.json` (`catcloud-node-meta/v1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct ShareNodeMetaRecord {
    pub index: usize,
    pub exported_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_name: Option<String>,
    pub fingerprint: String,
    pub sync_key: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_local_clone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_dialer: Option<ShareChainDialerRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preaccel_override: Option<bool>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub entry_direct_verified: bool,
}

/// Optional `node_meta.json` payload inside a `catcloud-share/v1` ZIP archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ShareNodeMetaBundle {
    pub schema: String,
    pub entries: Vec<ShareNodeMetaRecord>,
}

impl Default for ShareNodeMetaBundle {
    fn default() -> Self {
        Self {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: Vec::new(),
        }
    }
}

/// Optional `sync_prefs.json` payload carrying portable network preferences across desktop/Android
/// without exposing any local paths, secrets, or appearance configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ShareSyncPrefsBundle {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preaccel_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preaccel_skip_443_native: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preaccel_dispatch_strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preaccel_auto_failover: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preaccel_active_relay_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub campus_direct_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_prepend_rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_append_rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_quic_udp_443: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domestic_direct_enabled: Option<bool>,
}

impl Default for ShareSyncPrefsBundle {
    fn default() -> Self {
        Self {
            schema: SHARE_SYNC_PREFS_SCHEMA.to_string(),
            preaccel_enabled: None,
            preaccel_skip_443_native: None,
            preaccel_dispatch_strategy: None,
            preaccel_auto_failover: None,
            preaccel_active_relay_name: None,
            campus_direct_domains: Vec::new(),
            global_prepend_rules: Vec::new(),
            global_append_rules: Vec::new(),
            block_quic_udp_443: None,
            domestic_direct_enabled: None,
        }
    }
}

/// Summary returned by [`apply_imported_sync_prefs_into_config`] describing which whitelisted
/// portable network preferences were merged onto the target device's [`AppConfig`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareSyncPrefsApplySummary {
    pub changed: bool,
    pub updated_fields: Vec<String>,
    pub added_campus_domains: usize,
    pub added_prepend_rules: usize,
    pub added_append_rules: usize,
    pub matched_active_relay_id: Option<String>,
    pub warnings: Vec<String>,
}

/// Optional `groups.json` payload inside a `catcloud-share/v1` ZIP archive (`catcloud-groups/v1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ShareGroupsBundle {
    pub schema: String,
    pub active_group_name: Option<String>,
    pub route_mode: Option<String>,
    pub groups: Vec<ShareGroupRecord>,
}

impl Default for ShareGroupsBundle {
    fn default() -> Self {
        Self {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: Vec::new(),
        }
    }
}

/// Build a portable `ShareGroupsBundle` from local `MultiGroup` records and their backing `ProxyNode`s.
pub fn build_share_groups_bundle(
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    active_group_id: Option<&str>,
    route_mode: Option<&str>,
) -> ShareGroupsBundle {
    let empty_sync_keys: HashMap<String, String> = HashMap::new();
    build_share_groups_bundle_with_sync_keys(
        groups,
        nodes,
        &empty_sync_keys,
        active_group_id,
        route_mode,
    )
}

/// Build a portable `ShareGroupsBundle` that also emits disambiguated `member_sync_keys` /
/// `active_node_sync_key` when `node_id_to_sync_key` distinguishes same-fingerprint chain clones.
pub fn build_share_groups_bundle_with_sync_keys(
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    node_id_to_sync_key: &HashMap<String, String>,
    active_group_id: Option<&str>,
    route_mode: Option<&str>,
) -> ShareGroupsBundle {
    let mut node_id_to_fp: HashMap<&str, String> = HashMap::with_capacity(nodes.len());
    let mut fp_total_counts: HashMap<String, usize> = HashMap::with_capacity(nodes.len());
    for n in nodes {
        let fp = node_dedup_fingerprint(n);
        *fp_total_counts.entry(fp.clone()).or_insert(0) += 1;
        node_id_to_fp.insert(n.id.as_str(), fp);
    }
    let has_sync_key_map = !node_id_to_sync_key.is_empty();
    let group_id_to_name: HashMap<&str, &str> = groups
        .iter()
        .map(|g| (g.id.as_str(), g.name.trim()))
        .filter(|(_, name)| !name.is_empty())
        .collect();

    let active_group_name = active_group_id
        .and_then(|gid| group_id_to_name.get(gid.trim()).copied())
        .map(ToOwned::to_owned);

    let records = groups
        .iter()
        .filter(|g| !g.name.trim().is_empty())
        .map(|g| {
            let mut seen_fps = HashSet::new();
            let member_fingerprints: Vec<String> = g
                .member_node_ids
                .iter()
                .filter_map(|nid| node_id_to_fp.get(nid.as_str()).cloned())
                .filter(|fp| seen_fps.insert(fp.clone()))
                .collect();

            let mut seen_sks = HashSet::new();
            let mut has_distinct_sync_key = has_sync_key_map;
            let raw_member_sync_keys: Vec<String> = g
                .member_node_ids
                .iter()
                .filter_map(|nid| {
                    let fp = node_id_to_fp.get(nid.as_str())?;
                    let sk = node_id_to_sync_key
                        .get(nid.as_str())
                        .cloned()
                        .unwrap_or_else(|| fp.clone());
                    if sk != *fp || fp_total_counts.get(fp).copied().unwrap_or(0) > 1 {
                        has_distinct_sync_key = true;
                    }
                    Some(sk)
                })
                .filter(|sk| seen_sks.insert(sk.clone()))
                .collect();

            let active_node_fingerprint = g
                .active_node_id
                .as_deref()
                .and_then(|nid| node_id_to_fp.get(nid).cloned());
            let raw_active_sync_key = g.active_node_id.as_deref().and_then(|nid| {
                let fp = node_id_to_fp.get(nid)?;
                let sk = node_id_to_sync_key
                    .get(nid)
                    .cloned()
                    .unwrap_or_else(|| fp.clone());
                if sk != *fp || fp_total_counts.get(fp).copied().unwrap_or(0) > 1 {
                    has_distinct_sync_key = true;
                }
                Some(sk)
            });
            let active_node_sync_key = if has_distinct_sync_key {
                raw_active_sync_key
            } else {
                None
            };
            let member_sync_keys = if has_distinct_sync_key {
                raw_member_sync_keys
            } else {
                Vec::new()
            };
            let member_set: HashSet<&str> = g.member_node_ids.iter().map(String::as_str).collect();
            let mut seen_fb_fps = HashSet::new();
            let fallback_member_fingerprints: Vec<String> = g
                .fallback_member_node_ids
                .iter()
                .filter(|nid| member_set.contains(nid.as_str()))
                .filter_map(|nid| node_id_to_fp.get(nid.as_str()).cloned())
                .filter(|fp| seen_fb_fps.insert(fp.clone()))
                .collect();
            let mut seen_fb_sks = HashSet::new();
            let raw_fallback_sync_keys: Vec<String> = g
                .fallback_member_node_ids
                .iter()
                .filter(|nid| member_set.contains(nid.as_str()))
                .filter_map(|nid| {
                    let fp = node_id_to_fp.get(nid.as_str())?;
                    let sk = node_id_to_sync_key
                        .get(nid.as_str())
                        .cloned()
                        .unwrap_or_else(|| fp.clone());
                    Some(sk)
                })
                .filter(|sk| seen_fb_sks.insert(sk.clone()))
                .collect();
            // Reuse `has_distinct_sync_key` already finalized over `member_node_ids` so
            // `fallback_member_sync_keys` is emitted strictly in lockstep with `member_sync_keys`.
            let fallback_member_sync_keys = if has_distinct_sync_key {
                raw_fallback_sync_keys
            } else {
                Vec::new()
            };
            let fallback_pool_name = g
                .fallback_pool_id
                .as_deref()
                .and_then(|pid| group_id_to_name.get(pid).copied())
                .map(ToOwned::to_owned);

            ShareGroupRecord {
                name: g.name.trim().to_string(),
                mode: g.mode.clone(),
                match_rules: g.match_rules.clone(),
                member_fingerprints,
                dynamic_filter: g.dynamic_filter.clone(),
                primary_probe_id: g.primary_probe_id.clone(),
                hard_gates: g.hard_gates.clone(),
                trigger_rules: g.trigger_rules.clone(),
                formula_expr: g.formula_expr.clone(),
                fallback_policy: g.fallback_policy.clone(),
                fallback_pool_name,
                recover_probe_interval_sec: g.recover_probe_interval_sec,
                switch_mode: g.switch_mode.clone(),
                cooldown_sec: g.cooldown_sec,
                hysteresis_pct: g.hysteresis_pct,
                active_node_fingerprint,
                independent_routing: g.independent_routing,
                member_sync_keys,
                active_node_sync_key,
                fallback_member_fingerprints,
                fallback_member_sync_keys,
            }
        })
        .collect();

    ShareGroupsBundle {
        schema: SHARE_GROUPS_SCHEMA.to_string(),
        active_group_name,
        route_mode: route_mode
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        groups: records,
    }
}

/// Deterministically expand an initial node selection to include all transitively referenced
/// upstream chain-proxy nodes, upstream chain-proxy groups (and their static members), and
/// fallback pools referenced by included groups (and their static members) so exported sync
/// bundles never leave dangling chain or fallback references on the target device.
pub fn expand_share_export_closure(
    seed_nodes: &[ProxyNode],
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    include_groups: bool,
) -> (Vec<ProxyNode>, Vec<MultiGroup>) {
    // Strictly enforce minimal-authorization export: when no seed nodes are chosen
    // (e.g. relay-only sync), never pull unrelated dynamic groups or fallback credentials.
    if seed_nodes.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let node_by_id: HashMap<&str, &ProxyNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let group_by_id: HashMap<&str, &MultiGroup> =
        all_groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let chain_idx = ChainResolutionIndex::new(all_nodes, all_groups);

    let mut included_node_ids: HashSet<String> = HashSet::new();
    let mut ordered_nodes: Vec<ProxyNode> = Vec::new();
    for node in seed_nodes {
        if included_node_ids.insert(node.id.clone()) {
            ordered_nodes.push(node.clone());
        }
    }

    let mut included_group_ids: HashSet<String> = HashSet::new();
    // Groups that MUST have all their static members pulled in (referenced chain-front groups and
    // fallback pools referenced by any included group).
    let mut full_member_group_ids: HashSet<String> = HashSet::new();

    let max_rounds = all_nodes.len().saturating_add(all_groups.len()).saturating_add(2);
    for _ in 0..max_rounds {
        let mut changed = false;

        // 1. Pull effective chain-dialer dependencies (both structured `node.chain_dialer` and
        //    unambiguously resolvable legacy `raw_config["dialer-proxy"]` / `dialer_proxy`) for
        //    every currently included node in deterministic order.
        let current_nodes: Vec<ProxyNode> = ordered_nodes.clone();
        for node in &current_nodes {
            if let Some(target) = chain_idx.resolve_effective_target(node) {
                match target {
                    ChainDialerTarget::Node { node_id } => {
                        let tid = node_id.trim();
                        if !tid.is_empty() && included_node_ids.insert(tid.to_string()) {
                            if let Some(front) = node_by_id.get(tid) {
                                ordered_nodes.push((*front).clone());
                                changed = true;
                            }
                        }
                    }
                    ChainDialerTarget::Group { group_id } => {
                        let gid = group_id.trim();
                        if !gid.is_empty() && group_by_id.contains_key(gid) {
                            if included_group_ids.insert(gid.to_string()) {
                                changed = true;
                            }
                            if full_member_group_ids.insert(gid.to_string()) {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }

        // 2a. When exporting groups, auto-discover only groups whose static members touch
        //     already-included nodes (never pull unrelated zero-member dynamic groups).
        if include_groups {
            for grp in all_groups {
                let touches_included = grp
                    .member_node_ids
                    .iter()
                    .any(|nid| included_node_ids.contains(nid));
                if touches_included && included_group_ids.insert(grp.id.clone()) {
                    changed = true;
                }
            }
        }

        // 2b. Regardless of `include_groups`, pull `fallback_pool_id` chains (and mark them for
        //     full static member inclusion) for EVERY already-included group—including chain-front
        //     groups referenced by manually selected landing nodes—iterating strictly in
        //     `all_groups` slice order for deterministic output.
        let mut pending_fallbacks: Vec<String> = Vec::new();
        for grp in all_groups {
            if !included_group_ids.contains(&grp.id) {
                continue;
            }
            if let Some(ref fb_id) = grp.fallback_pool_id {
                let fid = fb_id.trim();
                if !fid.is_empty() && group_by_id.contains_key(fid) {
                    pending_fallbacks.push(fid.to_string());
                }
            }
        }
        for fid in pending_fallbacks {
            if included_group_ids.insert(fid.clone()) {
                changed = true;
            }
            if full_member_group_ids.insert(fid) {
                changed = true;
            }
        }

        // 3. Pull all static members of required chain-front groups and fallback pools strictly
        //    in `all_groups` slice order (zero HashSet iteration order nondeterminism).
        for grp in all_groups {
            if !full_member_group_ids.contains(&grp.id) {
                continue;
            }
            for mid in &grp.member_node_ids {
                if included_node_ids.insert(mid.clone()) {
                    if let Some(member) = node_by_id.get(mid.as_str()) {
                        ordered_nodes.push((*member).clone());
                        changed = true;
                    }
                }
            }
        }

        if !changed {
            break;
        }
    }

    let ordered_groups: Vec<MultiGroup> = all_groups
        .iter()
        .filter(|g| included_group_ids.contains(&g.id))
        .cloned()
        .collect();
    (ordered_nodes, ordered_groups)
}

fn compute_exported_node_names(nodes: &[ProxyNode]) -> Vec<String> {
    let mut used_names: HashSet<String> = HashSet::with_capacity(nodes.len());
    nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let base_name = {
                let trimmed = node.name.trim();
                if !trimmed.is_empty() {
                    trimmed.to_string()
                } else if !node.id.trim().is_empty() {
                    format!("Node-{}", node.id.trim())
                } else {
                    format!("Node-{}", idx + 1)
                }
            };
            make_unique_proxy_name(&base_name, &mut used_names)
        })
        .collect()
}

fn short_sha256_hex(input: &str, hex_len: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[..hex_len.min(digest.len())].to_string()
}

/// Extract the physical base fingerprint from any disambiguated `sync_key`:
/// - `{base_fp}#id-<hex>` (immutable local chain-clone identity)
/// - `{base_fp}#var-<hex>` (immutable multi-variant ordinary-node identity)
/// - `{base_fp}#clone:<hex>` (legacy clone identity retained for backward compatibility)
fn sync_key_base_fingerprint(sync_key: &str) -> Option<&str> {
    let trimmed = sync_key.trim();
    for sep in ["#id-", "#var-", "#clone:"] {
        if let Some((base_fp, suffix)) = trimmed.split_once(sep) {
            let base = base_fp.trim();
            if !base.is_empty() && !suffix.trim().is_empty() {
                return Some(base);
            }
        }
    }
    None
}

fn is_disambiguated_sync_key(sync_key: &str) -> bool {
    sync_key_base_fingerprint(sync_key).is_some()
}

fn is_variant_sync_key(sync_key: &str) -> bool {
    let trimmed = sync_key.trim();
    trimmed
        .split_once("#var-")
        .is_some_and(|(base, suffix)| !base.trim().is_empty() && !suffix.trim().is_empty())
}

fn is_clone_id_sync_key(sync_key: &str) -> bool {
    let trimmed = sync_key.trim();
    trimmed
        .split_once("#id-")
        .is_some_and(|(base, suffix)| !base.trim().is_empty() && !suffix.trim().is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NormalizedSyncRole {
    is_logical_regular_variant: bool,
    is_contradictory: bool,
}

fn classify_imported_sync_role(is_local_clone: bool, sync_key: &str) -> NormalizedSyncRole {
    let is_var = is_variant_sync_key(sync_key);
    let is_clone_id = is_clone_id_sync_key(sync_key);
    let is_legacy_clone = sync_key.trim().contains("#clone:");
    NormalizedSyncRole {
        is_logical_regular_variant: !is_local_clone || is_var,
        is_contradictory: (is_local_clone && is_var)
            || (!is_local_clone && (is_clone_id || is_legacy_clone)),
    }
}

fn format_contradictory_sync_role_warning(
    label: &str,
    is_local_clone: bool,
    sync_key: &str,
) -> String {
    let display = label.trim();
    if display.is_empty() {
        format!(
            "同步条目角色标记（is_local_clone={is_local_clone}）与 sync_key「{sync_key}」语义矛盾，已在写前跳过并拒绝覆盖替换"
        )
    } else {
        format!(
            "同步条目「{display}」的角色标记（is_local_clone={is_local_clone}）与 sync_key「{sync_key}」语义矛盾，已在写前跳过并拒绝覆盖替换"
        )
    }
}

const LOGICAL_ROLE_CLONE: &str = "clone";
const LOGICAL_ROLE_REGULAR_VARIANT: &str = "regular_variant";

#[derive(Debug, Clone, PartialEq, Eq)]
struct PersistedCloneIdentity {
    node_id: String,
    logical_role: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImmutableSyncKeyKind<'a> {
    CloneId { base_fp: &'a str, id_hex: &'a str },
    RegularVariant { base_fp: &'a str, id_hex: &'a str },
}

#[derive(Debug, Clone, Copy)]
enum ImmutableHashMatch<'a> {
    Unique(&'a ProxyNode),
    None,
    Ambiguous,
}

fn parse_immutable_sync_key(sync_key: &str) -> Option<ImmutableSyncKeyKind<'_>> {
    let trimmed = sync_key.trim();
    if let Some((base_fp, suffix)) = trimmed.split_once("#id-") {
        let base = base_fp.trim();
        let hex = suffix.trim();
        if !base.is_empty()
            && (8..=64).contains(&hex.len())
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(ImmutableSyncKeyKind::CloneId {
                base_fp: base,
                id_hex: hex,
            });
        }
    }
    if let Some((base_fp, suffix)) = trimmed.split_once("#var-") {
        let base = base_fp.trim();
        let hex = suffix.trim();
        if !base.is_empty()
            && (8..=64).contains(&hex.len())
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(ImmutableSyncKeyKind::RegularVariant {
                base_fp: base,
                id_hex: hex,
            });
        }
    }
    None
}

fn sync_key_matches_fingerprint(sync_key: &str, fp: &str) -> bool {
    let trimmed = sync_key.trim();
    if trimmed.is_empty() {
        return false;
    }
    match sync_key_base_fingerprint(trimmed) {
        Some(base_fp) => base_fp == fp,
        None => trimmed == fp,
    }
}

fn normalize_logical_role(raw_role: &str, sync_key: &str) -> String {
    match raw_role.trim() {
        LOGICAL_ROLE_REGULAR_VARIANT => LOGICAL_ROLE_REGULAR_VARIANT.to_string(),
        LOGICAL_ROLE_CLONE => LOGICAL_ROLE_CLONE.to_string(),
        _ => {
            if is_variant_sync_key(sync_key) {
                LOGICAL_ROLE_REGULAR_VARIANT.to_string()
            } else {
                LOGICAL_ROLE_CLONE.to_string()
            }
        }
    }
}

/// Deterministically look up a surviving local node across the entire database whose immutable
/// `short_sha256_hex(node.id, hex.len())` matches `{base_fp}#id-{hex}` or `{base_fp}#var-{hex}`
/// with matching physical fingerprint (`base_fp`).
///
/// `#id-` keys prioritize `LOCAL_CHAIN_CLONES_SUB_ID` rows while `#var-` keys prioritize ordinary
/// non-clone subscription rows so A -> B -> A roundtrips always reuse the original machine's exact
/// row ID and `sub_id` without ever degrading to display-name guessing.
fn find_node_by_immutable_sync_key<'a>(
    sync_key: &str,
    all_nodes: &'a [ProxyNode],
    claimed_ids: Option<&HashSet<String>>,
    claimed_by_other_sync_key: Option<&HashMap<String, HashSet<String>>>,
) -> ImmutableHashMatch<'a> {
    let Some(kind) = parse_immutable_sync_key(sync_key) else {
        return ImmutableHashMatch::None;
    };
    let (base_fp, id_hex, prefer_clone_sub) = match kind {
        ImmutableSyncKeyKind::CloneId { base_fp, id_hex } => (base_fp, id_hex, true),
        ImmutableSyncKeyKind::RegularVariant { base_fp, id_hex } => (base_fp, id_hex, false),
    };

    let mut preferred: Vec<&'a ProxyNode> = Vec::new();
    let mut fallback: Vec<&'a ProxyNode> = Vec::new();
    for cand in all_nodes {
        let nid = cand.id.trim();
        if nid.is_empty() {
            continue;
        }
        if claimed_ids.is_some_and(|set| set.contains(nid)) {
            continue;
        }
        if let Some(other_map) = claimed_by_other_sync_key {
            if let Some(bound_keys) = other_map.get(nid) {
                if bound_keys.iter().any(|k| k != sync_key) {
                    continue;
                }
            }
        }
        if node_dedup_fingerprint(cand) != base_fp {
            continue;
        }
        if !short_sha256_hex(nid, id_hex.len()).eq_ignore_ascii_case(id_hex) {
            continue;
        }
        let is_clone_sub = cand.sub_id == LOCAL_CHAIN_CLONES_SUB_ID;
        if is_clone_sub == prefer_clone_sub {
            preferred.push(cand);
        } else {
            fallback.push(cand);
        }
    }

    match preferred.len() {
        1 => ImmutableHashMatch::Unique(preferred[0]),
        n if n > 1 => ImmutableHashMatch::Ambiguous,
        _ => match fallback.len() {
            1 => ImmutableHashMatch::Unique(fallback[0]),
            n if n > 1 => ImmutableHashMatch::Ambiguous,
            _ => ImmutableHashMatch::None,
        },
    }
}

fn build_share_node_meta_bundle_internal(
    nodes: &[ProxyNode],
    groups: &[MultiGroup],
    context_nodes: &[ProxyNode],
    context_groups: &[MultiGroup],
    persisted_identity_by_node_id: &HashMap<String, (String, String)>,
) -> (Option<ShareNodeMetaBundle>, HashMap<String, String>, Vec<String>) {
    let exported_names = compute_exported_node_names(nodes);
    let fps: Vec<String> = nodes.iter().map(node_dedup_fingerprint).collect();

    let group_id_to_name: HashMap<&str, &str> = groups
        .iter()
        .map(|g| (g.id.as_str(), g.name.trim()))
        .filter(|(_, name)| !name.is_empty())
        .collect();
    let node_id_to_exported_name: HashMap<&str, &str> = nodes
        .iter()
        .zip(exported_names.iter())
        .map(|(n, name)| (n.id.as_str(), name.as_str()))
        .collect();

    // Count logically ordinary (non-clone) nodes per physical fingerprint across the full source
    // context (entire DB when available via `build_share_node_meta_bundle_with_storage`, otherwise
    // the exported slice), deduplicated by non-empty `node.id` so subset/reorder/rename exports
    // never flip a multi-variant ordinary node onto a bare fingerprint key.
    let mut ordinary_fp_counts: HashMap<String, usize> = HashMap::new();
    let mut counted_ordinary_ids: HashSet<&str> = HashSet::new();
    for ctx_node in context_nodes.iter().chain(nodes.iter()) {
        let nid = ctx_node.id.trim();
        let ctx_fp = node_dedup_fingerprint(ctx_node);
        let persisted_is_regular_variant = persisted_identity_by_node_id
            .get(nid)
            .is_some_and(|(sk, role)| {
                role.as_str() == LOGICAL_ROLE_REGULAR_VARIANT
                    && sync_key_matches_fingerprint(sk, &ctx_fp)
            });
        if ctx_node.sub_id == LOCAL_CHAIN_CLONES_SUB_ID && !persisted_is_regular_variant {
            continue;
        }
        if !nid.is_empty() && !counted_ordinary_ids.insert(nid) {
            continue;
        }
        *ordinary_fp_counts.entry(ctx_fp).or_insert(0) += 1;
    }

    // First pass: assign immutable, order-independent, rename-independent `sync_key` and preserve
    // logical role (`is_local_clone`) independently of the receiver's local storage bucket:
    // - Nodes with a matching persisted `share_clone_identities` record faithfully preserve both
    //   their original `sync_key` AND their `logical_role` (`regular_variant` -> `is_local_clone = false`,
    //   `clone` -> `is_local_clone = true`) across A -> B -> A roundtrips even when temporarily stored
    //   in `LOCAL_CHAIN_CLONES_SUB_ID` on device B.
    // - Unpersisted local clones (`sub_id == LOCAL_CHAIN_CLONES_SUB_ID`) receive `is_local_clone = true`
    //   and `{base_fp}#id-{sha256(node.id)[..12]}`.
    // - Unpersisted ordinary nodes with a unique `base_fp` keep backward-compatible bare `base_fp`
    //   (`is_local_clone = false`); ordinary nodes sharing `base_fp` with >=2 logical ordinary nodes
    //   ALL receive `{base_fp}#var-{sha256(node.id)[..12]}` with `is_local_clone = false`.
    let mut node_id_to_sync_key: HashMap<String, String> = HashMap::with_capacity(nodes.len());
    let mut used_sync_keys: HashSet<String> = HashSet::with_capacity(nodes.len());
    let mut sync_keys: Vec<String> = Vec::with_capacity(nodes.len());
    let mut is_clone_flags: Vec<bool> = Vec::with_capacity(nodes.len());

    for (idx, node) in nodes.iter().enumerate() {
        let fp = &fps[idx];
        let nid_trimmed = node.id.trim();
        let id_seed = if !nid_trimmed.is_empty() {
            nid_trimmed
        } else {
            exported_names[idx].as_str()
        };

        let persisted_match = persisted_identity_by_node_id
            .get(nid_trimmed)
            .filter(|(existing_sk, _)| sync_key_matches_fingerprint(existing_sk, fp));

        let (is_local_clone, mut sk) = if let Some((existing_sk, role)) = persisted_match {
            let role_is_clone = role.as_str() != LOGICAL_ROLE_REGULAR_VARIANT;
            (role_is_clone, existing_sk.clone())
        } else {
            let local_clone = node.sub_id == LOCAL_CHAIN_CLONES_SUB_ID;
            let assigned_sk = if local_clone {
                format!("{fp}#id-{}", short_sha256_hex(id_seed, 12))
            } else if ordinary_fp_counts.get(fp.as_str()).copied().unwrap_or(0) > 1 {
                format!("{fp}#var-{}", short_sha256_hex(id_seed, 12))
            } else {
                fp.clone()
            };
            (local_clone, assigned_sk)
        };
        is_clone_flags.push(is_local_clone);

        if !used_sync_keys.insert(sk.clone()) {
            let mut disamb = 2usize;
            loop {
                let cand = format!("{sk}-{disamb}");
                if used_sync_keys.insert(cand.clone()) {
                    sk = cand;
                    break;
                }
                disamb += 1;
            }
        }
        node_id_to_sync_key.insert(node.id.clone(), sk.clone());
        sync_keys.push(sk);
    }

    // Second pass: resolve effective chain-dialer references (preferring structured
    // `node.chain_dialer`, falling back to full-DB read-only `ChainResolutionIndex` resolution of
    // unmigrated legacy `raw_config["dialer-proxy"]` / `dialer_proxy`) using assigned `sync_key`s.
    let chain_idx = ChainResolutionIndex::new(context_nodes, context_groups);
    let mut export_warnings: Vec<String> = Vec::new();
    let map_target_to_ref = |target: &ChainDialerTarget| -> Option<ShareChainDialerRef> {
        match target {
            ChainDialerTarget::Node { node_id } => {
                let tid = node_id.trim();
                let target_sk = node_id_to_sync_key.get(tid)?.clone();
                let target_name = node_id_to_exported_name
                    .get(tid)
                    .copied()
                    .unwrap_or("")
                    .to_string();
                Some(ShareChainDialerRef::Node {
                    target_sync_key: target_sk,
                    target_exported_name: target_name,
                })
            }
            ChainDialerTarget::Group { group_id } => {
                let gid = group_id.trim();
                let gname = group_id_to_name.get(gid)?.to_string();
                Some(ShareChainDialerRef::Group { group_name: gname })
            }
        }
    };

    let mut entries: Vec<ShareNodeMetaRecord> = Vec::with_capacity(nodes.len());
    let mut has_any_non_default = false;
    for (idx, node) in nodes.iter().enumerate() {
        let chain_dialer = if let Some(ref target) = node.chain_dialer {
            map_target_to_ref(target)
        } else if let Some(raw_legacy_target) = node.legacy_raw_dialer_proxy() {
            match chain_idx.resolve_legacy_name(
                &node.id,
                &node.sub_id,
                &node.name,
                raw_legacy_target,
            ) {
                LegacyDialerResolveResult::Resolved(ref target) => {
                    let mapped = map_target_to_ref(target);
                    if mapped.is_none() {
                        push_unique_warning(
                            &mut export_warnings,
                            format!(
                                "导出节点「{}」存在未迁移的旧式 dialer-proxy 引用，但其上游目标未包含在本次导出集中，已跳过链式元数据导出",
                                exported_names[idx]
                            ),
                        );
                    }
                    mapped
                }
                LegacyDialerResolveResult::SelfReference => {
                    push_unique_warning(
                        &mut export_warnings,
                        format!(
                            "导出节点「{}」存在未迁移的旧式 dialer-proxy 自循环引用，已忽略该无效链式引用",
                            exported_names[idx]
                        ),
                    );
                    None
                }
                LegacyDialerResolveResult::Ambiguous { .. } => {
                    push_unique_warning(
                        &mut export_warnings,
                        format!(
                            "导出节点「{}」存在未迁移的旧式 dialer-proxy 引用，但当前配置存在同名歧义无法唯一解析，已跳过链式元数据导出",
                            exported_names[idx]
                        ),
                    );
                    None
                }
                LegacyDialerResolveResult::NotFound => {
                    push_unique_warning(
                        &mut export_warnings,
                        format!(
                            "导出节点「{}」存在未迁移的旧式 dialer-proxy 引用，但未找到对应的启用上游节点或有效多选组，已跳过链式元数据导出",
                            exported_names[idx]
                        ),
                    );
                    None
                }
            }
        } else {
            None
        };

        let is_local_clone = is_clone_flags[idx];
        let sk = sync_keys[idx].clone();
        let fp = fps[idx].clone();
        if is_local_clone
            || sk != fp
            || chain_dialer.is_some()
            || node.preaccel_override.is_some()
            || node.entry_direct_verified
        {
            has_any_non_default = true;
        }
        let trimmed_raw_name = node.name.trim();
        let raw_name = if !trimmed_raw_name.is_empty()
            && trimmed_raw_name != exported_names[idx].as_str()
        {
            Some(trimmed_raw_name.to_string())
        } else {
            None
        };
        entries.push(ShareNodeMetaRecord {
            index: idx,
            exported_name: exported_names[idx].clone(),
            raw_name,
            fingerprint: fp,
            sync_key: sk,
            is_local_clone,
            chain_dialer,
            preaccel_override: node.preaccel_override,
            entry_direct_verified: node.entry_direct_verified,
        });
    }

    if !has_any_non_default {
        return (None, node_id_to_sync_key, export_warnings);
    }
    (
        Some(ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries,
        }),
        node_id_to_sync_key,
        export_warnings,
    )
}

/// Build portable `ShareNodeMetaBundle` (`node_meta.json`) and a `local_node_id -> sync_key` map
/// for exported nodes. Returns `(None, map)` when all nodes carry default non-cloned metadata so
/// simple share packs stay minimal and 100% identical to legacy format.
pub fn build_share_node_meta_bundle(
    nodes: &[ProxyNode],
    groups: &[MultiGroup],
) -> (Option<ShareNodeMetaBundle>, HashMap<String, String>) {
    let empty_persisted: HashMap<String, (String, String)> = HashMap::new();
    let (bundle, id_map, _warnings) =
        build_share_node_meta_bundle_internal(nodes, groups, nodes, groups, &empty_persisted);
    (bundle, id_map)
}

/// Storage-backed variant of [`build_share_node_meta_bundle`] that consults the full database's
/// ordinary-node fingerprint multiplicity, persisted `share_clone_identities` bindings, and full
/// read-only `ChainResolutionIndex` (including unmigrated legacy `raw_config["dialer-proxy"]`) so
/// subset exports, reordered exports, renames, and bidirectional A->B->A roundtrips always emit
/// identical immutable `sync_key`s and portable chain metadata.
pub fn build_share_node_meta_bundle_with_storage(
    db: &Storage,
    nodes: &[ProxyNode],
    groups: &[MultiGroup],
) -> CatResult<(Option<ShareNodeMetaBundle>, HashMap<String, String>)> {
    let (bundle, id_map, _warnings) =
        build_share_node_meta_bundle_with_storage_and_warnings(db, nodes, groups)?;
    Ok((bundle, id_map))
}

/// Extended variant of [`build_share_node_meta_bundle_with_storage`] that also returns non-fatal
/// Chinese export warnings whenever a selected node carries an unmigrated legacy `dialer-proxy`
/// target that is unresolved, ambiguous, self-referential, or excluded from the exported set
/// (without leaking raw private target names).
pub fn build_share_node_meta_bundle_with_storage_and_warnings(
    db: &Storage,
    nodes: &[ProxyNode],
    groups: &[MultiGroup],
) -> CatResult<(Option<ShareNodeMetaBundle>, HashMap<String, String>, Vec<String>)> {
    let all_nodes = db.list_nodes()?;
    let all_groups = db.list_multi_groups()?;
    let persisted_by_node_id = load_persisted_sync_keys_by_node_id(db, &all_nodes)?;
    Ok(build_share_node_meta_bundle_internal(
        nodes,
        groups,
        &all_nodes,
        &all_groups,
        &persisted_by_node_id,
    ))
}

/// Build portable `ShareSyncPrefsBundle` (`sync_prefs.json`) from `AppConfig` and exported relays.
/// Never includes local paths, controller secrets, credentials, or appearance settings.
pub fn build_share_sync_prefs_bundle(
    cfg: &AppConfig,
    exported_relays: &[PreAccelRelay],
) -> Option<ShareSyncPrefsBundle> {
    let active_relay_name = cfg.preaccel.active_relay_id.as_deref().and_then(|aid| {
        exported_relays
            .iter()
            .find(|r| r.id == aid)
            .map(|r| r.name.trim().to_string())
            .filter(|s| !s.is_empty())
    });
    let campus_direct_domains: Vec<String> = cfg
        .preaccel
        .campus_direct_domains
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let global_prepend_rules: Vec<String> = cfg
        .rules_override
        .global_prepend_rules
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let global_append_rules: Vec<String> = cfg
        .rules_override
        .global_append_rules
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let strategy_str = serde_json::to_value(&cfg.preaccel.dispatch_strategy)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned));

    Some(ShareSyncPrefsBundle {
        schema: SHARE_SYNC_PREFS_SCHEMA.to_string(),
        preaccel_enabled: Some(cfg.preaccel.enabled),
        preaccel_skip_443_native: Some(cfg.preaccel.skip_443_native),
        preaccel_dispatch_strategy: strategy_str,
        preaccel_auto_failover: Some(cfg.preaccel.auto_failover),
        preaccel_active_relay_name: active_relay_name,
        campus_direct_domains,
        global_prepend_rules,
        global_append_rules,
        block_quic_udp_443: Some(cfg.rules_override.block_quic_udp_443),
        domestic_direct_enabled: Some(cfg.rules_override.domestic_direct_enabled),
    })
}

/// Strictly whitelist-merge portable network preferences from `sync_prefs.json` into `cfg`.
///
/// Safety guarantees:
/// - Distinguishes absent (`None`) fields from explicit values; absent fields never overwrite local config.
/// - Incrementally deduplicates `campus_direct_domains`, `global_prepend_rules`, and `global_append_rules`
///   without erasing existing local entries.
/// - Matches `preaccel_active_relay_name` against `all_relays` by name (preferring enabled relays).
/// - NEVER touches appearance/wallpaper, local paths, ports, controller secrets, hotkeys, or WebDAV settings.
pub fn apply_imported_sync_prefs_into_config(
    cfg: &mut AppConfig,
    prefs: &ShareSyncPrefsBundle,
    all_relays: &[PreAccelRelay],
) -> ShareSyncPrefsApplySummary {
    let mut summary = ShareSyncPrefsApplySummary::default();

    if let Some(enabled) = prefs.preaccel_enabled {
        if cfg.preaccel.enabled != enabled || cfg.preaccel.global_bypass_enabled != enabled {
            cfg.preaccel.sync_unified_enabled(enabled);
            summary.changed = true;
            summary.updated_fields.push("preaccel_enabled".to_string());
        }
    }

    if let Some(skip_443_native) = prefs.preaccel_skip_443_native {
        if cfg.preaccel.skip_443_native != skip_443_native {
            cfg.preaccel.skip_443_native = skip_443_native;
            summary.changed = true;
            summary
                .updated_fields
                .push("preaccel_skip_443_native".to_string());
        }
    }

    if let Some(auto_failover) = prefs.preaccel_auto_failover {
        if cfg.preaccel.auto_failover != auto_failover {
            cfg.preaccel.auto_failover = auto_failover;
            summary.changed = true;
            summary
                .updated_fields
                .push("preaccel_auto_failover".to_string());
        }
    }

    if let Some(ref raw_strategy) = prefs.preaccel_dispatch_strategy {
        let normalized = raw_strategy.trim().to_ascii_lowercase();
        let parsed = match normalized.as_str() {
            "auto" => Some(PreAccelDispatchStrategy::Auto),
            "load_balance" | "load-balance" => Some(PreAccelDispatchStrategy::LoadBalance),
            "fallback" => Some(PreAccelDispatchStrategy::Fallback),
            "" => None,
            other => {
                summary.warnings.push(format!(
                    "已忽略未识别的国内提速调度策略偏好「{other}」"
                ));
                None
            }
        };
        if let Some(strategy) = parsed {
            if cfg.preaccel.dispatch_strategy != strategy {
                cfg.preaccel.dispatch_strategy = strategy;
                summary.changed = true;
                summary
                    .updated_fields
                    .push("preaccel_dispatch_strategy".to_string());
            }
        }
    }

    if let Some(ref raw_relay_name) = prefs.preaccel_active_relay_name {
        let trimmed_name = raw_relay_name.trim();
        if !trimmed_name.is_empty() {
            let matched = all_relays
                .iter()
                .find(|r| r.enabled && r.name.trim() == trimmed_name)
                .or_else(|| all_relays.iter().find(|r| r.name.trim() == trimmed_name));
            if let Some(relay) = matched {
                summary.matched_active_relay_id = Some(relay.id.clone());
                if cfg.preaccel.active_relay_id.as_deref() != Some(relay.id.as_str()) {
                    cfg.preaccel.active_relay_id = Some(relay.id.clone());
                    summary.changed = true;
                    summary
                        .updated_fields
                        .push("preaccel_active_relay_id".to_string());
                }
            } else {
                summary.warnings.push(format!(
                    "同步偏好指定的国内中转「{trimmed_name}」未在本机入库，已保留当前激活中转设置"
                ));
            }
        }
    }

    if !prefs.campus_direct_domains.is_empty() {
        let mut seen_domains: HashSet<String> = cfg
            .preaccel
            .campus_direct_domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        for raw_domain in &prefs.campus_direct_domains {
            let trimmed = raw_domain.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen_domains.insert(trimmed.to_ascii_lowercase()) {
                cfg.preaccel.campus_direct_domains.push(trimmed.to_string());
                summary.added_campus_domains += 1;
            }
        }
        if summary.added_campus_domains > 0 {
            summary.changed = true;
            summary
                .updated_fields
                .push("campus_direct_domains".to_string());
        }
    }

    if !prefs.global_prepend_rules.is_empty() {
        let mut seen_prepend: HashSet<String> = cfg
            .rules_override
            .global_prepend_rules
            .iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        for raw_rule in &prefs.global_prepend_rules {
            let trimmed = raw_rule.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen_prepend.insert(trimmed.to_string()) {
                cfg.rules_override
                    .global_prepend_rules
                    .push(trimmed.to_string());
                summary.added_prepend_rules += 1;
            }
        }
        if summary.added_prepend_rules > 0 {
            summary.changed = true;
            summary
                .updated_fields
                .push("global_prepend_rules".to_string());
        }
    }

    if !prefs.global_append_rules.is_empty() {
        let mut seen_append: HashSet<String> = cfg
            .rules_override
            .global_append_rules
            .iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        for raw_rule in &prefs.global_append_rules {
            let trimmed = raw_rule.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen_append.insert(trimmed.to_string()) {
                cfg.rules_override
                    .global_append_rules
                    .push(trimmed.to_string());
                summary.added_append_rules += 1;
            }
        }
        if summary.added_append_rules > 0 {
            summary.changed = true;
            summary
                .updated_fields
                .push("global_append_rules".to_string());
        }
    }

    if let Some(block_quic) = prefs.block_quic_udp_443 {
        if cfg.rules_override.block_quic_udp_443 != block_quic {
            cfg.rules_override.block_quic_udp_443 = block_quic;
            summary.changed = true;
            summary
                .updated_fields
                .push("block_quic_udp_443".to_string());
        }
    }

    if let Some(domestic_direct) = prefs.domestic_direct_enabled {
        if cfg.rules_override.domestic_direct_enabled != domestic_direct {
            cfg.rules_override.domestic_direct_enabled = domestic_direct;
            summary.changed = true;
            summary
                .updated_fields
                .push("domestic_direct_enabled".to_string());
        }
    }

    summary
}

/// In-memory preview returned by parsing a `catcloud-share/v1` ZIP bundle without touching disk.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShareBundlePreview {
    pub manifest: ShareBundleManifest,
    pub nodes: Vec<ProxyNode>,
    pub relays: Vec<PreAccelRelay>,
    pub warnings: Vec<String>,
    pub has_readme: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_bundle: Option<ShareGroupsBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_meta: Option<ShareNodeMetaBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_prefs: Option<ShareSyncPrefsBundle>,
}

/// Export selected proxy nodes and/or domestic pre-acceleration relays into an in-memory
/// `catcloud-share/v1` ZIP archive alongside its manifest.
///
/// Export sanitization guarantees:
/// - Subscription source URLs, local file paths, controller secrets, and logs are never included.
/// - `dialer-proxy` / `dialer_proxy` keys are stripped from every exported node's `raw_config`
///   to avoid leaking private local relay group names.
/// - Local probe caches (`last_probe_ms`, `last_mbps`, `last_up_mbps`, `last_down_mbps`, `last_speed_ref_node`) are cleared on every exported relay.
pub fn export_share_bundle_zip_bytes(
    req: &ShareBundleExportRequest,
) -> CatResult<(Vec<u8>, ShareBundleManifest)> {
    export_share_bundle_zip_bytes_full(req, None, None, None)
}

/// Export selected proxy nodes, domestic pre-acceleration relays, and an optional
/// `catcloud-groups/v1` (`groups.json`) payload into an in-memory `catcloud-share/v1` ZIP archive.
pub fn export_share_bundle_zip_bytes_with_groups(
    req: &ShareBundleExportRequest,
    groups_bundle: Option<&ShareGroupsBundle>,
) -> CatResult<(Vec<u8>, ShareBundleManifest)> {
    export_share_bundle_zip_bytes_full(req, groups_bundle, None, None)
}

/// Export a complete `catcloud-share/v1` ZIP archive with optional `groups.json`,
/// `node_meta.json` (`catcloud-node-meta/v1`), and `sync_prefs.json` (`catcloud-sync-prefs/v1`).
pub fn export_share_bundle_zip_bytes_full(
    req: &ShareBundleExportRequest,
    groups_bundle: Option<&ShareGroupsBundle>,
    node_meta: Option<&ShareNodeMetaBundle>,
    sync_prefs: Option<&ShareSyncPrefsBundle>,
) -> CatResult<(Vec<u8>, ShareBundleManifest)> {
    if req.nodes.is_empty() && req.relays.is_empty() {
        return Err(CatError::Validation(
            "分享包至少需要包含 1 个节点或 1 条国内中转线路".into(),
        ));
    }
    if req.nodes.len() > MAX_SHARE_NODES {
        return Err(CatError::Validation(format!(
            "节点数量超过单包安全上限（{} > {MAX_SHARE_NODES}）",
            req.nodes.len()
        )));
    }

    let bundle_name = {
        let trimmed = req.name.trim();
        if trimmed.is_empty() {
            "CatCloud Share Bundle".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let description = req
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let manifest = ShareBundleManifest {
        schema: SHARE_BUNDLE_SCHEMA.to_string(),
        name: bundle_name,
        created_at: Utc::now().to_rfc3339(),
        node_count: req.nodes.len(),
        relay_count: req.relays.len(),
        description,
        sanitized_notice: "已自动剥离原订阅链接、本机路径、控制口密钥、节点 dialer-proxy 及中转测速缓存；包内仍含可用节点/中转凭据，请仅私发给可信对象，切勿公开上传。".to_string(),
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    let readme_md = render_share_readme(&manifest);
    let nodes_yaml = if req.nodes.is_empty() {
        None
    } else {
        Some(serialize_exported_nodes_yaml(&req.nodes)?)
    };
    let relays_json = if req.relays.is_empty() {
        None
    } else {
        let cleaned_relays: Vec<PreAccelRelay> = req
            .relays
            .iter()
            .cloned()
            .map(|mut r| {
                r.last_probe_ms = None;
                r.last_mbps = None;
                r.last_up_mbps = None;
                r.last_down_mbps = None;
                r.last_direct_up_mbps = None;
                r.last_direct_down_mbps = None;
                r.last_speed_ref_node = None;
                r
            })
            .collect();
        let mm_bundle = bundle_from_relays(cleaned_relays);
        Some(serialize_mmrelay_json(&mm_bundle)?)
    };
    let groups_json = match groups_bundle {
        Some(gb)
            if !gb.groups.is_empty()
                || gb.active_group_name.is_some()
                || gb.route_mode.is_some() =>
        {
            let mut normalized = gb.clone();
            if normalized.schema.trim().is_empty() {
                normalized.schema = SHARE_GROUPS_SCHEMA.to_string();
            } else if normalized.schema.trim() != SHARE_GROUPS_SCHEMA {
                return Err(CatError::Validation(format!(
                    "不支持的多选组 schema「{}」，仅支持「{SHARE_GROUPS_SCHEMA}」",
                    normalized.schema
                )));
            }
            Some(serde_json::to_string_pretty(&normalized)?)
        }
        _ => None,
    };

    let node_meta_json = match node_meta {
        Some(nm) if !nm.entries.is_empty() => {
            let mut normalized = nm.clone();
            if normalized.schema.trim().is_empty() {
                normalized.schema = SHARE_NODE_META_SCHEMA.to_string();
            } else if normalized.schema.trim() != SHARE_NODE_META_SCHEMA {
                return Err(CatError::Validation(format!(
                    "不支持的节点元数据 schema「{}」，仅支持「{SHARE_NODE_META_SCHEMA}」",
                    normalized.schema
                )));
            }
            Some(serde_json::to_string_pretty(&normalized)?)
        }
        _ => None,
    };
    let sync_prefs_json = match sync_prefs {
        Some(sp) => {
            let mut normalized = sp.clone();
            if normalized.schema.trim().is_empty() {
                normalized.schema = SHARE_SYNC_PREFS_SCHEMA.to_string();
            } else if normalized.schema.trim() != SHARE_SYNC_PREFS_SCHEMA {
                return Err(CatError::Validation(format!(
                    "不支持的同步偏好 schema「{}」，仅支持「{SHARE_SYNC_PREFS_SCHEMA}」",
                    normalized.schema
                )));
            }
            Some(serde_json::to_string_pretty(&normalized)?)
        }
        None => None,
    };

    let total_uncompressed = manifest_json.len()
        + readme_md.len()
        + nodes_yaml.as_ref().map_or(0, String::len)
        + relays_json.as_ref().map_or(0, String::len)
        + groups_json.as_ref().map_or(0, String::len)
        + node_meta_json.as_ref().map_or(0, String::len)
        + sync_prefs_json.as_ref().map_or(0, String::len);
    if total_uncompressed > MAX_SHARE_ZIP_UNCOMPRESSED_BYTES {
        return Err(CatError::Validation(format!(
            "分享包内容总大小超过 16 MiB 上限（{total_uncompressed} 字节）"
        )));
    }

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o644);

        writer
            .start_file("manifest.json", opts)
            .map_err(|e| CatError::Validation(format!("写入 manifest.json 失败：{e}")))?;
        writer.write_all(manifest_json.as_bytes())?;

        writer
            .start_file("README.md", opts)
            .map_err(|e| CatError::Validation(format!("写入 README.md 失败：{e}")))?;
        writer.write_all(readme_md.as_bytes())?;

        if let Some(ref yaml) = nodes_yaml {
            writer
                .start_file("nodes.yaml", opts)
                .map_err(|e| CatError::Validation(format!("写入 nodes.yaml 失败：{e}")))?;
            writer.write_all(yaml.as_bytes())?;
        }

        if let Some(ref relays) = relays_json {
            writer
                .start_file("relays.mmrelay.json", opts)
                .map_err(|e| CatError::Validation(format!("写入 relays.mmrelay.json 失败：{e}")))?;
            writer.write_all(relays.as_bytes())?;
        }

        if let Some(ref groups) = groups_json {
            writer
                .start_file("groups.json", opts)
                .map_err(|e| CatError::Validation(format!("写入 groups.json 失败：{e}")))?;
            writer.write_all(groups.as_bytes())?;
        }

        if let Some(ref meta) = node_meta_json {
            writer
                .start_file("node_meta.json", opts)
                .map_err(|e| CatError::Validation(format!("写入 node_meta.json 失败：{e}")))?;
            writer.write_all(meta.as_bytes())?;
        }

        if let Some(ref prefs) = sync_prefs_json {
            writer
                .start_file("sync_prefs.json", opts)
                .map_err(|e| CatError::Validation(format!("写入 sync_prefs.json 失败：{e}")))?;
            writer.write_all(prefs.as_bytes())?;
        }

        writer
            .finish()
            .map_err(|e| CatError::Validation(format!("封装分享包 ZIP 失败：{e}")))?;
    }

    Ok((cursor.into_inner(), manifest))
}

/// Atomically write a `catcloud-share/v1` ZIP archive to `target_path`.
pub fn export_share_bundle_zip_file(
    req: &ShareBundleExportRequest,
    target_path: &Path,
) -> CatResult<ShareBundleManifest> {
    export_share_bundle_zip_file_full(req, None, None, None, target_path)
}

/// Atomically write a `catcloud-share/v1` ZIP archive (with optional `groups.json`) to `target_path`.
pub fn export_share_bundle_zip_file_with_groups(
    req: &ShareBundleExportRequest,
    groups_bundle: Option<&ShareGroupsBundle>,
    target_path: &Path,
) -> CatResult<ShareBundleManifest> {
    export_share_bundle_zip_file_full(req, groups_bundle, None, None, target_path)
}

/// Atomically write a complete `catcloud-share/v1` ZIP archive with optional `groups.json`,
/// `node_meta.json`, and `sync_prefs.json` to `target_path`.
pub fn export_share_bundle_zip_file_full(
    req: &ShareBundleExportRequest,
    groups_bundle: Option<&ShareGroupsBundle>,
    node_meta: Option<&ShareNodeMetaBundle>,
    sync_prefs: Option<&ShareSyncPrefsBundle>,
    target_path: &Path,
) -> CatResult<ShareBundleManifest> {
    let (bytes, manifest) =
        export_share_bundle_zip_bytes_full(req, groups_bundle, node_meta, sync_prefs)?;

    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let parent_dir = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent_dir.join(format!(".catcloud-share-{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> CatResult<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&bytes)?;
        f.flush()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(_err) = std::fs::rename(&tmp_path, target_path) {
        // Fallback if target file already exists on platforms where rename does not overwrite.
        let _ = std::fs::remove_file(target_path);
        if let Err(err2) = std::fs::rename(&tmp_path, target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CatError::Io(err2));
        }
    }

    Ok(manifest)
}

/// Preview and validate a `catcloud-share/v1` ZIP archive from disk entirely in memory
/// (never extracts any entry onto disk).
pub fn preview_share_bundle_zip_file(zip_path: &Path) -> CatResult<ShareBundlePreview> {
    let meta = std::fs::metadata(zip_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CatError::NotFound(format!("找不到分享包文件：{}", zip_path.display()))
        } else {
            CatError::Io(e)
        }
    })?;
    if !meta.is_file() {
        return Err(CatError::Validation(format!(
            "路径不是有效的 ZIP 文件：{}",
            zip_path.display()
        )));
    }
    if meta.len() > MAX_SHARE_ZIP_FILE_BYTES {
        return Err(CatError::Security(format!(
            "分享包文件过大（{} 字节，超过安全读取上限）",
            meta.len()
        )));
    }

    let file = File::open(zip_path)?;
    let mut raw = Vec::with_capacity(meta.len().min(MAX_SHARE_ZIP_FILE_BYTES) as usize);
    file.take(MAX_SHARE_ZIP_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)?;
    if (raw.len() as u64) > MAX_SHARE_ZIP_FILE_BYTES {
        return Err(CatError::Security(
            "分享包文件体积超过安全上限，已中止读取".into(),
        ));
    }

    preview_share_bundle_zip_bytes(&raw)
}

/// Preview and validate an in-memory `catcloud-share/v1` ZIP archive without writing to disk.
///
/// Enforces strict ZIP security invariants:
/// - Rejects archives with more than `MAX_SHARE_ZIP_ENTRIES` (32) entries.
/// - Validates every entry via `enclosed_name()` and rejects absolute paths, `..`, backslashes,
///   NUL bytes, Windows drive prefixes, and Unix symlinks (`(mode & 0o170000) == 0o120000`).
/// - Measures actual decompressed bytes via `Read::take(remaining + 1)` to defeat spoofed
///   uncompressed-size headers (Zip Bombs) at `MAX_SHARE_ZIP_UNCOMPRESSED_BYTES` (16 MiB).
/// - Caps parsed nodes at `MAX_SHARE_NODES` (4000).
pub fn preview_share_bundle_zip_bytes(bytes: &[u8]) -> CatResult<ShareBundlePreview> {
    if bytes.is_empty() {
        return Err(CatError::Validation("分享包内容为空".into()));
    }

    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| CatError::Validation(format!("无法解析 ZIP 分享包：{e}")))?;

    if archive.len() > MAX_SHARE_ZIP_ENTRIES {
        return Err(CatError::Security(format!(
            "分享包条目数超限（{} > {MAX_SHARE_ZIP_ENTRIES}），已拒绝解析",
            archive.len()
        )));
    }

    let mut total_uncompressed: usize = 0;
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut nodes_bytes: Option<Vec<u8>> = None;
    let mut relays_bytes: Option<Vec<u8>> = None;
    let mut groups_bytes: Option<Vec<u8>> = None;
    let mut node_meta_bytes: Option<Vec<u8>> = None;
    let mut sync_prefs_bytes: Option<Vec<u8>> = None;
    let mut has_readme = false;
    let mut warnings: Vec<String> = Vec::new();
    let mut seen_top_dirs: HashSet<String> = HashSet::new();

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| CatError::Validation(format!("读取分享包条目 #{idx} 失败：{e}")))?;

        let raw_name = entry.name().to_string();
        let unix_mode = entry.unix_mode();
        let is_symlink_entry = entry.is_symlink()
            || unix_mode.is_some_and(|mode| (mode & UNIX_FILE_TYPE_MASK) == UNIX_SYMLINK_MODE);
        if is_symlink_entry {
            return Err(CatError::Security(format!(
                "分享包包含非法符号链接条目「{raw_name}」，已拒绝解析"
            )));
        }

        let clean_rel_parts = validate_safe_zip_entry_path(&raw_name, entry.enclosed_name())?;
        let is_macos_junk = clean_rel_parts
            .first()
            .is_some_and(|first| first == "__MACOSX")
            || clean_rel_parts
                .last()
                .is_some_and(|file| file.starts_with("._"));
        if is_macos_junk {
            continue;
        }
        if entry.is_dir() {
            if let Some(first) = clean_rel_parts.first() {
                seen_top_dirs.insert(first.clone());
            }
            continue;
        }

        let remaining = MAX_SHARE_ZIP_UNCOMPRESSED_BYTES.saturating_sub(total_uncompressed);
        let mut buf = Vec::new();
        entry
            .take((remaining as u64).saturating_add(1))
            .read_to_end(&mut buf)?;
        if buf.len() > remaining {
            return Err(CatError::Security(
                "分享包实际解压大小超过 16 MiB 安全上限（疑似压缩炸弹），已拒绝解析".into(),
            ));
        }
        total_uncompressed = total_uncompressed.saturating_add(buf.len());

        // Accept root-level files or files nested inside a single wrapper directory.
        let file_name_lower = match clean_rel_parts.as_slice() {
            [file] => file.to_ascii_lowercase(),
            [dir, file] => {
                seen_top_dirs.insert(dir.clone());
                if seen_top_dirs.len() > 1 {
                    warnings.push(format!("已忽略额外目录条目：{raw_name}"));
                    continue;
                }
                file.to_ascii_lowercase()
            }
            _ => {
                warnings.push(format!("已忽略非规范嵌套条目：{raw_name}"));
                continue;
            }
        };

        match file_name_lower.as_str() {
            "manifest.json" => {
                if manifest_bytes.is_some() {
                    return Err(CatError::Security(
                        "分享包包含重复的 manifest.json 条目".into(),
                    ));
                }
                manifest_bytes = Some(buf);
            }
            "nodes.yaml" | "nodes.yml" => {
                if nodes_bytes.is_some() {
                    return Err(CatError::Security(
                        "分享包包含重复的 nodes.yaml 条目".into(),
                    ));
                }
                nodes_bytes = Some(buf);
            }
            "relays.mmrelay.json" => {
                if relays_bytes.is_some() {
                    return Err(CatError::Security(
                        "分享包包含重复的 relays.mmrelay.json 条目".into(),
                    ));
                }
                relays_bytes = Some(buf);
            }
            "groups.json" => {
                if groups_bytes.is_some() {
                    return Err(CatError::Security(
                        "分享包包含重复的 groups.json 条目".into(),
                    ));
                }
                groups_bytes = Some(buf);
            }
            "node_meta.json" => {
                if node_meta_bytes.is_some() {
                    return Err(CatError::Security(
                        "分享包包含重复的 node_meta.json 条目".into(),
                    ));
                }
                node_meta_bytes = Some(buf);
            }
            "sync_prefs.json" => {
                if sync_prefs_bytes.is_some() {
                    return Err(CatError::Security(
                        "分享包包含重复的 sync_prefs.json 条目".into(),
                    ));
                }
                sync_prefs_bytes = Some(buf);
            }
            "readme.md" => {
                has_readme = true;
            }
            _ => {
                warnings.push(format!("已忽略未识别的附加文件：{raw_name}"));
            }
        }
    }

    let manifest_raw = manifest_bytes.ok_or_else(|| {
        CatError::Validation("分享包缺少必需的 manifest.json 清单文件".into())
    })?;
    let manifest_str = std::str::from_utf8(&manifest_raw).map_err(|_| {
        CatError::Validation("manifest.json 不是有效的 UTF-8 编码".into())
    })?;
    let manifest: ShareBundleManifest = serde_json::from_str(manifest_str).map_err(|e| {
        CatError::Validation(format!("manifest.json 格式无效：{e}"))
    })?;
    if manifest.schema.trim() != SHARE_BUNDLE_SCHEMA {
        return Err(CatError::Validation(format!(
            "不支持的分享包 schema「{}」，仅支持「{SHARE_BUNDLE_SCHEMA}」",
            manifest.schema
        )));
    }

    let mut nodes: Vec<ProxyNode> = Vec::new();
    if let Some(raw_nodes) = nodes_bytes {
        let trimmed = std::str::from_utf8(&raw_nodes)
            .map_err(|_| CatError::Validation("nodes.yaml 不是有效的 UTF-8 文本".into()))?
            .trim();
        if !trimmed.is_empty() {
            let parsed = parse_subscription_payload("share_preview", trimmed.as_bytes(), None)?;
            if parsed.nodes.len() > MAX_SHARE_NODES {
                return Err(CatError::Validation(format!(
                    "分享包内节点数量超过上限（{} > {MAX_SHARE_NODES}）",
                    parsed.nodes.len()
                )));
            }
            nodes = parsed.nodes;
            warnings.extend(parsed.warnings);
        }
    }

    let mut relays: Vec<PreAccelRelay> = Vec::new();
    if let Some(raw_relays) = relays_bytes {
        let trimmed = std::str::from_utf8(&raw_relays)
            .map_err(|_| CatError::Validation("relays.mmrelay.json 不是有效的 UTF-8 文本".into()))?
            .trim();
        if !trimmed.is_empty() {
            let bundle = parse_mmrelay_json(trimmed)?;
            relays = bundle.relays;
        }
    }

    let mut groups_bundle: Option<ShareGroupsBundle> = None;
    if let Some(raw_groups) = groups_bytes {
        let trimmed = std::str::from_utf8(&raw_groups)
            .map_err(|_| CatError::Validation("groups.json 不是有效的 UTF-8 文本".into()))?
            .trim();
        if !trimmed.is_empty() {
            let mut parsed_groups: ShareGroupsBundle =
                serde_json::from_str(trimmed).map_err(|e| {
                    CatError::Validation(format!("groups.json 格式无效：{e}"))
                })?;
            if parsed_groups.schema.trim().is_empty() {
                parsed_groups.schema = SHARE_GROUPS_SCHEMA.to_string();
            } else if parsed_groups.schema.trim() != SHARE_GROUPS_SCHEMA {
                return Err(CatError::Validation(format!(
                    "不支持的多选组 schema「{}」，仅支持「{SHARE_GROUPS_SCHEMA}」",
                    parsed_groups.schema
                )));
            }
            groups_bundle = Some(parsed_groups);
        }
    }

    let mut node_meta: Option<ShareNodeMetaBundle> = None;
    if let Some(raw_meta) = node_meta_bytes {
        let trimmed = std::str::from_utf8(&raw_meta)
            .map_err(|_| CatError::Validation("node_meta.json 不是有效的 UTF-8 文本".into()))?
            .trim();
        if !trimmed.is_empty() {
            let mut parsed_meta: ShareNodeMetaBundle =
                serde_json::from_str(trimmed).map_err(|e| {
                    CatError::Validation(format!("node_meta.json 格式无效：{e}"))
                })?;
            if parsed_meta.schema.trim().is_empty() {
                parsed_meta.schema = SHARE_NODE_META_SCHEMA.to_string();
            } else if parsed_meta.schema.trim() != SHARE_NODE_META_SCHEMA {
                return Err(CatError::Validation(format!(
                    "不支持的节点元数据 schema「{}」，仅支持「{SHARE_NODE_META_SCHEMA}」",
                    parsed_meta.schema
                )));
            }
            node_meta = Some(parsed_meta);
        }
    }

    let mut sync_prefs: Option<ShareSyncPrefsBundle> = None;
    if let Some(raw_prefs) = sync_prefs_bytes {
        let trimmed = std::str::from_utf8(&raw_prefs)
            .map_err(|_| CatError::Validation("sync_prefs.json 不是有效的 UTF-8 文本".into()))?
            .trim();
        if !trimmed.is_empty() {
            let mut parsed_prefs: ShareSyncPrefsBundle =
                serde_json::from_str(trimmed).map_err(|e| {
                    CatError::Validation(format!("sync_prefs.json 格式无效：{e}"))
                })?;
            if parsed_prefs.schema.trim().is_empty() {
                parsed_prefs.schema = SHARE_SYNC_PREFS_SCHEMA.to_string();
            } else if parsed_prefs.schema.trim() != SHARE_SYNC_PREFS_SCHEMA {
                return Err(CatError::Validation(format!(
                    "不支持的同步偏好 schema「{}」，仅支持「{SHARE_SYNC_PREFS_SCHEMA}」",
                    parsed_prefs.schema
                )));
            }
            sync_prefs = Some(parsed_prefs);
        }
    }

    if nodes.is_empty() && relays.is_empty() {
        return Err(CatError::Validation(
            "分享包中未包含任何可用节点或国内中转线路".into(),
        ));
    }

    if manifest.node_count != nodes.len() {
        warnings.push(format!(
            "清单声明节点数（{}）与实际解析节点数（{}）不一致，已按实际节点数展示",
            manifest.node_count,
            nodes.len()
        ));
    }
    if manifest.relay_count != relays.len() {
        warnings.push(format!(
            "清单声明中转数（{}）与实际解析中转数（{}）不一致，已按实际中转数展示",
            manifest.relay_count,
            relays.len()
        ));
    }

    Ok(ShareBundlePreview {
        manifest,
        nodes,
        relays,
        warnings,
        has_readme,
        groups_bundle,
        node_meta,
        sync_prefs,
    })
}

/// Check whether the optional `share_clone_identities` sidecar table exists WITHOUT running any DDL
/// so read-only exports and inspections remain strictly side-effect free.
fn share_clone_identities_table_exists(db: &Storage) -> CatResult<bool> {
    let exists: i64 = db.connection().query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'share_clone_identities')",
        [],
        |row| row.get(0),
    )?;
    Ok(exists != 0)
}

fn share_clone_identities_has_logical_role_column(db: &Storage) -> CatResult<bool> {
    let mut stmt = db
        .connection()
        .prepare("PRAGMA table_info(share_clone_identities)")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in rows {
        if col?.eq_ignore_ascii_case("logical_role") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Ensure the lightweight `share_clone_identities` sidecar table (including `logical_role`) exists
/// without bumping `PRAGMA user_version` (100% compatible with SQLite schema v12).
/// Only called on write paths; read-only callers must never trigger DDL.
fn ensure_share_clone_identities_table(db: &Storage) -> CatResult<()> {
    db.with_savepoint("ensure_share_clone_identities", |conn| {
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS share_clone_identities (
                sync_key TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                logical_role TEXT NOT NULL DEFAULT 'clone',
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            ",
        )?;
        let has_role = {
            let mut stmt = conn.prepare("PRAGMA table_info(share_clone_identities)")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
            let mut found = false;
            for col in rows {
                if col?.eq_ignore_ascii_case("logical_role") {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_role {
            conn.execute_batch(
                "
                ALTER TABLE share_clone_identities ADD COLUMN logical_role TEXT NOT NULL DEFAULT '';
                UPDATE share_clone_identities
                    SET logical_role = 'regular_variant'
                    WHERE logical_role = '' AND instr(sync_key, '#var-') > 0;
                UPDATE share_clone_identities
                    SET logical_role = 'clone'
                    WHERE logical_role = '';
                ",
            )?;
        }
        Ok(())
    })
}

fn load_share_clone_identity_records(
    db: &Storage,
) -> CatResult<HashMap<String, PersistedCloneIdentity>> {
    if !share_clone_identities_table_exists(db)? {
        return Ok(HashMap::new());
    }
    let has_role = share_clone_identities_has_logical_role_column(db)?;
    let mut map = HashMap::new();
    if has_role {
        let mut stmt = db
            .connection()
            .prepare("SELECT sync_key, node_id, logical_role FROM share_clone_identities")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        for row in rows {
            let (sk, nid, raw_role) = row?;
            let sk_trimmed = sk.trim();
            let nid_trimmed = nid.trim();
            if !sk_trimmed.is_empty() && !nid_trimmed.is_empty() {
                let logical_role =
                    normalize_logical_role(raw_role.as_deref().unwrap_or(""), sk_trimmed);
                map.insert(
                    sk_trimmed.to_string(),
                    PersistedCloneIdentity {
                        node_id: nid_trimmed.to_string(),
                        logical_role,
                    },
                );
            }
        }
    } else {
        let mut stmt = db
            .connection()
            .prepare("SELECT sync_key, node_id FROM share_clone_identities")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (sk, nid) = row?;
            let sk_trimmed = sk.trim();
            let nid_trimmed = nid.trim();
            if !sk_trimmed.is_empty() && !nid_trimmed.is_empty() {
                let logical_role = normalize_logical_role("", sk_trimmed);
                map.insert(
                    sk_trimmed.to_string(),
                    PersistedCloneIdentity {
                        node_id: nid_trimmed.to_string(),
                        logical_role,
                    },
                );
            }
        }
    }
    Ok(map)
}

fn load_share_clone_identities(db: &Storage) -> CatResult<HashMap<String, String>> {
    Ok(load_share_clone_identity_records(db)?
        .into_iter()
        .map(|(sk, rec)| (sk, rec.node_id))
        .collect())
}

fn load_persisted_sync_keys_by_node_id(
    db: &Storage,
    all_nodes: &[ProxyNode],
) -> CatResult<HashMap<String, (String, String)>> {
    let persisted = load_share_clone_identity_records(db)?;
    if persisted.is_empty() {
        return Ok(HashMap::new());
    }
    let fp_by_node_id: HashMap<&str, String> = all_nodes
        .iter()
        .map(|n| (n.id.trim(), node_dedup_fingerprint(n)))
        .filter(|(id, _)| !id.is_empty())
        .collect();
    let mut pairs: Vec<(String, PersistedCloneIdentity)> = persisted.into_iter().collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut by_node_id: HashMap<String, (String, String)> = HashMap::new();
    for (sk, rec) in pairs {
        if !is_disambiguated_sync_key(&sk) {
            continue;
        }
        let Some(node_fp) = fp_by_node_id.get(rec.node_id.as_str()) else {
            continue;
        };
        if sync_key_matches_fingerprint(&sk, node_fp) {
            by_node_id
                .entry(rec.node_id)
                .or_insert((sk, rec.logical_role));
        }
    }
    Ok(by_node_id)
}

fn upsert_share_clone_identity(
    db: &Storage,
    sync_key: &str,
    node_id: &str,
    logical_role: &str,
) -> CatResult<()> {
    let sk = sync_key.trim();
    let nid = node_id.trim();
    // Strictly forbid writing bare (non-disambiguated) keys into `share_clone_identities` so
    // bare fingerprint references can never masquerade as immutable sidecar identities.
    if sk.is_empty() || nid.is_empty() || !is_disambiguated_sync_key(sk) {
        return Ok(());
    }
    let normalized_role = normalize_logical_role(logical_role, sk);
    ensure_share_clone_identities_table(db)?;
    // Remove stale historical keys bound to the same local row so each node keeps a single clean
    // canonical sidecar identity.
    db.connection().execute(
        "DELETE FROM share_clone_identities WHERE node_id = ?1 AND sync_key != ?2",
        rusqlite::params![nid, sk],
    )?;
    db.connection().execute(
        "
        INSERT INTO share_clone_identities (sync_key, node_id, logical_role, updated_at)
        VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
        ON CONFLICT(sync_key) DO UPDATE SET
            node_id = excluded.node_id,
            logical_role = excluded.logical_role,
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
        ",
        rusqlite::params![sk, nid, normalized_role],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RoutingVertex<'a> {
    Node(&'a str),
    Group(&'a str),
}

/// Unified directed routing dependency graph combining:
/// 1. `Node(u) -> node_chain[u]` (`Node(v)` or `Group(g)`)
/// 2. `Group(g) -> group_members[g]` (static `member_node_ids` including `active_node_id`)
/// 3. `Group(g) -> group_fallbacks[g]` (`fallback_pool_id`)
///
/// Every reachability check traverses all three edge classes uniformly so cross-layer cycles
/// (such as `N1 -> G1 -fallback-> G2 -> N1` or `G1 -fallback-> G2 -> N2 -> G1`) are always caught.
#[derive(Debug, Clone, Default)]
struct UnifiedRoutingGraph {
    node_chain: HashMap<String, ChainDialerTarget>,
    group_members: HashMap<String, Vec<String>>,
    group_fallbacks: HashMap<String, String>,
}

impl UnifiedRoutingGraph {
    /// Build the effective unified dependency graph covering BOTH structured `node.chain_dialer`
    /// bindings AND live legacy `raw_config["dialer-proxy"]` / `dialer_proxy` edges (matching
    /// `ChainResolutionIndex::resolve_effective_target`), alongside group members /
    /// `active_node_id` and group `fallback_pool_id`.
    ///
    /// Aligned with `models/node.rs::validate_full_chain_graph` active-graph semantics: only
    /// enabled nodes, enabled static group members, valid enabled `active_node_id` targets
    /// (excluding built-in `DIRECT`/`REJECT`), and existing `fallback_pool_id` groups participate
    /// in the effective routing graph.
    fn from_db_state(nodes: &[ProxyNode], groups: &[MultiGroup]) -> Self {
        let chain_idx = ChainResolutionIndex::new(nodes, groups);
        let enabled_node_ids: HashSet<&str> = nodes
            .iter()
            .filter(|n| n.enabled)
            .map(|n| n.id.trim())
            .filter(|id| !id.is_empty())
            .collect();
        let group_ids: HashSet<&str> = groups
            .iter()
            .map(|g| g.id.trim())
            .filter(|id| !id.is_empty())
            .collect();
        let mut graph = Self {
            node_chain: HashMap::with_capacity(enabled_node_ids.len()),
            group_members: HashMap::with_capacity(groups.len()),
            group_fallbacks: HashMap::with_capacity(groups.len()),
        };
        for node in nodes {
            if !node.enabled {
                continue;
            }
            let nid = node.id.trim();
            if !nid.is_empty() {
                if let Some(dialer) = chain_idx.resolve_effective_target(node) {
                    let target_active = match &dialer {
                        ChainDialerTarget::Node { node_id } => {
                            enabled_node_ids.contains(node_id.trim())
                        }
                        ChainDialerTarget::Group { group_id } => {
                            group_ids.contains(group_id.trim())
                        }
                    };
                    if target_active {
                        graph.node_chain.insert(nid.to_string(), dialer);
                    }
                }
            }
        }
        for grp in groups {
            let gid = grp.id.trim();
            if gid.is_empty() {
                continue;
            }
            let mut members: Vec<String> = Vec::with_capacity(grp.member_node_ids.len() + 1);
            for mid in &grp.member_node_ids {
                let m = mid.trim();
                if !m.is_empty()
                    && !m.eq_ignore_ascii_case("DIRECT")
                    && !m.eq_ignore_ascii_case("REJECT")
                    && enabled_node_ids.contains(m)
                    && !members.iter().any(|x| x == m)
                {
                    members.push(m.to_string());
                }
            }
            if let Some(ref aid) = grp.active_node_id {
                let a = aid.trim();
                if !a.is_empty()
                    && !a.eq_ignore_ascii_case("DIRECT")
                    && !a.eq_ignore_ascii_case("REJECT")
                    && enabled_node_ids.contains(a)
                    && !members.iter().any(|x| x == a)
                {
                    members.push(a.to_string());
                }
            }
            graph.group_members.insert(gid.to_string(), members);
            if let Some(ref fb) = grp.fallback_pool_id {
                let f = fb.trim();
                if !f.is_empty() && group_ids.contains(f) {
                    graph.group_fallbacks.insert(gid.to_string(), f.to_string());
                }
            }
        }
        graph
    }

    fn add_group_member(&mut self, gid: &str, nid: &str) {
        let g = gid.trim();
        let n = nid.trim();
        if g.is_empty() || n.is_empty() {
            return;
        }
        let entry = self.group_members.entry(g.to_string()).or_default();
        if !entry.iter().any(|m| m == n) {
            entry.push(n.to_string());
        }
    }

    fn set_group_fallback(&mut self, gid: &str, fb_gid: &str) {
        let g = gid.trim();
        let f = fb_gid.trim();
        if !g.is_empty() && !f.is_empty() {
            self.group_fallbacks.insert(g.to_string(), f.to_string());
        }
    }

    fn set_node_chain(&mut self, nid: &str, target: ChainDialerTarget) {
        let n = nid.trim();
        if !n.is_empty() {
            self.node_chain.insert(n.to_string(), target);
        }
    }

    fn remove_node_chain(&mut self, nid: &str) {
        self.node_chain.remove(nid.trim());
    }

    fn stored_group_key(&self, gid: &str) -> Option<&str> {
        self.group_members
            .get_key_value(gid)
            .map(|(k, _)| k.as_str())
            .or_else(|| {
                self.group_fallbacks
                    .get_key_value(gid)
                    .map(|(k, _)| k.as_str())
            })
    }

    fn can_reach(&self, start: RoutingVertex<'_>, target: RoutingVertex<'_>) -> bool {
        if start == target {
            return true;
        }
        let mut visited_nodes: HashSet<&str> = HashSet::new();
        let mut visited_groups: HashSet<&str> = HashSet::new();
        let mut stack: Vec<RoutingVertex<'_>> = Vec::new();
        match start {
            RoutingVertex::Node(n) => {
                if n.is_empty() {
                    return false;
                }
                if let Some((stored, _)) = self.node_chain.get_key_value(n) {
                    visited_nodes.insert(stored.as_str());
                    stack.push(RoutingVertex::Node(stored.as_str()));
                } else {
                    return false;
                }
            }
            RoutingVertex::Group(g) => {
                if g.is_empty() {
                    return false;
                }
                if let Some(stored) = self.stored_group_key(g) {
                    visited_groups.insert(stored);
                    stack.push(RoutingVertex::Group(stored));
                } else {
                    return false;
                }
            }
        }

        while let Some(curr) = stack.pop() {
            match curr {
                RoutingVertex::Node(nid) => {
                    if let Some(edge) = self.node_chain.get(nid) {
                        match edge {
                            ChainDialerTarget::Node { node_id } => {
                                let next_nid = node_id.trim();
                                if next_nid.is_empty() {
                                    continue;
                                }
                                if target == RoutingVertex::Node(next_nid) {
                                    return true;
                                }
                                if let Some((stored, _)) = self.node_chain.get_key_value(next_nid) {
                                    if visited_nodes.insert(stored.as_str()) {
                                        stack.push(RoutingVertex::Node(stored.as_str()));
                                    }
                                }
                            }
                            ChainDialerTarget::Group { group_id } => {
                                let next_gid = group_id.trim();
                                if next_gid.is_empty() {
                                    continue;
                                }
                                if target == RoutingVertex::Group(next_gid) {
                                    return true;
                                }
                                if let Some(stored) = self.stored_group_key(next_gid) {
                                    if visited_groups.insert(stored) {
                                        stack.push(RoutingVertex::Group(stored));
                                    }
                                }
                            }
                        }
                    }
                }
                RoutingVertex::Group(gid) => {
                    if let Some(members) = self.group_members.get(gid) {
                        for mid in members {
                            let m = mid.trim();
                            if m.is_empty() {
                                continue;
                            }
                            if target == RoutingVertex::Node(m) {
                                return true;
                            }
                            if let Some((stored, _)) = self.node_chain.get_key_value(m) {
                                if visited_nodes.insert(stored.as_str()) {
                                    stack.push(RoutingVertex::Node(stored.as_str()));
                                }
                            }
                        }
                    }
                    if let Some(fb_gid) = self.group_fallbacks.get(gid) {
                        let fb = fb_gid.trim();
                        if !fb.is_empty() {
                            if target == RoutingVertex::Group(fb) {
                                return true;
                            }
                            if let Some(stored) = self.stored_group_key(fb) {
                                if visited_groups.insert(stored) {
                                    stack.push(RoutingVertex::Group(stored));
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }

    fn group_can_reach_group(&self, from_gid: &str, target_gid: &str) -> bool {
        let from = from_gid.trim();
        let target = target_gid.trim();
        if from.is_empty() || target.is_empty() {
            return false;
        }
        self.can_reach(RoutingVertex::Group(from), RoutingVertex::Group(target))
    }

    fn node_can_reach_group(&self, from_nid: &str, target_gid: &str) -> bool {
        let from = from_nid.trim();
        let target = target_gid.trim();
        if from.is_empty() || target.is_empty() {
            return false;
        }
        self.can_reach(RoutingVertex::Node(from), RoutingVertex::Group(target))
    }

    fn target_can_reach_node(&self, target: &ChainDialerTarget, origin_nid: &str) -> bool {
        let origin = origin_nid.trim();
        if origin.is_empty() {
            return false;
        }
        match target {
            ChainDialerTarget::Node { node_id } => {
                let start = node_id.trim();
                !start.is_empty()
                    && self.can_reach(RoutingVertex::Node(start), RoutingVertex::Node(origin))
            }
            ChainDialerTarget::Group { group_id } => {
                let start = group_id.trim();
                !start.is_empty()
                    && self.can_reach(RoutingVertex::Group(start), RoutingVertex::Node(origin))
            }
        }
    }

    /// Compute strongly connected components of this effective unified routing graph using
    /// iterative Tarjan's algorithm, returning `(vertices, sorted_adj, scc_id, scc_sizes)`.
    fn compute_tarjan_sccs(&self) -> (Vec<String>, Vec<Vec<usize>>, Vec<usize>, Vec<usize>) {
        let mut raw_edges: Vec<(String, String)> = Vec::new();
        for (nid, target) in &self.node_chain {
            let from_id = nid.trim();
            if from_id.is_empty() {
                continue;
            }
            let from = format!("node:{from_id}");
            match target {
                ChainDialerTarget::Node { node_id } => {
                    let to_id = node_id.trim();
                    if !to_id.is_empty() {
                        raw_edges.push((from, format!("node:{to_id}")));
                    }
                }
                ChainDialerTarget::Group { group_id } => {
                    let to_id = group_id.trim();
                    if !to_id.is_empty() {
                        raw_edges.push((from, format!("group:{to_id}")));
                    }
                }
            }
        }
        for (gid, members) in &self.group_members {
            let from_id = gid.trim();
            if from_id.is_empty() {
                continue;
            }
            let from = format!("group:{from_id}");
            for mid in members {
                let to_id = mid.trim();
                if !to_id.is_empty() {
                    raw_edges.push((from.clone(), format!("node:{to_id}")));
                }
            }
        }
        for (gid, fb_gid) in &self.group_fallbacks {
            let from_id = gid.trim();
            let to_id = fb_gid.trim();
            if !from_id.is_empty() && !to_id.is_empty() {
                raw_edges.push((format!("group:{from_id}"), format!("group:{to_id}")));
            }
        }

        if raw_edges.is_empty() {
            return (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        }

        let mut vertices: Vec<String> = Vec::with_capacity(raw_edges.len() * 2);
        for (u, v) in &raw_edges {
            vertices.push(u.clone());
            vertices.push(v.clone());
        }
        vertices.sort();
        vertices.dedup();

        let id_to_idx: HashMap<&str, usize> = vertices
            .iter()
            .enumerate()
            .map(|(idx, v)| (v.as_str(), idx))
            .collect();
        let n = vertices.len();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (u, v) in &raw_edges {
            if let (Some(&ui), Some(&vi)) = (id_to_idx.get(u.as_str()), id_to_idx.get(v.as_str())) {
                adj[ui].push(vi);
            }
        }
        for neighbors in &mut adj {
            neighbors.sort_unstable();
            neighbors.dedup();
        }

        let mut disc: Vec<Option<usize>> = vec![None; n];
        let mut low: Vec<usize> = vec![0; n];
        let mut on_stack: Vec<bool> = vec![false; n];
        let mut tarjan_stack: Vec<usize> = Vec::new();
        let mut call_stack: Vec<(usize, usize)> = Vec::new();
        let mut next_index: usize = 0;
        let mut scc_id: Vec<usize> = vec![usize::MAX; n];
        let mut scc_sizes: Vec<usize> = Vec::new();

        for start in 0..n {
            if disc[start].is_some() {
                continue;
            }
            disc[start] = Some(next_index);
            low[start] = next_index;
            next_index += 1;
            tarjan_stack.push(start);
            on_stack[start] = true;
            call_stack.push((start, 0));

            while let Some((u, cursor)) = call_stack.last_mut() {
                let u_idx = *u;
                if *cursor < adj[u_idx].len() {
                    let v_idx = adj[u_idx][*cursor];
                    *cursor += 1;
                    if disc[v_idx].is_none() {
                        disc[v_idx] = Some(next_index);
                        low[v_idx] = next_index;
                        next_index += 1;
                        tarjan_stack.push(v_idx);
                        on_stack[v_idx] = true;
                        call_stack.push((v_idx, 0));
                    } else if on_stack[v_idx] {
                        if let Some(v_disc) = disc[v_idx] {
                            low[u_idx] = low[u_idx].min(v_disc);
                        }
                    }
                } else {
                    call_stack.pop();
                    if low[u_idx] == disc[u_idx].unwrap_or(usize::MAX) {
                        let cid = scc_sizes.len();
                        let mut size = 0usize;
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack[w] = false;
                            scc_id[w] = cid;
                            size += 1;
                            if w == u_idx {
                                break;
                            }
                        }
                        scc_sizes.push(size);
                    }
                    if let Some(&(parent_idx, _)) = call_stack.last() {
                        low[parent_idx] = low[parent_idx].min(low[u_idx]);
                    }
                }
            }
        }

        (vertices, adj, scc_id, scc_sizes)
    }

    /// Collect every vertex (`"node:<id>"` or `"group:<id>"`) participating in any directed cycle
    /// (SCC size > 1 or self-loop) within this effective unified routing graph using iterative
    /// Tarjan's strongly connected components algorithm.
    fn cycle_vertices(&self) -> HashSet<String> {
        let (vertices, adj, scc_id, scc_sizes) = self.compute_tarjan_sccs();
        let mut in_cycle: HashSet<String> = HashSet::new();
        for u_idx in 0..vertices.len() {
            let cid = scc_id[u_idx];
            let in_nontrivial_scc = cid < scc_sizes.len() && scc_sizes[cid] > 1;
            if in_nontrivial_scc || adj[u_idx].binary_search(&u_idx).is_ok() {
                in_cycle.insert(vertices[u_idx].clone());
            }
        }
        in_cycle
    }

    /// Collect every effective directed edge `(u, v)` (`"node:<id>"` / `"group:<id>"`) lying
    /// inside a directed cycle — either a self-loop (`u == v`) or an intra-SCC edge where
    /// `scc_id[u] == scc_id[v]` and `scc_sizes[scc_id[u]] > 1`.
    fn cycle_edges(&self) -> HashSet<(String, String)> {
        let (vertices, adj, scc_id, scc_sizes) = self.compute_tarjan_sccs();
        let mut in_cycle_edges: HashSet<(String, String)> = HashSet::new();
        for (u_idx, neighbors) in adj.iter().enumerate() {
            let u_scc = scc_id[u_idx];
            let u_scc_nontrivial = u_scc < scc_sizes.len() && scc_sizes[u_scc] > 1;
            for &v_idx in neighbors {
                if u_idx == v_idx || (u_scc_nontrivial && u_scc == scc_id[v_idx]) {
                    in_cycle_edges.insert((vertices[u_idx].clone(), vertices[v_idx].clone()));
                }
            }
        }
        in_cycle_edges
    }
}

/// Read-only snapshot of every vertex (`"node:<id>"` / `"group:<id>"`) currently lying on any
/// directed cycle in the effective [`UnifiedRoutingGraph`] (structured `chain_dialer`, effective
/// legacy `raw_config["dialer-proxy"]` / `dialer_proxy`, group members / `active_node_id`, and
/// `fallback_pool_id`).
///
/// Retained for backward compatibility; transaction-level import guards prefer
/// [`snapshot_effective_cycle_edges`] to also catch newly rewired or added intra-SCC edges among
/// pre-existing cycle vertices.
pub fn snapshot_effective_cycle_vertices(db: &Storage) -> CatResult<HashSet<String>> {
    let all_nodes = db.list_nodes()?;
    let all_groups = db.list_multi_groups()?;
    let graph = UnifiedRoutingGraph::from_db_state(&all_nodes, &all_groups);
    Ok(graph.cycle_vertices())
}

/// Read-only snapshot of every effective directed edge `(u, v)` (`"node:<id>"` / `"group:<id>"`)
/// currently lying on any directed cycle (self-loop or intra-SCC edge with `scc_size > 1`) in
/// the active [`UnifiedRoutingGraph`].
///
/// Comparing the pre-transaction baseline against the pre-commit final edge set guarantees that
/// even indirect name-uniqueness shifts or rewired edges among already-cyclic vertices can never
/// commit a newly introduced cycle edge while leaving unchanged pre-existing cycle edges
/// undisturbed.
pub fn snapshot_effective_cycle_edges(db: &Storage) -> CatResult<HashSet<(String, String)>> {
    let all_nodes = db.list_nodes()?;
    let all_groups = db.list_multi_groups()?;
    let graph = UnifiedRoutingGraph::from_db_state(&all_nodes, &all_groups);
    Ok(graph.cycle_edges())
}

fn node_chain_directed_edge(nid: &str, target: &ChainDialerTarget) -> Option<(String, String)> {
    let from_id = nid.trim();
    if from_id.is_empty() {
        return None;
    }
    let to_vertex = match target {
        ChainDialerTarget::Node { node_id } => {
            let to_id = node_id.trim();
            if to_id.is_empty() {
                return None;
            }
            format!("node:{to_id}")
        }
        ChainDialerTarget::Group { group_id } => {
            let to_id = group_id.trim();
            if to_id.is_empty() {
                return None;
            }
            format!("group:{to_id}")
        }
    };
    Some((format!("node:{from_id}"), to_vertex))
}

fn backfill_and_audit_imported_chain_cycles_detailed(
    db: &Storage,
    written_node_ids: &HashSet<String>,
    initial_cycle_edges: &HashSet<(String, String)>,
) -> CatResult<(Vec<String>, Vec<String>)> {
    use rusqlite::OptionalExtension as _;

    let scoped_ids: HashSet<String> = written_node_ids
        .iter()
        .map(|id| id.trim().to_string())
        .filter(|id| !id.is_empty())
        .collect();
    if scoped_ids.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    // Record pre-backfill raw legacy `dialer-proxy` declarations for every written node so cycle
    // audit warnings can still cite the original offending declaration even after backfill promoted
    // and stripped it from `raw_json`.
    let mut pre_backfill_legacy_decl: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = db
            .connection()
            .prepare("SELECT raw_json FROM nodes WHERE id = ?1")?;
        for nid in &scoped_ids {
            let raw_opt: Option<String> = stmt
                .query_row(rusqlite::params![nid], |row| row.get::<_, String>(0))
                .optional()?;
            if let Some(raw_json) = raw_opt {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw_json) {
                    if let Some(decl) = extract_legacy_raw_dialer_proxy(&parsed) {
                        pre_backfill_legacy_decl.insert(nid.clone(), decl.to_string());
                    }
                }
            }
        }
    }

    // Exclude written nodes whose current effective outgoing edge already exists verbatim in
    // `initial_cycle_edges` from scoped legacy backfill so pre-existing legacy `dialer-proxy`
    // cycle edges preserved across non-routing updates are not stripped prematurely by
    // `backfill_legacy_chain_dialers_scoped`.
    let backfill_ids: HashSet<String> = if initial_cycle_edges.is_empty() {
        scoped_ids.clone()
    } else {
        let pre_nodes = db.list_nodes()?;
        let pre_groups = db.list_multi_groups()?;
        let pre_graph = UnifiedRoutingGraph::from_db_state(&pre_nodes, &pre_groups);
        scoped_ids
            .iter()
            .filter(|nid| {
                !pre_graph
                    .node_chain
                    .get(nid.as_str())
                    .and_then(|target| node_chain_directed_edge(nid, target))
                    .is_some_and(|edge| initial_cycle_edges.contains(&edge))
            })
            .cloned()
            .collect()
    };

    let bf_warnings = if backfill_ids.is_empty() {
        Vec::new()
    } else {
        db.backfill_legacy_chain_dialers_scoped(Some(&backfill_ids))?
            .warnings
    };

    // ALWAYS run the final effective-graph cycle audit across EVERY node written in this import
    // transaction—even when `bf.backfilled_count == 0`—so cycles closed by an earlier phase OR
    // left live in `raw_config["dialer-proxy"]` (which `ChainResolutionIndex::resolve_effective_target`
    // would otherwise still execute!) are unconditionally neutralized.
    let all_nodes = db.list_nodes()?;
    let all_groups = db.list_multi_groups()?;
    let chain_idx = ChainResolutionIndex::new(&all_nodes, &all_groups);
    let mut graph = UnifiedRoutingGraph::from_db_state(&all_nodes, &all_groups);

    struct WrittenAuditCandidate {
        node_id: String,
        label: String,
        effective_target: Option<ChainDialerTarget>,
        is_legacy_self_loop: bool,
        current_raw_config: serde_json::Value,
        orig_legacy_decl: Option<String>,
    }

    let mut candidates: Vec<WrittenAuditCandidate> = all_nodes
        .iter()
        .filter_map(|n| {
            if !scoped_ids.contains(&n.id) {
                return None;
            }
            let effective_target = graph.node_chain.get(&n.id).cloned();
            let current_legacy = n.legacy_raw_dialer_proxy().map(ToOwned::to_owned);
            let is_legacy_self_loop = n.chain_dialer.is_none()
                && current_legacy.as_deref().is_some_and(|raw_t| {
                    matches!(
                        chain_idx.resolve_legacy_name(&n.id, &n.sub_id, &n.name, raw_t),
                        LegacyDialerResolveResult::SelfReference
                    )
                });
            if effective_target.is_none() && !is_legacy_self_loop {
                return None;
            }
            let label = {
                let t = n.name.trim();
                if t.is_empty() {
                    n.id.clone()
                } else {
                    t.to_string()
                }
            };
            let orig_legacy_decl = current_legacy
                .or_else(|| pre_backfill_legacy_decl.get(&n.id).cloned());
            Some(WrittenAuditCandidate {
                node_id: n.id.clone(),
                label,
                effective_target,
                is_legacy_self_loop,
                current_raw_config: n.raw_config.clone(),
                orig_legacy_decl,
            })
        })
        .collect();
    candidates.sort_by(|a, b| a.node_id.cmp(&b.node_id));

    let mut cycle_warnings: Vec<String> = Vec::new();
    let mut rejected = vec![false; candidates.len()];
    let mut sanitized_snaps: Vec<ChainDialerRollbackSnapshot> = Vec::new();

    // First neutralize any live legacy self-reference `dialer-proxy` on written nodes.
    for (idx, cand) in candidates.iter().enumerate() {
        if cand.is_legacy_self_loop {
            rejected[idx] = true;
            graph.remove_node_chain(&cand.node_id);
            let mut cleaned_raw = cand.current_raw_config.clone();
            strip_raw_dialer_proxy_keys(&mut cleaned_raw);
            sanitized_snaps.push(ChainDialerRollbackSnapshot {
                node_id: cand.node_id.clone(),
                prev_chain_dialer_raw: None,
                prev_raw_json: serde_json::to_string(&cleaned_raw)?,
            });
            let decl_note = cand
                .orig_legacy_decl
                .as_deref()
                .map(|d| format!("（原声明「{d}」）"))
                .unwrap_or_default();
            cycle_warnings.push(format!(
                "已拦截并清除节点「{}」自循环的旧式 dialer-proxy 引用{decl_note}，已还原为普通节点",
                cand.label
            ));
        }
    }

    // Fixed-point elimination across the full effective `UnifiedRoutingGraph`.
    // Respect `initial_cycle_edges`: if a written node's effective outgoing edge already existed
    // verbatim in the pre-transaction cycle baseline (non-routing update preserving its original
    // chain without redirecting/adding a new cycle edge), leave its original `chain_dialer` and
    // `raw_config` intact; only strip newly introduced or redirected cycle edges.
    loop {
        let mut newly_rejected: Vec<usize> = Vec::new();
        for (idx, cand) in candidates.iter().enumerate() {
            if rejected[idx] {
                continue;
            }
            if let Some(ref target) = cand.effective_target {
                if graph.target_can_reach_node(target, &cand.node_id) {
                    let is_preexisting_cycle_edge =
                        node_chain_directed_edge(&cand.node_id, target)
                            .is_some_and(|edge| initial_cycle_edges.contains(&edge));
                    if is_preexisting_cycle_edge {
                        continue;
                    }
                    newly_rejected.push(idx);
                }
            }
        }
        if newly_rejected.is_empty() {
            break;
        }
        for idx in newly_rejected {
            rejected[idx] = true;
            let cand = &candidates[idx];
            graph.remove_node_chain(&cand.node_id);
            let mut cleaned_raw = cand.current_raw_config.clone();
            let stripped_raw = strip_raw_dialer_proxy_keys(&mut cleaned_raw);
            // Set `chain_dialer_target = NULL` AND strip live `dialer-proxy`/`dialer_proxy` keys
            // from `raw_json` so `models::chain_legacy::ChainResolutionIndex::resolve_effective_target`
            // can NEVER resurrect the rejected cycle edge.
            sanitized_snaps.push(ChainDialerRollbackSnapshot {
                node_id: cand.node_id.clone(),
                prev_chain_dialer_raw: None,
                prev_raw_json: serde_json::to_string(&cleaned_raw)?,
            });
            if let Some(ref decl) = cand.orig_legacy_decl {
                cycle_warnings.push(format!(
                    "已拦截并清除节点「{}」会闭合多选组或跨池兜底联合循环依赖的旧式 dialer-proxy 引用（原声明「{decl}」），已还原为普通节点",
                    cand.label
                ));
            } else if stripped_raw {
                cycle_warnings.push(format!(
                    "已拦截并清除节点「{}」会闭合多选组或跨池兜底联合循环依赖的旧式 dialer-proxy 引用，已还原为普通节点",
                    cand.label
                ));
            } else {
                cycle_warnings.push(format!(
                    "已撤销节点「{}」会闭合多选组或跨池兜底联合循环依赖的前置引用，已还原为普通节点",
                    cand.label
                ));
            }
        }
    }

    if !sanitized_snaps.is_empty() {
        db.restore_nodes_chain_dialer_snapshots(&sanitized_snaps)?;
    }

    Ok((bf_warnings, cycle_warnings))
}

/// Run scoped legacy `raw_config["dialer-proxy"]` backfill on `scoped_written_ids` and perform a
/// final `UnifiedRoutingGraph` acyclicity audit respecting the pre-transaction `initial_cycle_edges`
/// baseline: pre-existing historical cycle edges kept verbatim across non-routing updates are
/// preserved untouched, while any newly introduced or redirected cycle edge is stripped immediately
/// inside the active transaction with a clear Chinese warning.
pub fn backfill_and_audit_imported_chain_cycles_with_baseline(
    db: &Storage,
    scoped_written_ids: &HashSet<String>,
    initial_cycle_edges: &HashSet<(String, String)>,
) -> CatResult<Vec<String>> {
    let (mut bf_warnings, cycle_warnings) = backfill_and_audit_imported_chain_cycles_detailed(
        db,
        scoped_written_ids,
        initial_cycle_edges,
    )?;
    for w in cycle_warnings {
        if !bf_warnings.contains(&w) {
            bf_warnings.push(w);
        }
    }
    Ok(bf_warnings)
}

/// Run scoped legacy `raw_config["dialer-proxy"]` backfill on `written_node_ids` and perform a
/// final `UnifiedRoutingGraph` acyclicity audit (covering node `chain_dialer`, group members /
/// `active_node_id`, and group `fallback_pool_id`). Any newly backfilled edge that closes a
/// cross-layer cycle is rolled back immediately inside the active transaction with a Chinese warning.
pub fn backfill_and_audit_imported_chain_cycles(
    db: &Storage,
    written_node_ids: &HashSet<String>,
) -> CatResult<Vec<String>> {
    let empty_baseline: HashSet<(String, String)> = HashSet::new();
    backfill_and_audit_imported_chain_cycles_with_baseline(db, written_node_ids, &empty_baseline)
}

/// Merge imported `catcloud-groups/v1` smart multi-groups into local SQLite storage.
pub fn merge_imported_groups_into_storage(
    db: &Storage,
    groups_bundle: &ShareGroupsBundle,
) -> CatResult<(usize, Vec<String>)> {
    let empty_sk: HashMap<String, String> = HashMap::new();
    merge_imported_groups_into_storage_with_sync_keys(db, groups_bundle, &empty_sk)
}

fn push_unique_warning(warnings: &mut Vec<String>, msg: String) {
    if !warnings.contains(&msg) {
        warnings.push(msg);
    }
}

/// Three-state resolution result for group member and active-node references so explicit
/// `sync_key`s can never silently degrade into bare-fingerprint guesses and legacy bare
/// fingerprints only bind when unambiguous (`count == 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum SyncNodeLookup {
    Unique(String),
    Missing,
    AmbiguousOrRejected(String),
}

/// Merge imported `catcloud-groups/v1` smart multi-groups into local SQLite storage with optional
/// `sync_key -> local_node_id` overrides for disambiguated chain-clone members, enforcing full
/// unified graph acyclicity (`node_chain` + `group_members` + `group_fallbacks`) and strict
/// backfill isolation (defaults to an empty backfill scope so reference maps never grant write
/// permission).
pub fn merge_imported_groups_into_storage_with_sync_keys(
    db: &Storage,
    groups_bundle: &ShareGroupsBundle,
    sync_key_to_node_id: &HashMap<String, String>,
) -> CatResult<(usize, Vec<String>)> {
    let empty_ambiguous: HashSet<String> = HashSet::new();
    let empty_backfill_scope: HashSet<String> = HashSet::new();
    merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
        db,
        groups_bundle,
        sync_key_to_node_id,
        &empty_ambiguous,
        Some(&empty_backfill_scope),
    )
}

/// Extended variant of [`merge_imported_groups_into_storage_with_sync_keys`] that also:
/// 1. Uses strict three-state [`SyncNodeLookup`] resolution: explicit `sync_key`s never fall back
///    to `active_node_fingerprint` or bare `fp_to_node_id`, and legacy bare fingerprints only bind
///    when unambiguous (`count == 1`) and not in `ambiguous_sync_keys`.
/// 2. Accepts an explicit authoritative `backfill_scope_override` (written local node IDs only;
///    defaults to an empty set when `None`) and runs a unified-graph cycle audit after legacy backfill.
pub fn merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
    db: &Storage,
    groups_bundle: &ShareGroupsBundle,
    sync_key_to_node_id: &HashMap<String, String>,
    ambiguous_sync_keys: &HashSet<String>,
    backfill_scope_override: Option<&HashSet<String>>,
) -> CatResult<(usize, Vec<String>)> {
    let mut warnings = Vec::new();
    if groups_bundle.groups.is_empty() {
        return Ok((0, warnings));
    }

    let persisted_identities = load_share_clone_identity_records(db)?;
    let mut nodes = db.list_nodes()?;
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let mut fp_to_node_id: HashMap<String, String> = HashMap::with_capacity(nodes.len());
    let mut fp_enabled: HashMap<String, bool> = HashMap::with_capacity(nodes.len());
    let mut all_fp_counts: HashMap<String, usize> = HashMap::with_capacity(nodes.len());
    let mut existing_node_ids: HashSet<String> = HashSet::with_capacity(nodes.len());
    let mut node_name_by_id: HashMap<String, String> = HashMap::with_capacity(nodes.len());
    let mut node_fp_by_id: HashMap<String, String> = HashMap::with_capacity(nodes.len());
    for node in &nodes {
        existing_node_ids.insert(node.id.clone());
        let label = {
            let trimmed = node.name.trim();
            if trimmed.is_empty() {
                node.id.clone()
            } else {
                trimmed.to_string()
            }
        };
        node_name_by_id.insert(node.id.clone(), label);
        let fp = node_dedup_fingerprint(node);
        node_fp_by_id.insert(node.id.clone(), fp.clone());
        *all_fp_counts.entry(fp.clone()).or_insert(0) += 1;
        let replace = match fp_enabled.get(&fp) {
            None => true,
            Some(&prev_enabled) => !prev_enabled && node.enabled,
        };
        if replace {
            fp_enabled.insert(fp.clone(), node.enabled);
            fp_to_node_id.insert(fp, node.id.clone());
        }
    }

    let resolve_persisted_identity_id = |sync_key: &str| -> Option<String> {
        if !is_disambiguated_sync_key(sync_key) {
            return None;
        }
        let rec = persisted_identities.get(sync_key)?;
        let node_fp = node_fp_by_id.get(&rec.node_id)?;
        if !sync_key_matches_fingerprint(sync_key, node_fp) {
            return None;
        }
        Some(rec.node_id.clone())
    };

    let lookup_explicit_sync_key = |raw_sk: &str| -> SyncNodeLookup {
        let trimmed = raw_sk.trim();
        if trimmed.is_empty() {
            return SyncNodeLookup::Missing;
        }
        if ambiguous_sync_keys.contains(trimmed) {
            return SyncNodeLookup::AmbiguousOrRejected(format!(
                "sync_key「{trimmed}」存在歧义或已被写前拒绝"
            ));
        }
        if let Some(id) = sync_key_to_node_id
            .get(trimmed)
            .filter(|id| existing_node_ids.contains(id.as_str()))
        {
            // Cross-verify that the mapped local row's actual physical fingerprint agrees with
            // `trimmed` so a poisoned/mismatched mapping can never silently bind a different node.
            if node_fp_by_id
                .get(id.as_str())
                .is_some_and(|real_fp| sync_key_matches_fingerprint(trimmed, real_fp))
            {
                return SyncNodeLookup::Unique(id.clone());
            }
            return SyncNodeLookup::AmbiguousOrRejected(format!(
                "sync_key「{trimmed}」映射到的本机节点与实际物理指纹不一致，已拒绝绑定"
            ));
        }
        // Strictly restrict historical sidecar & immutable-hash lookups to disambiguated keys
        // (`#id-` / `#var-` / `#clone:`); never degrade a missed disambiguated key to bare guesses.
        if is_disambiguated_sync_key(trimmed) {
            if let Some(id) = resolve_persisted_identity_id(trimmed) {
                return SyncNodeLookup::Unique(id);
            }
            if parse_immutable_sync_key(trimmed).is_some() {
                return match find_node_by_immutable_sync_key(trimmed, &nodes, None, None) {
                    ImmutableHashMatch::Unique(found) => SyncNodeLookup::Unique(found.id.clone()),
                    ImmutableHashMatch::Ambiguous => SyncNodeLookup::AmbiguousOrRejected(format!(
                        "sync_key「{trimmed}」在本机命中多个同哈希候选节点，存在歧义"
                    )),
                    ImmutableHashMatch::None => SyncNodeLookup::Missing,
                };
            }
            return SyncNodeLookup::Missing;
        }
        // Pure bare key without an authoritative current-batch source: NEVER consult historical
        // sidecar entries; bind ONLY when globally unique (`total_cnt == 1`) across the entire DB.
        let total_cnt = all_fp_counts.get(trimmed).copied().unwrap_or(0);
        if total_cnt > 1 {
            return SyncNodeLookup::AmbiguousOrRejected(format!(
                "sync_key「{trimmed}」未在本次写入映射中命中且本机存在 {total_cnt} 个同指纹候选节点，存在歧义已跳过"
            ));
        }
        if total_cnt == 1 {
            if let Some(id) = fp_to_node_id.get(trimmed) {
                return SyncNodeLookup::Unique(id.clone());
            }
        }
        SyncNodeLookup::Missing
    };

    let lookup_legacy_bare_fingerprint = |raw_fp: &str| -> SyncNodeLookup {
        let trimmed = raw_fp.trim();
        if trimmed.is_empty() {
            return SyncNodeLookup::Missing;
        }
        if ambiguous_sync_keys.contains(trimmed) {
            return SyncNodeLookup::AmbiguousOrRejected(format!(
                "旧裸指纹「{trimmed}」存在歧义或已被写前拒绝"
            ));
        }
        let total_cnt = all_fp_counts.get(trimmed).copied().unwrap_or(0);
        if total_cnt > 1 {
            return SyncNodeLookup::AmbiguousOrRejected(format!(
                "旧裸指纹「{trimmed}」在本机匹配到 {total_cnt} 个同指纹候选节点，存在歧义已跳过以避免盲猜绑定"
            ));
        }
        if total_cnt == 1 {
            // Strictly return the unique real row counted across the database; never substitute
            // via `sync_key_to_node_id` which could redirect to a different physical object.
            if let Some(id) = fp_to_node_id.get(trimmed) {
                return SyncNodeLookup::Unique(id.clone());
            }
        }
        SyncNodeLookup::Missing
    };

    let existing_groups = db.list_multi_groups()?;
    let existing_groups_snapshot = existing_groups.clone();

    let mut working_by_name: HashMap<String, MultiGroup> =
        HashMap::with_capacity(existing_groups.len() + groups_bundle.groups.len());
    let mut group_name_to_id: HashMap<String, String> =
        HashMap::with_capacity(existing_groups.len() + groups_bundle.groups.len());
    let mut used_ids: HashSet<String> = HashSet::with_capacity(existing_groups.len());
    let mut existing_group_ids: HashSet<String> = HashSet::with_capacity(existing_groups.len());
    let mut existed_in_db: HashSet<String> = HashSet::with_capacity(existing_groups.len());
    let mut orig_members_by_name: HashMap<String, HashSet<String>> =
        HashMap::with_capacity(existing_groups.len());
    let mut orig_active_by_name: HashMap<String, Option<String>> =
        HashMap::with_capacity(existing_groups.len());
    let mut orig_fallback_by_name: HashMap<String, Option<String>> =
        HashMap::with_capacity(existing_groups.len());

    for grp in existing_groups {
        used_ids.insert(grp.id.clone());
        existing_group_ids.insert(grp.id.clone());
        let key = grp.name.trim().to_string();
        if !key.is_empty() {
            group_name_to_id
                .entry(key.clone())
                .or_insert_with(|| grp.id.clone());
            existed_in_db.insert(key.clone());
            orig_members_by_name
                .entry(key.clone())
                .or_insert_with(|| grp.member_node_ids.iter().cloned().collect());
            orig_active_by_name
                .entry(key.clone())
                .or_insert_with(|| grp.active_node_id.clone());
            orig_fallback_by_name
                .entry(key.clone())
                .or_insert_with(|| grp.fallback_pool_id.clone());
            working_by_name.entry(key).or_insert(grp);
        }
    }

    struct PreparedGroup<'a> {
        name: String,
        target_id: String,
        record: &'a ShareGroupRecord,
        mapped_member_ids: Vec<String>,
        mapped_fallback_member_ids: Vec<String>,
        mapped_active_node_id: Option<String>,
    }

    let mut prepared: Vec<PreparedGroup<'_>> = Vec::with_capacity(groups_bundle.groups.len());
    for rec in &groups_bundle.groups {
        let trimmed_name = rec.name.trim();
        if trimmed_name.is_empty() {
            push_unique_warning(&mut warnings, "已跳过未命名的多选组记录".to_string());
            continue;
        }

        let mut seen_members = HashSet::new();
        let mut mapped_member_ids: Vec<String> = Vec::new();
        if !rec.member_sync_keys.is_empty() {
            for sk in &rec.member_sync_keys {
                match lookup_explicit_sync_key(sk) {
                    SyncNodeLookup::Unique(nid) => {
                        if seen_members.insert(nid.clone()) {
                            mapped_member_ids.push(nid);
                        }
                    }
                    SyncNodeLookup::AmbiguousOrRejected(reason) => {
                        push_unique_warning(
                            &mut warnings,
                            format!(
                                "已跳过多选组「{trimmed_name}」的歧义或被拒成员引用：{reason}"
                            ),
                        );
                    }
                    SyncNodeLookup::Missing => {}
                }
            }
        } else {
            for fp in &rec.member_fingerprints {
                match lookup_legacy_bare_fingerprint(fp) {
                    SyncNodeLookup::Unique(nid) => {
                        if seen_members.insert(nid.clone()) {
                            mapped_member_ids.push(nid);
                        }
                    }
                    SyncNodeLookup::AmbiguousOrRejected(reason) => {
                        push_unique_warning(
                            &mut warnings,
                            format!(
                                "已跳过多选组「{trimmed_name}」的歧义旧裸指纹成员：{reason}"
                            ),
                        );
                    }
                    SyncNodeLookup::Missing => {}
                }
            }
        }

        if mapped_member_ids.is_empty() && rec.dynamic_filter.is_none() {
            push_unique_warning(
                &mut warnings,
                format!(
                    "已跳过多选组「{trimmed_name}」：无已入库成员节点且未配置动态筛选规则"
                ),
            );
            continue;
        }

        let explicit_active_sk = rec
            .active_node_sync_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let active_lookup = if let Some(sk) = explicit_active_sk {
            // Explicit `active_node_sync_key` MUST NOT `.or_else` back to `active_node_fingerprint`.
            lookup_explicit_sync_key(sk)
        } else if let Some(fp) = rec
            .active_node_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lookup_legacy_bare_fingerprint(fp)
        } else {
            SyncNodeLookup::Missing
        };
        let mapped_active_node_id = match active_lookup {
            SyncNodeLookup::Unique(nid) => {
                (rec.dynamic_filter.is_some() || mapped_member_ids.contains(&nid)).then_some(nid)
            }
            SyncNodeLookup::AmbiguousOrRejected(reason) => {
                push_unique_warning(
                    &mut warnings,
                    format!(
                        "已跳过多选组「{trimmed_name}」的歧义或被拒活动节点引用：{reason}"
                    ),
                );
                None
            }
            SyncNodeLookup::Missing => None,
        };

        let target_id = if let Some(existing_id) = group_name_to_id.get(trimmed_name) {
            existing_id.clone()
        } else {
            let mut candidate = format!(
                "grp-sync-{}",
                &Uuid::new_v4().simple().to_string()[..12]
            );
            while !used_ids.insert(candidate.clone()) {
                candidate = format!(
                    "grp-sync-{}",
                    &Uuid::new_v4().simple().to_string()[..12]
                );
            }
            group_name_to_id.insert(trimmed_name.to_string(), candidate.clone());
            candidate
        };

        let mapped_member_set: HashSet<&str> =
            mapped_member_ids.iter().map(String::as_str).collect();
        let mut seen_fallback_members = HashSet::new();
        let mut mapped_fallback_member_ids: Vec<String> = Vec::new();
        // Strict lockstep contract: when a modern bundle carries explicit `member_sync_keys` or
        // `fallback_member_sync_keys`, NEVER fall back to bare `fallback_member_fingerprints` so
        // same-fingerprint primary clones cannot be misclassified as fallback seats.
        if !rec.member_sync_keys.is_empty() || !rec.fallback_member_sync_keys.is_empty() {
            for sk in &rec.fallback_member_sync_keys {
                if let SyncNodeLookup::Unique(nid) = lookup_explicit_sync_key(sk) {
                    if mapped_member_set.contains(nid.as_str())
                        && seen_fallback_members.insert(nid.clone())
                    {
                        mapped_fallback_member_ids.push(nid);
                    }
                }
            }
        } else {
            for fp in &rec.fallback_member_fingerprints {
                if let SyncNodeLookup::Unique(nid) = lookup_legacy_bare_fingerprint(fp) {
                    if mapped_member_set.contains(nid.as_str())
                        && seen_fallback_members.insert(nid.clone())
                    {
                        mapped_fallback_member_ids.push(nid);
                    }
                }
            }
        }

        prepared.push(PreparedGroup {
            name: trimmed_name.to_string(),
            target_id,
            record: rec,
            mapped_member_ids,
            mapped_fallback_member_ids,
            mapped_active_node_id,
        });
    }

    // Construct the hypothetical post-import group namespace BEFORE evaluating member/active/
    // fallback edges so any unwritten pre-existing legacy node with
    // `raw_config["dialer-proxy"] = "<new_group.name>"` immediately reveals its newly activated
    // effective edge in `UnifiedRoutingGraph` and cannot close a cycle.
    let mut hypothetical_groups: Vec<MultiGroup> = existing_groups_snapshot;
    let mut hypothetical_seen_ids: HashSet<String> = existing_group_ids.clone();
    for item in &prepared {
        if !existed_in_db.contains(&item.name) && hypothetical_seen_ids.insert(item.target_id.clone())
        {
            hypothetical_groups.push(MultiGroup {
                id: item.target_id.clone(),
                name: item.name.clone(),
                ..MultiGroup::default()
            });
        }
    }
    let mut graph = UnifiedRoutingGraph::from_db_state(&nodes, &hypothetical_groups);

    let mut dirty_order: Vec<String> = Vec::new();
    let mut dirty_seen: HashSet<String> = HashSet::new();

    for item in prepared {
        if let Some(existing) = working_by_name.get_mut(&item.name) {
            // Same-name group: union member node IDs while enforcing full unified-graph
            // acyclicity and preserving local mode, policy, and valid local active_node_id.
            let group_id = existing.id.clone();
            let mut member_set: HashSet<String> = existing.member_node_ids.iter().cloned().collect();
            let mut newly_added_members: HashSet<String> = HashSet::new();
            let mut rejected_members: HashSet<String> = HashSet::new();
            for nid in item.mapped_member_ids {
                if member_set.contains(&nid) {
                    continue;
                }
                if graph.node_can_reach_group(&nid, &group_id) {
                    let node_label = node_name_by_id
                        .get(&nid)
                        .map(String::as_str)
                        .unwrap_or(nid.as_str());
                    warnings.push(format!(
                        "已拒绝将节点「{node_label}」加入多选组「{}」：该节点已通过链式代理依赖此多选组，加入会形成循环依赖",
                        item.name
                    ));
                    rejected_members.insert(nid);
                    continue;
                }
                if member_set.insert(nid.clone()) {
                    existing.member_node_ids.push(nid.clone());
                    newly_added_members.insert(nid.clone());
                    graph.add_group_member(&group_id, &nid);
                }
            }
            // Only mark newly merged incoming members as fallback seats, preserving any existing
            // local primary seat identities on same-name group merges.
            for fbid in item.mapped_fallback_member_ids {
                if newly_added_members.contains(&fbid)
                    && !existing.fallback_member_node_ids.contains(&fbid)
                {
                    existing.fallback_member_node_ids.push(fbid);
                }
            }
            existing.normalize_fallback_members();
            let local_active_valid = existing.active_node_id.as_deref().is_some_and(|aid| {
                existing_node_ids.contains(aid)
                    && (existing.dynamic_filter.is_some()
                        || existing.member_node_ids.is_empty()
                        || existing.member_node_ids.iter().any(|m| m == aid))
            });
            if !local_active_valid {
                let candidate_active = item.mapped_active_node_id.filter(|aid| {
                    if rejected_members.contains(aid) {
                        return false;
                    }
                    if !(existing.dynamic_filter.is_some()
                        || existing.member_node_ids.iter().any(|m| m == aid))
                    {
                        return false;
                    }
                    if graph.node_can_reach_group(aid, &group_id) {
                        let node_label = node_name_by_id
                            .get(aid)
                            .map(String::as_str)
                            .unwrap_or(aid.as_str());
                        push_unique_warning(
                            &mut warnings,
                            format!(
                                "已拒绝将节点「{node_label}」设为多选组「{}」的活动节点：该节点已通过链式代理依赖此多选组，设置会形成循环依赖",
                                item.name
                            ),
                        );
                        return false;
                    }
                    true
                });
                existing.active_node_id = candidate_active;
            }
            if let Some(ref aid) = existing.active_node_id {
                graph.add_group_member(&group_id, aid);
            }
            // Validate incoming fallback_pool_id against the full unified graph (including
            // `Group -> member Node -> Group` cross-layer cycles). Always reject & warn on cycles;
            // only apply non-cyclic fallback on a freshly-created same-turn group so existing local
            // group settings are never silently overwritten.
            if existing.fallback_pool_id.is_none() {
                if let Some(fb_name) = item
                    .record
                    .fallback_pool_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some(pid) = group_name_to_id.get(fb_name).cloned() {
                        if graph.group_can_reach_group(&pid, &group_id) {
                            warnings.push(format!(
                                "已忽略多选组「{}」会形成兜底循环的跨池兜底目标「{}」",
                                item.name, fb_name
                            ));
                        } else if !existed_in_db.contains(&item.name) {
                            graph.set_group_fallback(&group_id, &pid);
                            existing.fallback_pool_id = Some(pid);
                        }
                    }
                }
            }
        } else {
            let group_id = item.target_id.clone();
            let mut accepted_members: Vec<String> = Vec::with_capacity(item.mapped_member_ids.len());
            let mut rejected_members: HashSet<String> = HashSet::new();
            for nid in item.mapped_member_ids {
                if graph.node_can_reach_group(&nid, &group_id) {
                    let node_label = node_name_by_id
                        .get(&nid)
                        .map(String::as_str)
                        .unwrap_or(nid.as_str());
                    warnings.push(format!(
                        "已拒绝将节点「{node_label}」加入多选组「{}」：该节点已通过链式代理依赖此多选组，加入会形成循环依赖",
                        item.name
                    ));
                    rejected_members.insert(nid);
                    continue;
                }
                accepted_members.push(nid.clone());
                graph.add_group_member(&group_id, &nid);
            }
            if accepted_members.is_empty() && item.record.dynamic_filter.is_none() {
                continue;
            }

            let accepted_active_node_id = item.mapped_active_node_id.filter(|aid| {
                if rejected_members.contains(aid) {
                    return false;
                }
                if !(item.record.dynamic_filter.is_some()
                    || accepted_members.iter().any(|m| m == aid))
                {
                    return false;
                }
                if graph.node_can_reach_group(aid, &group_id) {
                    let node_label = node_name_by_id
                        .get(aid)
                        .map(String::as_str)
                        .unwrap_or(aid.as_str());
                    push_unique_warning(
                        &mut warnings,
                        format!(
                            "已拒绝将节点「{node_label}」设为多选组「{}」的活动节点：该节点已通过链式代理依赖此多选组，设置会形成循环依赖",
                            item.name
                        ),
                    );
                    return false;
                }
                true
            });
            if let Some(ref aid) = accepted_active_node_id {
                graph.add_group_member(&group_id, aid);
            }

            let fallback_pool_id = if let Some(fb_name) = item
                .record
                .fallback_pool_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match group_name_to_id.get(fb_name).cloned() {
                    Some(pid) => {
                        if graph.group_can_reach_group(&pid, &group_id) {
                            warnings.push(format!(
                                "已忽略多选组「{}」会形成兜底循环的跨池兜底目标「{}」",
                                item.name, fb_name
                            ));
                            None
                        } else {
                            graph.set_group_fallback(&group_id, &pid);
                            Some(pid)
                        }
                    }
                    None => None,
                }
            } else {
                None
            };
            let formula_expr = if item.record.formula_expr.trim().is_empty() {
                DEFAULT_COST_EFFECTIVE_FORMULA.to_string()
            } else {
                item.record.formula_expr.clone()
            };
            let recover_probe_interval_sec = if item.record.recover_probe_interval_sec == 0 {
                120
            } else {
                item.record.recover_probe_interval_sec
            };

            let accepted_set: HashSet<&str> =
                accepted_members.iter().map(String::as_str).collect();
            let accepted_fallback_members: Vec<String> = item
                .mapped_fallback_member_ids
                .into_iter()
                .filter(|nid| accepted_set.contains(nid.as_str()))
                .collect();
            let mut new_group = MultiGroup {
                id: group_id,
                name: item.name.clone(),
                mode: item.record.mode.clone(),
                match_rules: item.record.match_rules.clone(),
                member_node_ids: accepted_members,
                fallback_member_node_ids: accepted_fallback_members,
                dynamic_filter: item.record.dynamic_filter.clone(),
                primary_probe_id: item.record.primary_probe_id.clone(),
                hard_gates: item.record.hard_gates.clone(),
                trigger_rules: item.record.trigger_rules.clone(),
                formula_expr,
                fallback_policy: item.record.fallback_policy.clone(),
                fallback_pool_id,
                escalated_since: None,
                recover_probe_interval_sec,
                switch_mode: item.record.switch_mode.clone(),
                cooldown_sec: item.record.cooldown_sec,
                hysteresis_pct: item.record.hysteresis_pct,
                active_node_id: accepted_active_node_id,
                state: MultiGroupState::Idle,
                independent_routing: item.record.independent_routing,
            };
            new_group.normalize_fallback_members();
            working_by_name.insert(item.name.clone(), new_group);
        }

        if dirty_seen.insert(item.name.clone()) {
            dirty_order.push(item.name);
        }
    }

    // Drop any fallback_pool_id targeting a group that was skipped during cycle rejection.
    let mut valid_persisted_group_ids: HashSet<String> = existing_group_ids.clone();
    for grp in working_by_name.values() {
        valid_persisted_group_ids.insert(grp.id.clone());
    }
    for name in &dirty_order {
        if let Some(grp) = working_by_name.get_mut(name) {
            if let Some(ref fb_id) = grp.fallback_pool_id {
                if !valid_persisted_group_ids.contains(fb_id) {
                    grp.fallback_pool_id = None;
                }
            }
        }
    }

    // Final fixed-point verification against the exact set of groups scheduled to persist (after
    // excluding any skipped empty new groups) so even second-order namespace shifts cannot leave
    // any newly introduced cycle in the effective routing graph.
    loop {
        let final_groups: Vec<MultiGroup> = working_by_name.values().cloned().collect();
        let final_graph = UnifiedRoutingGraph::from_db_state(&nodes, &final_groups);
        let mut changed = false;
        let mut dropped_new_groups: Vec<String> = Vec::new();

        for name in &dirty_order {
            let Some(grp) = working_by_name.get_mut(name) else {
                continue;
            };
            let is_existing = existed_in_db.contains(name);
            let orig_members = orig_members_by_name.get(name);
            let orig_active = orig_active_by_name.get(name).and_then(|o| o.as_deref());
            let orig_fallback = orig_fallback_by_name.get(name).and_then(|o| o.as_deref());

            if let Some(fb_id) = grp.fallback_pool_id.clone() {
                let is_added_fb = !is_existing || orig_fallback != Some(fb_id.as_str());
                if is_added_fb && final_graph.group_can_reach_group(&fb_id, &grp.id) {
                    grp.fallback_pool_id = None;
                    push_unique_warning(
                        &mut warnings,
                        format!(
                            "已忽略多选组「{}」在终态名称空间下会形成兜底循环的跨池兜底目标",
                            grp.name
                        ),
                    );
                    changed = true;
                }
            }

            let group_id = grp.id.clone();
            let group_name = grp.name.clone();
            let mut removed_members: Vec<String> = Vec::new();
            grp.member_node_ids.retain(|mid| {
                let is_added_member =
                    !is_existing || !orig_members.is_some_and(|set| set.contains(mid));
                if is_added_member && final_graph.node_can_reach_group(mid, &group_id) {
                    removed_members.push(mid.clone());
                    false
                } else {
                    true
                }
            });
            for mid in &removed_members {
                let node_label = node_name_by_id
                    .get(mid)
                    .map(String::as_str)
                    .unwrap_or(mid.as_str());
                push_unique_warning(
                    &mut warnings,
                    format!(
                        "已拒绝将节点「{node_label}」加入多选组「{group_name}」：该节点在终态名称空间下通过链式代理依赖此多选组，加入会形成循环依赖"
                    ),
                );
                if grp.active_node_id.as_deref() == Some(mid.as_str()) {
                    grp.active_node_id = None;
                }
                changed = true;
            }
            if !removed_members.is_empty() {
                grp.normalize_fallback_members();
            }

            if let Some(aid) = grp.active_node_id.clone() {
                let is_added_active = !is_existing || orig_active != Some(aid.as_str());
                if is_added_active && final_graph.node_can_reach_group(&aid, &group_id) {
                    let node_label = node_name_by_id
                        .get(&aid)
                        .map(String::as_str)
                        .unwrap_or(aid.as_str());
                    push_unique_warning(
                        &mut warnings,
                        format!(
                            "已拒绝将节点「{node_label}」设为多选组「{group_name}」的活动节点：该节点在终态名称空间下通过链式代理依赖此多选组，设置会形成循环依赖"
                        ),
                    );
                    grp.active_node_id = None;
                    changed = true;
                }
            }

            if !is_existing && grp.member_node_ids.is_empty() && grp.dynamic_filter.is_none() {
                dropped_new_groups.push(name.clone());
            }
        }

        if !dropped_new_groups.is_empty() {
            for drop_name in dropped_new_groups {
                working_by_name.remove(&drop_name);
            }
            let mut surviving_ids: HashSet<String> = existing_group_ids.clone();
            for grp in working_by_name.values() {
                surviving_ids.insert(grp.id.clone());
            }
            for name in &dirty_order {
                if let Some(grp) = working_by_name.get_mut(name) {
                    if let Some(ref fb_id) = grp.fallback_pool_id {
                        if !surviving_ids.contains(fb_id) {
                            grp.fallback_pool_id = None;
                        }
                    }
                }
            }
            changed = true;
        }

        if !changed {
            break;
        }
    }

    let empty_scope: HashSet<String> = HashSet::new();
    let mut saved_count = 0usize;
    for name in &dirty_order {
        if let Some(grp) = working_by_name.get(name) {
            db.upsert_multi_group_with_backfill_scope(grp, Some(&empty_scope))?;
            saved_count += 1;
        }
    }

    let allowed_backfill_ids: HashSet<String> = match backfill_scope_override {
        Some(scope) => scope
            .iter()
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .collect(),
        None => HashSet::new(),
    };
    if !allowed_backfill_ids.is_empty() {
        let empty_baseline: HashSet<(String, String)> = HashSet::new();
        let (_, cycle_warnings) = backfill_and_audit_imported_chain_cycles_detailed(
            db,
            &allowed_backfill_ids,
            &empty_baseline,
        )?;
        warnings.extend(cycle_warnings);
    }

    Ok((saved_count, warnings))
}

/// Partition selected preview nodes into ordinary subscription nodes vs local chain-clone nodes
/// (marked `is_local_clone` in `node_meta.json`) so same-fingerprint clones are persisted into
/// `LOCAL_CHAIN_CLONES_SUB_ID` without being merged away by subscription deduplication.
pub fn partition_imported_nodes_with_meta(
    preview: &ShareBundlePreview,
    selected_node_ids: Option<&HashSet<&str>>,
) -> (
    Vec<(ProxyNode, Option<ShareNodeMetaRecord>)>,
    Vec<(ProxyNode, ShareNodeMetaRecord)>,
) {
    let entries: &[ShareNodeMetaRecord] = preview
        .node_meta
        .as_ref()
        .map(|nm| nm.entries.as_slice())
        .unwrap_or(&[]);

    let mut meta_by_index: HashMap<usize, usize> = HashMap::with_capacity(entries.len());
    let mut meta_by_fp_name: HashMap<(String, String), Vec<usize>> =
        HashMap::with_capacity(entries.len());
    for (pos, entry) in entries.iter().enumerate() {
        meta_by_index.entry(entry.index).or_insert(pos);
        let fp_key = entry.fingerprint.trim();
        let name_key = entry.exported_name.trim();
        if !fp_key.is_empty() && !name_key.is_empty() {
            meta_by_fp_name
                .entry((fp_key.to_string(), name_key.to_string()))
                .or_default()
                .push(pos);
        }
    }

    let mut consumed_meta: HashSet<usize> = HashSet::with_capacity(entries.len());
    let mut regular = Vec::new();
    let mut clones = Vec::new();
    for (idx, node) in preview.nodes.iter().enumerate() {
        let node_fp = node_dedup_fingerprint(node);
        let node_name = node.name.trim();

        // Cross-verify fingerprint (and exported_name when non-empty) before accepting an
        // index-based match so skipped/corrupt rows in `nodes.yaml` can never shift metadata
        // onto the wrong node; fall back strictly to exact `(fingerprint, trimmed_name)`.
        let matched_pos = meta_by_index
            .get(&idx)
            .copied()
            .filter(|&pos| {
                if consumed_meta.contains(&pos) {
                    return false;
                }
                let entry = &entries[pos];
                if entry.fingerprint.trim() != node_fp.as_str() {
                    return false;
                }
                let entry_name = entry.exported_name.trim();
                entry_name.is_empty() || node_name.is_empty() || entry_name == node_name
            })
            .or_else(|| {
                if node_name.is_empty() {
                    return None;
                }
                let lookup_key = (node_fp.clone(), node_name.to_string());
                meta_by_fp_name
                    .get(&lookup_key)
                    .and_then(|list| list.iter().copied().find(|pos| !consumed_meta.contains(pos)))
            });

        let matched_meta = matched_pos.map(|pos| {
            consumed_meta.insert(pos);
            entries[pos].clone()
        });

        if let Some(filter) = selected_node_ids {
            if !filter.contains(node.id.as_str()) {
                continue;
            }
        }

        match matched_meta {
            Some(m) if m.is_local_clone || is_variant_sync_key(&m.sync_key) => {
                clones.push((node.clone(), m));
            }
            other => regular.push((node.clone(), other)),
        }
    }
    (regular, clones)
}

/// Pre-write consistency audit across `node_meta` and partitioned import nodes.
/// Detects every `sync_key` that appears more than once in `node_meta.entries` (or collides
/// within `clone_pairs` / across regular and clone partitions) BEFORE any database write occurs,
/// so ambiguous entries are rejected up front with zero side effects.
pub fn detect_ambiguous_imported_sync_keys(
    node_meta: Option<&ShareNodeMetaBundle>,
    regular_pairs: &[(ProxyNode, Option<ShareNodeMetaRecord>)],
    clone_pairs: &[(ProxyNode, ShareNodeMetaRecord)],
) -> (HashSet<String>, Vec<String>) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    if let Some(nm) = node_meta {
        for entry in &nm.entries {
            let sk = entry.sync_key.trim();
            if !sk.is_empty() {
                *counts.entry(sk.to_string()).or_insert(0) += 1;
            }
        }
    } else {
        for (_, meta_opt) in regular_pairs {
            if let Some(meta) = meta_opt {
                let sk = meta.sync_key.trim();
                if !sk.is_empty() {
                    *counts.entry(sk.to_string()).or_insert(0) += 1;
                }
            }
        }
        for (_, meta) in clone_pairs {
            let sk = meta.sync_key.trim();
            if !sk.is_empty() {
                *counts.entry(sk.to_string()).or_insert(0) += 1;
            }
        }
    }

    let mut clone_counts: HashMap<String, usize> = HashMap::new();
    for (_, meta) in clone_pairs {
        let sk = meta.sync_key.trim();
        if !sk.is_empty() {
            *clone_counts.entry(sk.to_string()).or_insert(0) += 1;
        }
    }
    let regular_sks: HashSet<&str> = regular_pairs
        .iter()
        .filter_map(|(_, meta_opt)| meta_opt.as_ref().map(|m| m.sync_key.trim()))
        .filter(|sk| !sk.is_empty())
        .collect();

    let mut ambiguous: HashSet<String> = HashSet::new();
    for (sk, cnt) in counts {
        if cnt > 1 {
            ambiguous.insert(sk);
        }
    }
    for (sk, cnt) in clone_counts {
        if cnt > 1 || regular_sks.contains(sk.as_str()) {
            ambiguous.insert(sk);
        }
    }

    let mut sorted: Vec<String> = ambiguous.iter().cloned().collect();
    sorted.sort();
    let warnings: Vec<String> = sorted
        .into_iter()
        .map(|sk| {
            format!(
                "节点元数据中存在重复或歧义的 sync_key「{sk}」，已在写前跳过该条目以避免互相覆盖"
            )
        })
        .collect();
    (ambiguous, warnings)
}

/// Result of transaction-scoped pre-write identity & ambiguity validation run BEFORE creating
/// subscriptions or mutating any ordinary/cloned node row.
#[derive(Debug, Clone, Default)]
pub struct ImportedSyncPreflightOutcome {
    /// Unified blacklist of ambiguous/conflicting `sync_key`s and bare fingerprints shared across
    /// ordinary-node filtering, clone persistence, sync-key resolution, group merging, and
    /// `node_meta` replay.
    pub ambiguous_sync_keys: HashSet<String>,
    /// Filtered ordinary `(ProxyNode, Option<ShareNodeMetaRecord>)` entries safe to write.
    pub allowed_regular_pairs: Vec<(ProxyNode, Option<ShareNodeMetaRecord>)>,
    /// Filtered clone/variant `(ProxyNode, ShareNodeMetaRecord)` entries safe to write.
    pub allowed_clone_pairs: Vec<(ProxyNode, ShareNodeMetaRecord)>,
    /// Existing local node IDs inside `target_sub_id` that must NOT be deleted or group-remapped
    /// during `ReplaceLatest` / `MergeDedup` (both approved `#var-` variants claimed for in-place
    /// update during clone replay and rejected/locked variants retained verbatim). Passed to
    /// `Storage::update_subscription_nodes_with_mode_preserving_and_readonly`.
    pub preserved_target_sub_node_ids: HashSet<String>,
    /// Surviving local node IDs across the entire database (inside `target_sub_id`, other ordinary
    /// subscriptions, `LOCAL_CHAIN_CLONES_SUB_ID`, or when creating a brand-new subscription)
    /// corresponding to REJECTED (`ambiguous_sync_keys`, contradictory role, or sidecar conflict)
    /// or locked-subscription entries. Passed to
    /// `Storage::update_subscription_nodes_with_mode_preserving_and_readonly`,
    /// `persist_imported_local_clones_with_guards`, and
    /// `apply_imported_node_meta_into_storage_with_guards` so maintenance passes, clone replay,
    /// and `node_meta` replay afford them hard 0-write read-only protection.
    pub protected_readonly_target_sub_node_ids: HashSet<String>,
    /// Set to `true` when writing into the existing target subscription must be skipped completely
    /// (for example `ReplaceLatest` would otherwise delete/squash ambiguous or conflicting rows).
    pub skip_regular_subscription_write: bool,
    /// Clear Chinese diagnostic warnings emitted during preflight checks.
    pub warnings: Vec<String>,
}

fn load_locked_ordinary_subscription_ids(db: &Storage) -> CatResult<HashSet<String>> {
    Ok(db
        .list_subscriptions()?
        .into_iter()
        .filter(|s| s.nodes_locked && s.id != LOCAL_CHAIN_CLONES_SUB_ID)
        .map(|s| s.id)
        .collect())
}

/// Outcome returned by [`persist_imported_local_clones_with_ambiguity`].
#[derive(Debug, Clone, Default)]
pub struct PersistImportedClonesResult {
    pub persisted_count: usize,
    pub sync_key_to_node_id: HashMap<String, String>,
    /// Authoritative set of local node IDs that actually executed `db.upsert_node(...)` in this
    /// call (including any legacy/empty-key clones), strictly decoupled from reference lookup maps.
    pub written_clone_ids: HashSet<String>,
    pub warnings: Vec<String>,
}

/// Transaction-scoped pre-write identity, sidecar conflict, and bare-fingerprint ambiguity gate.
///
/// MUST execute inside the atomic import transaction BEFORE creating any subscription or writing
/// any ordinary/cloned node row:
/// 1. Collects all duplicate/conflicting `sync_key`s across `node_meta`, ordinary, and clone
///    entries, plus disambiguated keys whose embedded base fingerprint contradicts the actual node.
/// 2. Reads existing `share_clone_identities` strictly read-only (zero DDL) and blocks any entry
///    attempting to rebind an existing live sidecar `sync_key` onto a different physical fingerprint.
/// 3. Detects legacy bare-fingerprint ambiguity whenever the target subscription already contains
///    `>= 2` same-fingerprint ordinary rows; under `ReplaceLatest`, refuses to squash/delete the
///    existing subscription whenever the target already has duplicate-fingerprint rows or any
///    ordinary entry failed preflight validation.
pub fn preflight_imported_sync_identities(
    db: &Storage,
    node_meta: Option<&ShareNodeMetaBundle>,
    regular_pairs: &[(ProxyNode, Option<ShareNodeMetaRecord>)],
    clone_pairs: &[(ProxyNode, ShareNodeMetaRecord)],
    target_sub_id: Option<&str>,
    update_mode: Option<SubscriptionUpdateMode>,
) -> CatResult<ImportedSyncPreflightOutcome> {
    let mut out = ImportedSyncPreflightOutcome::default();

    // 1. Collect intra-bundle duplicate/colliding sync_keys across node_meta, regular, and clones.
    let (detected_ambig, detected_warns) =
        detect_ambiguous_imported_sync_keys(node_meta, regular_pairs, clone_pairs);
    out.ambiguous_sync_keys.extend(detected_ambig);
    for w in detected_warns {
        push_unique_warning(&mut out.warnings, w);
    }

    // Also catch collisions within `regular_pairs` themselves (including bare implicit keys
    // colliding with explicit clone/regular keys), contradictory role declarations
    // (`is_local_clone` vs `#var-`/`#id-`/`#clone:`), and ANY non-empty `sync_key` (both
    // disambiguated and bare!) whose fingerprint disagrees with the node's actual physical fingerprint.
    let mut had_rejected_regular = false;
    let mut regular_effective_counts: HashMap<String, usize> = HashMap::new();
    let mut regular_fps: HashSet<String> = HashSet::with_capacity(regular_pairs.len());
    let mut paired_meta_keys: HashSet<(usize, &str)> =
        HashSet::with_capacity(regular_pairs.len() + clone_pairs.len());
    let mut warned_contradictory_sks: HashSet<String> = HashSet::new();
    let clone_sks: HashSet<&str> = clone_pairs
        .iter()
        .map(|(_, m)| m.sync_key.trim())
        .filter(|s| !s.is_empty())
        .collect();
    for (_, meta) in clone_pairs {
        let sk = meta.sync_key.trim();
        if !sk.is_empty() {
            paired_meta_keys.insert((meta.index, sk));
        }
    }
    for (node, meta_opt) in regular_pairs {
        let fp = node_dedup_fingerprint(node);
        regular_fps.insert(fp.clone());
        let declared_sk = meta_opt
            .as_ref()
            .map(|m| m.sync_key.trim())
            .filter(|s| !s.is_empty());
        if let Some(sk) = declared_sk {
            *regular_effective_counts.entry(sk.to_string()).or_insert(0) += 1;
            if let Some(meta) = meta_opt.as_ref() {
                paired_meta_keys.insert((meta.index, sk));
                if classify_imported_sync_role(meta.is_local_clone, sk).is_contradictory {
                    out.ambiguous_sync_keys.insert(sk.to_string());
                    if warned_contradictory_sks.insert(sk.to_string()) {
                        push_unique_warning(
                            &mut out.warnings,
                            format_contradictory_sync_role_warning(
                                &node.name,
                                meta.is_local_clone,
                                sk,
                            ),
                        );
                    }
                }
            }
            if !sync_key_matches_fingerprint(sk, &fp) {
                out.ambiguous_sync_keys.insert(sk.to_string());
                push_unique_warning(
                    &mut out.warnings,
                    format!(
                        "普通节点「{}」的 sync_key「{sk}」与节点实际物理指纹不一致，已在写前跳过",
                        node.name.trim()
                    ),
                );
            }
        } else {
            // Also count implicit bare fingerprint keys (`meta = None`) so same-batch collisions
            // between implicit bare entries and explicit bare-key entries are caught before write.
            *regular_effective_counts.entry(fp.clone()).or_insert(0) += 1;
            if clone_sks.contains(fp.as_str()) {
                out.ambiguous_sync_keys.insert(fp.clone());
                push_unique_warning(
                    &mut out.warnings,
                    format!(
                        "普通节点「{}」的裸指纹「{fp}」与克隆条目 sync_key 冲突，已在写前跳过",
                        node.name.trim()
                    ),
                );
            }
        }
    }
    for (sk, cnt) in regular_effective_counts {
        if cnt > 1 {
            out.ambiguous_sync_keys.insert(sk.clone());
            push_unique_warning(
                &mut out.warnings,
                format!(
                    "普通节点列表中存在重复的 sync_key「{sk}」，已在写前跳过该条目以避免互相覆盖"
                ),
            );
        }
    }
    for (node, meta) in clone_pairs {
        let sk = meta.sync_key.trim();
        if !sk.is_empty() {
            let fp = node_dedup_fingerprint(node);
            if !sync_key_matches_fingerprint(sk, &fp) {
                out.ambiguous_sync_keys.insert(sk.to_string());
                push_unique_warning(
                    &mut out.warnings,
                    format!(
                        "克隆节点「{}」的 sync_key「{sk}」与节点实际物理指纹不一致，已在写前跳过",
                        node.name.trim()
                    ),
                );
            }
        }
    }
    let mut unmatched_contradictory_meta_fps: Vec<(&str, Option<&str>)> = Vec::new();
    let total_node_meta_entries = node_meta.map(|nm| nm.entries.len()).unwrap_or(0);
    if let Some(nm) = node_meta {
        for entry in &nm.entries {
            let sk = entry.sync_key.trim();
            let fp = entry.fingerprint.trim();
            if !sk.is_empty()
                && classify_imported_sync_role(entry.is_local_clone, sk).is_contradictory
            {
                out.ambiguous_sync_keys.insert(sk.to_string());
                if !paired_meta_keys.contains(&(entry.index, sk)) {
                    unmatched_contradictory_meta_fps.push((fp, sync_key_base_fingerprint(sk)));
                }
                if warned_contradictory_sks.insert(sk.to_string()) {
                    push_unique_warning(
                        &mut out.warnings,
                        format_contradictory_sync_role_warning(
                            &entry.exported_name,
                            entry.is_local_clone,
                            sk,
                        ),
                    );
                }
            }
            if !sk.is_empty() && !fp.is_empty() && !sync_key_matches_fingerprint(sk, fp) {
                out.ambiguous_sync_keys.insert(sk.to_string());
                push_unique_warning(
                    &mut out.warnings,
                    format!(
                        "节点元数据条目「{}」的 sync_key「{sk}」与声明物理指纹不一致，已在写前跳过",
                        entry.exported_name.trim()
                    ),
                );
            }
        }
    }

    // 2. Read-only DB snapshots: surviving nodes, locked ordinary subscriptions, and existing
    //    `share_clone_identities` (strictly zero DDL).
    let mut all_nodes = db.list_nodes()?;
    all_nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let locked_sub_ids = load_locked_ordinary_subscription_ids(db)?;
    let mut all_node_by_id: HashMap<&str, &ProxyNode> = HashMap::with_capacity(all_nodes.len());
    let mut all_node_fp_by_id: HashMap<&str, String> = HashMap::with_capacity(all_nodes.len());
    let scoped_sub_id = target_sub_id.map(str::trim).filter(|s| !s.is_empty());
    let mut target_sub_node_count = 0usize;
    let mut target_sub_fp_counts: HashMap<String, usize> = HashMap::new();
    for node in &all_nodes {
        let fp = node_dedup_fingerprint(node);
        let nid = node.id.trim();
        if !nid.is_empty() {
            all_node_by_id.insert(nid, node);
            all_node_fp_by_id.insert(nid, fp.clone());
        }
        if let Some(sid) = scoped_sub_id {
            if node.sub_id == sid && node.sub_id != LOCAL_CHAIN_CLONES_SUB_ID {
                target_sub_node_count += 1;
                *target_sub_fp_counts.entry(fp).or_insert(0) += 1;
            }
        }
    }

    // Guard against unmatched contradictory `node_meta` declarations that failed pairing during
    // `partition_imported_nodes_with_meta` (for example tampered `exported_name` or shifted
    // `index`), which could otherwise silently downgrade an ordinary node to `(node, None)` and
    // trigger destructive `ReplaceLatest` deletion. Legacy bundles without `node_meta` and
    // unrelated entries explicitly deselected by the user remain unaffected.
    if !unmatched_contradictory_meta_fps.is_empty() {
        let has_unpaired_regular_node = regular_pairs.iter().any(|(_, m)| m.is_none());
        let selected_covers_all_meta =
            regular_pairs.len() + clone_pairs.len() >= total_node_meta_entries;
        let matches_regular_or_target = unmatched_contradictory_meta_fps.iter().any(|(fp, base)| {
            let fp_hit = !fp.is_empty()
                && (regular_fps.contains(*fp) || target_sub_fp_counts.contains_key(*fp));
            let base_hit = base.is_some_and(|b| {
                !b.is_empty() && (regular_fps.contains(b) || target_sub_fp_counts.contains_key(b))
            });
            fp_hit || base_hit
        });
        if has_unpaired_regular_node || selected_covers_all_meta || matches_regular_or_target {
            had_rejected_regular = true;
        }
    }

    let persisted_records = load_share_clone_identity_records(db)?;
    if !persisted_records.is_empty() {
        let check_sidecar_conflict =
            |sk: &str, entry_fp: &str, label: &str, ambig: &mut HashSet<String>, warns: &mut Vec<String>| {
                if sk.is_empty() || entry_fp.is_empty() || !is_disambiguated_sync_key(sk) {
                    return;
                }
                if let Some(old_rec) = persisted_records.get(sk) {
                    if let Some(old_fp) = all_node_fp_by_id.get(old_rec.node_id.as_str()) {
                        if old_fp.as_str() != entry_fp {
                            ambig.insert(sk.to_string());
                            push_unique_warning(
                                warns,
                                format!(
                                    "同步键 sync_key「{sk}」（条目「{label}」）已绑定到本机存活节点「{}」，但物理指纹不一致，已在写前拦截重绑并保持既有映射不变",
                                    old_rec.node_id
                                ),
                            );
                        }
                    }
                }
            };

        for (node, meta_opt) in regular_pairs {
            if let Some(meta) = meta_opt {
                let sk = meta.sync_key.trim();
                if !sk.is_empty() {
                    let fp = node_dedup_fingerprint(node);
                    check_sidecar_conflict(
                        sk,
                        &fp,
                        node.name.trim(),
                        &mut out.ambiguous_sync_keys,
                        &mut out.warnings,
                    );
                }
            }
        }
        for (node, meta) in clone_pairs {
            let sk = meta.sync_key.trim();
            if !sk.is_empty() {
                let fp = node_dedup_fingerprint(node);
                check_sidecar_conflict(
                    sk,
                    &fp,
                    node.name.trim(),
                    &mut out.ambiguous_sync_keys,
                    &mut out.warnings,
                );
            }
        }
        if let Some(nm) = node_meta {
            for entry in &nm.entries {
                let sk = entry.sync_key.trim();
                let fp = entry.fingerprint.trim();
                if !sk.is_empty() && !fp.is_empty() {
                    check_sidecar_conflict(
                        sk,
                        fp,
                        entry.exported_name.trim(),
                        &mut out.ambiguous_sync_keys,
                        &mut out.warnings,
                    );
                }
            }
        }
    }

    // 3. Target-subscription bare-fingerprint ambiguity check.
    if scoped_sub_id.is_some() && target_sub_node_count > 0 {
        for (node, meta_opt) in regular_pairs {
            let fp = node_dedup_fingerprint(node);
            let declared_sk = meta_opt
                .as_ref()
                .map(|m| m.sync_key.trim())
                .filter(|s| !s.is_empty());
            let is_bare_entry = declared_sk.is_none_or(|sk| !is_disambiguated_sync_key(sk));
            let dup_cnt = target_sub_fp_counts.get(&fp).copied().unwrap_or(0);
            if is_bare_entry && dup_cnt >= 2 {
                out.ambiguous_sync_keys.insert(fp.clone());
                if let Some(sk) = declared_sk {
                    out.ambiguous_sync_keys.insert(sk.to_string());
                }
                push_unique_warning(
                    &mut out.warnings,
                    format!(
                        "旧裸指纹节点「{}」在目标订阅内已存在 {dup_cnt} 个同指纹节点，存在歧义，已在写前跳过以避免误覆盖",
                        node.name.trim()
                    ),
                );
            }
        }
    }

    // Read-only pre-claim pass for `clone_pairs`:
    // 1. Strictly distinguish "forbid update" from "allow ReplaceLatest deletion/remapping": even
    //    when a `clone_pairs` entry is already blacklisted in `out.ambiguous_sync_keys`, resolve
    //    its surviving local original row read-only and protect any uniquely matched `target_sub_id`
    //    row in `preserved_target_sub_node_ids` (or reject the whole `ReplaceLatest` replacement
    //    atomically via `had_rejected_regular = true` if ownership of a logical regular variant
    //    cannot be uniquely determined).
    // 2. Respect `nodes_locked` on pre-existing ordinary subscriptions — NEVER allow reclaiming
    //    and overwriting a locked ordinary subscription row or its sidecar identity.
    // 3. Compute `preserved_target_sub_node_ids` for approved entries claiming an unlocked row
    //    inside `target_sub_id` so `ReplaceLatest` preserves that row and its local group refs.
    let mut claimed_by_other_sync_key: HashMap<String, HashSet<String>> = HashMap::new();
    for (sk, rec) in &persisted_records {
        if is_disambiguated_sync_key(sk) && all_node_by_id.contains_key(rec.node_id.as_str()) {
            claimed_by_other_sync_key
                .entry(rec.node_id.clone())
                .or_default()
                .insert(sk.clone());
        }
    }
    let mut pre_claimed_ids: HashSet<String> = HashSet::with_capacity(clone_pairs.len());
    let mut rejected_resolved_by_sk: HashMap<String, String> = HashMap::new();
    for pair in clone_pairs {
        let sk = pair.1.sync_key.trim();
        let fp = node_dedup_fingerprint(&pair.0);
        let role = classify_imported_sync_role(pair.1.is_local_clone, sk);
        let is_logical_regular_variant = role.is_logical_regular_variant;

        if role.is_contradictory {
            if !sk.is_empty() {
                out.ambiguous_sync_keys.insert(sk.to_string());
            }
            had_rejected_regular = true;
            if !sk.is_empty() && warned_contradictory_sks.insert(sk.to_string()) {
                let label = pair
                    .1
                    .raw_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| pair.0.name.trim());
                push_unique_warning(
                    &mut out.warnings,
                    format_contradictory_sync_role_warning(label, pair.1.is_local_clone, sk),
                );
            }
        }

        if !sk.is_empty() && out.ambiguous_sync_keys.contains(sk) {
            let mut resolved_orig: Option<&ProxyNode> = None;
            let mut ambiguous_hash = false;
            if let Some(prev_id) = rejected_resolved_by_sk.get(sk) {
                resolved_orig = all_node_by_id.get(prev_id.as_str()).copied();
            } else {
                if is_disambiguated_sync_key(sk) {
                    if let Some(bound_rec) = persisted_records.get(sk) {
                        if let Some(&ex) = all_node_by_id.get(bound_rec.node_id.as_str()) {
                            // Unconditionally protect any live sidecar-bound row across the entire
                            // DB (including `LOCAL_CHAIN_CLONES_SUB_ID`, other subscriptions, and
                            // new-subscription imports), even on sidecar fingerprint mismatch.
                            out.protected_readonly_target_sub_node_ids
                                .insert(ex.id.clone());
                            if all_node_fp_by_id
                                .get(ex.id.as_str())
                                .is_some_and(|ex_fp| sync_key_matches_fingerprint(sk, ex_fp))
                            {
                                resolved_orig = Some(ex);
                            }
                        }
                    }
                }
                if resolved_orig.is_none() && parse_immutable_sync_key(sk).is_some() {
                    match find_node_by_immutable_sync_key(
                        sk,
                        &all_nodes,
                        None,
                        Some(&claimed_by_other_sync_key),
                    ) {
                        ImmutableHashMatch::Unique(found) => {
                            resolved_orig = Some(found);
                        }
                        ImmutableHashMatch::Ambiguous => {
                            ambiguous_hash = true;
                        }
                        ImmutableHashMatch::None => {}
                    }
                }
                if let Some(orig) = resolved_orig {
                    pre_claimed_ids.insert(orig.id.clone());
                    rejected_resolved_by_sk.insert(sk.to_string(), orig.id.clone());
                }
            }

            if ambiguous_hash {
                if is_logical_regular_variant || scoped_sub_id.is_some() {
                    had_rejected_regular = true;
                }
            } else if let Some(orig) = resolved_orig {
                let in_target_sub = scoped_sub_id.is_some_and(|sid| orig.sub_id == sid);
                out.protected_readonly_target_sub_node_ids
                    .insert(orig.id.clone());
                if in_target_sub {
                    out.preserved_target_sub_node_ids.insert(orig.id.clone());
                }
                if is_logical_regular_variant && !sync_key_matches_fingerprint(sk, &fp) {
                    let orig_fp = all_node_fp_by_id.get(orig.id.as_str()).map(String::as_str);
                    let target_fp_cnt = target_sub_fp_counts.get(&fp).copied().unwrap_or(0);
                    if !in_target_sub || (target_fp_cnt > 0 && orig_fp != Some(fp.as_str())) {
                        had_rejected_regular = true;
                    }
                }
            } else if is_logical_regular_variant {
                had_rejected_regular = true;
            }
            continue;
        }

        let mut matched_orig: Option<&ProxyNode> = None;
        if is_disambiguated_sync_key(sk) {
            if let Some(bound_rec) = persisted_records.get(sk) {
                if !pre_claimed_ids.contains(&bound_rec.node_id) {
                    if let Some(&ex) = all_node_by_id.get(bound_rec.node_id.as_str()) {
                        if all_node_fp_by_id
                            .get(ex.id.as_str())
                            .is_some_and(|ex_fp| ex_fp == &fp)
                        {
                            matched_orig = Some(ex);
                        }
                    }
                }
            }
        }
        if matched_orig.is_none() && parse_immutable_sync_key(sk).is_some() {
            match find_node_by_immutable_sync_key(
                sk,
                &all_nodes,
                Some(&pre_claimed_ids),
                Some(&claimed_by_other_sync_key),
            ) {
                ImmutableHashMatch::Unique(found) => {
                    matched_orig = Some(found);
                }
                ImmutableHashMatch::Ambiguous => {
                    out.ambiguous_sync_keys.insert(sk.to_string());
                    if is_logical_regular_variant || scoped_sub_id.is_some() {
                        had_rejected_regular = true;
                    }
                    push_unique_warning(
                        &mut out.warnings,
                        format!(
                            "同步键 sync_key「{sk}」在本机命中多个同哈希候选节点，存在歧义已在写前跳过"
                        ),
                    );
                    continue;
                }
                ImmutableHashMatch::None => {}
            }
        }

        if let Some(orig) = matched_orig {
            pre_claimed_ids.insert(orig.id.clone());
            if orig.sub_id != LOCAL_CHAIN_CLONES_SUB_ID && locked_sub_ids.contains(&orig.sub_id) {
                out.protected_readonly_target_sub_node_ids
                    .insert(orig.id.clone());
                if scoped_sub_id.is_some_and(|sid| orig.sub_id == sid) {
                    out.preserved_target_sub_node_ids.insert(orig.id.clone());
                }
                let label = pair
                    .1
                    .raw_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| pair.0.name.trim());
                push_unique_warning(
                    &mut out.warnings,
                    format!(
                        "同步条目「{label}」（sync_key「{sk}」）命中的本机原订阅行「{}」所属订阅已锁定节点，已跳过覆盖写入与侧表修改并保留原行不变",
                        orig.id
                    ),
                );
                continue;
            }
            if scoped_sub_id.is_some_and(|sid| orig.sub_id == sid) {
                out.preserved_target_sub_node_ids.insert(orig.id.clone());
            }
        }
        out.allowed_clone_pairs.push(pair.clone());
    }

    // Filter ordinary entries using the unified preflight blacklist.
    for pair in regular_pairs {
        let (node, meta_opt) = pair;
        let fp = node_dedup_fingerprint(node);
        let declared_sk = meta_opt
            .as_ref()
            .map(|m| m.sync_key.trim())
            .filter(|s| !s.is_empty());
        let is_bare_entry = declared_sk.is_none_or(|sk| !is_disambiguated_sync_key(sk));
        let rejected = declared_sk.is_some_and(|sk| out.ambiguous_sync_keys.contains(sk))
            || (is_bare_entry && out.ambiguous_sync_keys.contains(&fp));
        if rejected {
            had_rejected_regular = true;
            if let Some(sk) = declared_sk {
                if is_disambiguated_sync_key(sk) {
                    let mut resolved_orig: Option<&ProxyNode> = None;
                    if let Some(bound_rec) = persisted_records.get(sk) {
                        if let Some(&ex) = all_node_by_id.get(bound_rec.node_id.as_str()) {
                            out.protected_readonly_target_sub_node_ids
                                .insert(ex.id.clone());
                            if all_node_fp_by_id
                                .get(ex.id.as_str())
                                .is_some_and(|ex_fp| sync_key_matches_fingerprint(sk, ex_fp))
                            {
                                resolved_orig = Some(ex);
                            }
                        }
                    }
                    if resolved_orig.is_none() && parse_immutable_sync_key(sk).is_some() {
                        if let ImmutableHashMatch::Unique(found) = find_node_by_immutable_sync_key(
                            sk,
                            &all_nodes,
                            None,
                            Some(&claimed_by_other_sync_key),
                        ) {
                            resolved_orig = Some(found);
                        }
                    }
                    if let Some(orig) = resolved_orig {
                        out.protected_readonly_target_sub_node_ids
                            .insert(orig.id.clone());
                        if scoped_sub_id.is_some_and(|sid| orig.sub_id == sid) {
                            out.preserved_target_sub_node_ids.insert(orig.id.clone());
                        }
                    }
                }
            }
            continue;
        }
        out.allowed_regular_pairs.push(pair.clone());
    }

    // 4. `ReplaceLatest` protection: NEVER delete/squash an existing target subscription when the
    //    target already has unpreserved duplicate-fingerprint rows (or duplicate rows touched by
    //    `regular_pairs`) OR any ordinary entry failed ambiguity check.
    if scoped_sub_id.is_some()
        && update_mode == Some(SubscriptionUpdateMode::ReplaceLatest)
        && !regular_pairs.is_empty()
        && target_sub_node_count > 0
    {
        let mut unpreserved_target_sub_fp_counts: HashMap<String, usize> = HashMap::new();
        for node in &all_nodes {
            if let Some(sid) = scoped_sub_id {
                if node.sub_id == sid
                    && node.sub_id != LOCAL_CHAIN_CLONES_SUB_ID
                    && !out.preserved_target_sub_node_ids.contains(&node.id)
                {
                    if let Some(fp) = all_node_fp_by_id.get(node.id.as_str()) {
                        *unpreserved_target_sub_fp_counts
                            .entry(fp.clone())
                            .or_insert(0) += 1;
                    }
                }
            }
        }
        let dup_target_fps: Vec<String> = target_sub_fp_counts
            .iter()
            .filter_map(|(fp, &total_cnt)| {
                let unpreserved_cnt = unpreserved_target_sub_fp_counts
                    .get(fp)
                    .copied()
                    .unwrap_or(0);
                let touches_regular = regular_fps.contains(fp);
                (unpreserved_cnt >= 2 || (total_cnt >= 2 && touches_regular))
                    .then_some(fp.clone())
            })
            .collect();
        let target_has_dup_fp = !dup_target_fps.is_empty();
        if target_has_dup_fp || had_rejected_regular {
            out.skip_regular_subscription_write = true;
            out.allowed_regular_pairs.clear();
            for fp in dup_target_fps {
                out.ambiguous_sync_keys.insert(fp);
            }
            if target_has_dup_fp {
                push_unique_warning(
                    &mut out.warnings,
                    "目标订阅在覆盖替换（ReplaceLatest）模式下已存在同指纹多行歧义，已拒绝替换并完整保留原订阅节点"
                        .to_string(),
                );
            }
            if had_rejected_regular {
                push_unique_warning(
                    &mut out.warnings,
                    "本次覆盖替换（ReplaceLatest）包含未通过写前歧义校验的普通节点，已拒绝替换以防静默删除或压扁原订阅节点"
                        .to_string(),
                );
            }
        }
    }

    Ok(out)
}

/// Persist imported local chain-clone (and disambiguated multi-variant) nodes with stable
/// persisted `share_clone_identities` (`sync_key -> (node_id, logical_role)`) tracking.
/// Performs a pre-write ambiguity and sidecar-conflict check so conflicting entries are rejected
/// BEFORE touching `nodes`, `subscriptions`, or `share_clone_identities`.
pub fn persist_imported_local_clones(
    db: &Storage,
    clones: &[(ProxyNode, ShareNodeMetaRecord)],
) -> CatResult<(usize, HashMap<String, String>)> {
    let empty_ambiguous: HashSet<String> = HashSet::new();
    let res = persist_imported_local_clones_with_ambiguity(db, clones, &empty_ambiguous)?;
    Ok((res.persisted_count, res.sync_key_to_node_id))
}

/// Extended variant of [`persist_imported_local_clones`] accepting caller-detected
/// `external_ambiguous_sync_keys` (e.g. from [`preflight_imported_sync_identities`]) and returning
/// a structured [`PersistImportedClonesResult`] containing an explicit authoritative
/// `written_clone_ids` set (every row that actually executed `upsert_node`), `sync_key_to_node_id`,
/// and clear Chinese warnings with strict zero side effects for any rejected entry.
pub fn persist_imported_local_clones_with_ambiguity(
    db: &Storage,
    clones: &[(ProxyNode, ShareNodeMetaRecord)],
    external_ambiguous_sync_keys: &HashSet<String>,
) -> CatResult<PersistImportedClonesResult> {
    let empty_readonly: HashSet<String> = HashSet::new();
    persist_imported_local_clones_with_guards(
        db,
        clones,
        external_ambiguous_sync_keys,
        &empty_readonly,
    )
}

/// Full-guard variant of [`persist_imported_local_clones_with_ambiguity`] that additionally
/// enforces hard read-only write denial for every local node ID listed in `protected_readonly_ids`:
/// if any resolved target row (via sidecar mapping, immutable hash, or legacy fingerprint/name
/// fallback) matches `protected_readonly_ids`, both `upsert_node` and `upsert_share_clone_identity`
/// are rejected with zero database side effects and an explicit Chinese warning.
pub fn persist_imported_local_clones_with_guards(
    db: &Storage,
    clones: &[(ProxyNode, ShareNodeMetaRecord)],
    external_ambiguous_sync_keys: &HashSet<String>,
    protected_readonly_ids: &HashSet<String>,
) -> CatResult<PersistImportedClonesResult> {
    let mut result = PersistImportedClonesResult::default();
    if clones.is_empty() {
        return Ok(result);
    }
    let readonly_ids: HashSet<&str> = protected_readonly_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    // Pre-write ambiguity gate: collect duplicate `sync_key`s within `clones` merged with
    // `external_ambiguous_sync_keys`, plus read-only sidecar physical-fingerprint conflict checks
    // BEFORE touching any DB table or creating `LOCAL_CHAIN_CLONES_SUB_ID`.
    let mut batch_sk_counts: HashMap<&str, usize> = HashMap::with_capacity(clones.len());
    for (_, meta) in clones {
        let sk = meta.sync_key.trim();
        if !sk.is_empty() {
            *batch_sk_counts.entry(sk).or_insert(0) += 1;
        }
    }
    let mut rejected_sks: HashSet<String> = external_ambiguous_sync_keys
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for (sk, cnt) in &batch_sk_counts {
        if *cnt > 1 {
            rejected_sks.insert((*sk).to_string());
        }
    }

    let mut all_nodes = db.list_nodes()?;
    all_nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let locked_sub_ids = load_locked_ordinary_subscription_ids(db)?;
    let mut persisted_records = load_share_clone_identity_records(db)?;
    let mut all_existing_by_id: HashMap<String, ProxyNode> =
        HashMap::with_capacity(all_nodes.len());
    let mut legacy_clone_by_fp_name: HashMap<(String, String), Vec<ProxyNode>> = HashMap::new();
    let mut occupied_ids: HashSet<String> = HashSet::with_capacity(all_nodes.len());
    for ex in &all_nodes {
        occupied_ids.insert(ex.id.clone());
        all_existing_by_id.insert(ex.id.clone(), ex.clone());
        if ex.sub_id == LOCAL_CHAIN_CLONES_SUB_ID {
            let fp = node_dedup_fingerprint(ex);
            let name_key = ex.name.trim().to_string();
            legacy_clone_by_fp_name
                .entry((fp, name_key))
                .or_default()
                .push(ex.clone());
        }
    }

    let mut warned_sks: HashSet<String> = HashSet::new();
    let mut eligible_clones: Vec<&(ProxyNode, ShareNodeMetaRecord)> =
        Vec::with_capacity(clones.len());
    for pair in clones {
        let sk = pair.1.sync_key.trim();
        let fp = node_dedup_fingerprint(&pair.0);
        if !sk.is_empty() && rejected_sks.contains(sk) {
            if warned_sks.insert(sk.to_string()) {
                result.warnings.push(format!(
                    "克隆节点存在重复或歧义的 sync_key「{sk}」，已在写前跳过以保持数据库零副作用"
                ));
            }
            continue;
        }
        if !sk.is_empty() {
            if classify_imported_sync_role(pair.1.is_local_clone, sk).is_contradictory {
                rejected_sks.insert(sk.to_string());
                if warned_sks.insert(sk.to_string()) {
                    result.warnings.push(format_contradictory_sync_role_warning(
                        &pair.0.name,
                        pair.1.is_local_clone,
                        sk,
                    ));
                }
                continue;
            }
            if !sync_key_matches_fingerprint(sk, &fp) {
                rejected_sks.insert(sk.to_string());
                if warned_sks.insert(sk.to_string()) {
                    result.warnings.push(format!(
                        "克隆节点「{}」的 sync_key「{sk}」与实际物理指纹不一致，已在写前跳过",
                        pair.0.name.trim()
                    ));
                }
                continue;
            }
            // Sidecar physical-fingerprint conflict guard (strictly for disambiguated keys):
            // NEVER rebind a live sidecar entry to a different physical node.
            if is_disambiguated_sync_key(sk) {
                if let Some(existing_rec) = persisted_records.get(sk) {
                    if let Some(old_node) = all_existing_by_id.get(&existing_rec.node_id) {
                        if node_dedup_fingerprint(old_node) != fp {
                            rejected_sks.insert(sk.to_string());
                            if warned_sks.insert(sk.to_string()) {
                                result.warnings.push(format!(
                                    "同步键 sync_key「{sk}」已绑定到本机存活节点「{}」但物理指纹不一致，已在写前跳过并拒绝重绑侧表",
                                    existing_rec.node_id
                                ));
                            }
                            continue;
                        }
                    }
                }
            }
        }
        eligible_clones.push(pair);
    }
    if eligible_clones.is_empty() {
        return Ok(result);
    }

    let mut claimed_by_other_sync_key: HashMap<String, HashSet<String>> = HashMap::new();
    for (sk, rec) in &persisted_records {
        if is_disambiguated_sync_key(sk) && all_existing_by_id.contains_key(&rec.node_id) {
            claimed_by_other_sync_key
                .entry(rec.node_id.clone())
                .or_default()
                .insert(sk.clone());
        }
    }

    let mut claimed_ids: HashSet<String> = HashSet::with_capacity(eligible_clones.len());
    let mut used_batch_clone_names: HashSet<String> = HashSet::with_capacity(eligible_clones.len());
    let mut ensured_clones_sub = false;

    for (node, meta) in eligible_clones {
        let fp = node_dedup_fingerprint(node);
        let sync_key = meta.sync_key.trim();
        let logical_role = if meta.is_local_clone {
            LOGICAL_ROLE_CLONE
        } else {
            LOGICAL_ROLE_REGULAR_VARIANT
        };
        let exported_name = node.name.trim().to_string();
        let preferred_name = meta
            .raw_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| exported_name.clone());

        // 1. Exact reuse via persisted `share_clone_identities[sync_key]` (strictly restricted to
        //    disambiguated keys) across ALL surviving nodes (including original ordinary
        //    subscription rows returned in A -> B -> A sync!).
        let mut existing_opt: Option<ProxyNode> = None;
        if is_disambiguated_sync_key(sync_key) {
            if let Some(bound_rec) = persisted_records.get(sync_key) {
                if !claimed_ids.contains(&bound_rec.node_id) {
                    if let Some(ex) = all_existing_by_id.get(&bound_rec.node_id) {
                        if node_dedup_fingerprint(ex) == fp {
                            existing_opt = Some(ex.clone());
                        }
                    }
                }
            }
        }

        // 2. Immutable hash lookup (`{fp}#id-{hex12}` / `{fp}#var-{hex12}`) across ALL surviving
        //    nodes with matching physical fingerprint (`#id-` prefers `LOCAL_CHAIN_CLONES_SUB_ID`;
        //    `#var-` prefers non-clone ordinary subscription rows). NEVER degrades to display-name
        //    guessing for modern immutable keys!
        let is_modern_immutable_key = parse_immutable_sync_key(sync_key).is_some();
        if existing_opt.is_none() && is_modern_immutable_key {
            match find_node_by_immutable_sync_key(
                sync_key,
                &all_nodes,
                Some(&claimed_ids),
                Some(&claimed_by_other_sync_key),
            ) {
                ImmutableHashMatch::Unique(found) => {
                    existing_opt = Some(found.clone());
                }
                ImmutableHashMatch::Ambiguous => {
                    result.warnings.push(format!(
                        "同步键 sync_key「{sync_key}」在本机命中多个同哈希候选节点，存在歧义已在写前跳过"
                    ));
                    continue;
                }
                ImmutableHashMatch::None => {}
            }
        }

        // 3. Legacy compatibility fallback ONLY for old `#clone:` or empty keys (restricted to
        //    unclaimed `LOCAL_CHAIN_CLONES_SUB_ID` rows not bound to another distinct sync_key).
        if existing_opt.is_none() && !is_modern_immutable_key {
            let is_eligible_legacy = |cand: &ProxyNode| -> bool {
                if claimed_ids.contains(&cand.id) {
                    return false;
                }
                if let Some(bound_keys) = claimed_by_other_sync_key.get(&cand.id) {
                    if bound_keys.iter().any(|k| k != sync_key) {
                        return false;
                    }
                }
                true
            };
            let preferred_key = (fp.clone(), preferred_name.clone());
            let fallback_key = (fp.clone(), exported_name.clone());
            if let Some(list) = legacy_clone_by_fp_name.get(&preferred_key) {
                if let Some(found) = list.iter().find(|c| is_eligible_legacy(c)) {
                    existing_opt = Some(found.clone());
                }
            }
            if existing_opt.is_none() && fallback_key != preferred_key {
                if let Some(list) = legacy_clone_by_fp_name.get(&fallback_key) {
                    if let Some(found) = list.iter().find(|c| is_eligible_legacy(c)) {
                        existing_opt = Some(found.clone());
                    }
                }
            }
        }

        // 4. Strictly honor `protected_readonly_ids` and `nodes_locked` on pre-existing rows BEFORE
        //    any `upsert_node` or sidecar write; otherwise preserve original `(id, sub_id)` when
        //    reusing an existing row (including unlocked ordinary subscription rows during
        //    A -> B -> A return sync), or allocate a fresh `chain-sync-*` row in
        //    `LOCAL_CHAIN_CLONES_SUB_ID` only when genuinely new on this device.
        if let Some(ref existing) = existing_opt {
            if readonly_ids.contains(existing.id.as_str()) {
                let sk_note = if sync_key.is_empty() {
                    String::new()
                } else {
                    format!("（sync_key「{sync_key}」）")
                };
                push_unique_warning(
                    &mut result.warnings,
                    format!(
                        "同步条目「{preferred_name}」{sk_note}命中的本机原行「{}」受本次只读保护，已硬拒绝覆盖写入与侧表修改并保留原行不变",
                        existing.id
                    ),
                );
                continue;
            }
            if existing.sub_id != LOCAL_CHAIN_CLONES_SUB_ID
                && locked_sub_ids.contains(&existing.sub_id)
            {
                claimed_ids.insert(existing.id.clone());
                push_unique_warning(
                    &mut result.warnings,
                    format!(
                        "同步条目「{preferred_name}」（sync_key「{sync_key}」）命中的本机原订阅行「{}」所属订阅已锁定节点，已跳过覆盖写入与侧表修改并保留原行不变",
                        existing.id
                    ),
                );
                continue;
            }
        }
        let (target_id, target_sub_id) = if let Some(ref existing) = existing_opt {
            (existing.id.clone(), existing.sub_id.clone())
        } else {
            let mut cand = format!("chain-sync-{}", &Uuid::new_v4().simple().to_string()[..12]);
            while !occupied_ids.insert(cand.clone()) {
                cand = format!("chain-sync-{}", &Uuid::new_v4().simple().to_string()[..12]);
            }
            (cand, LOCAL_CHAIN_CLONES_SUB_ID.to_string())
        };
        claimed_ids.insert(target_id.clone());

        if target_sub_id == LOCAL_CHAIN_CLONES_SUB_ID && !ensured_clones_sub {
            db.ensure_local_chain_clones_subscription()?;
            ensured_clones_sub = true;
        }

        // 5. Select final display name: enforce collision-free names inside `LOCAL_CHAIN_CLONES_SUB_ID`,
        //    and preserve clean preferred names when updating an original ordinary subscription row in place.
        let final_name = if target_sub_id == LOCAL_CHAIN_CLONES_SUB_ID {
            let name_taken_by_other = |cand: &str| -> bool {
                if cand.is_empty() {
                    return true;
                }
                if used_batch_clone_names.contains(cand) {
                    return true;
                }
                all_existing_by_id.values().any(|other| {
                    other.sub_id == LOCAL_CHAIN_CLONES_SUB_ID
                        && other.id != target_id
                        && other.name.trim() == cand
                })
            };
            let chosen = if !preferred_name.is_empty() && !name_taken_by_other(&preferred_name) {
                preferred_name.clone()
            } else if !exported_name.is_empty() && !name_taken_by_other(&exported_name) {
                exported_name.clone()
            } else {
                let base = if !preferred_name.is_empty() {
                    preferred_name.as_str()
                } else if !exported_name.is_empty() {
                    exported_name.as_str()
                } else {
                    target_id.as_str()
                };
                let mut combined_used = used_batch_clone_names.clone();
                for other in all_existing_by_id.values() {
                    if other.sub_id == LOCAL_CHAIN_CLONES_SUB_ID && other.id != target_id {
                        let other_name = other.name.trim();
                        if !other_name.is_empty() {
                            combined_used.insert(other_name.to_string());
                        }
                    }
                }
                make_unique_proxy_name(base, &mut combined_used)
            };
            used_batch_clone_names.insert(chosen.clone());
            chosen
        } else if !preferred_name.is_empty() {
            preferred_name.clone()
        } else if !exported_name.is_empty() {
            exported_name.clone()
        } else {
            existing_opt
                .as_ref()
                .map(|ex| ex.name.clone())
                .unwrap_or_else(|| target_id.clone())
        };

        let mut clone_node = node.clone();
        clone_node.id = target_id.clone();
        clone_node.sub_id = target_sub_id.clone();
        clone_node.name = final_name.clone();
        if let Some(obj) = clone_node.raw_config.as_object_mut() {
            obj.insert(
                "name".to_string(),
                serde_json::Value::String(final_name.clone()),
            );
        }

        // Inherit existing local bindings before applying explicit overrides from `meta`,
        // preventing repeat imports (e.g. when the upstream front was not re-selected) from
        // wiping an already-configured node's `chain_dialer` / `preaccel_override` / `entry_direct_verified`.
        if let Some(ref existing) = existing_opt {
            clone_node.chain_dialer = existing.chain_dialer.clone();
            clone_node.preaccel_override = existing.preaccel_override;
            clone_node.entry_direct_verified = existing.entry_direct_verified;
            if clone_node.entry_is_cn.is_none() {
                clone_node.entry_is_cn = existing.entry_is_cn;
            }
        }
        if let Some(ov) = meta.preaccel_override {
            clone_node.preaccel_override = Some(ov);
        }
        if meta.entry_direct_verified {
            clone_node.entry_direct_verified = true;
        }
        if clone_node.chain_dialer.is_some() {
            strip_raw_dialer_proxy_keys(&mut clone_node.raw_config);
        }
        db.upsert_node(&clone_node)?;

        // Always record the exact upserted node ID in the authoritative write set (including
        // legacy/empty-key clones!).
        result.written_clone_ids.insert(target_id.clone());

        // Keep in-memory indexes synchronized with the ACTUAL persisted row.
        if let Some(prev) = all_existing_by_id.insert(target_id.clone(), clone_node.clone()) {
            if prev.sub_id == LOCAL_CHAIN_CLONES_SUB_ID {
                let prev_key = (node_dedup_fingerprint(&prev), prev.name.trim().to_string());
                if let Some(list) = legacy_clone_by_fp_name.get_mut(&prev_key) {
                    list.retain(|item| item.id != target_id);
                }
            }
        }
        if clone_node.sub_id == LOCAL_CHAIN_CLONES_SUB_ID {
            let actual_key = (fp, clone_node.name.trim().to_string());
            let entry_list = legacy_clone_by_fp_name.entry(actual_key).or_default();
            entry_list.retain(|item| item.id != target_id);
            entry_list.push(clone_node);
        }

        result.persisted_count += 1;
        if !sync_key.is_empty() {
            if is_disambiguated_sync_key(sync_key) {
                upsert_share_clone_identity(db, sync_key, &target_id, logical_role)?;
                persisted_records.insert(
                    sync_key.to_string(),
                    PersistedCloneIdentity {
                        node_id: target_id.clone(),
                        logical_role: logical_role.to_string(),
                    },
                );
                // Mirror DB `DELETE WHERE node_id = ?1 AND sync_key != ?2` in memory.
                claimed_by_other_sync_key.insert(
                    target_id.clone(),
                    HashSet::from([sync_key.to_string()]),
                );
            }
            result
                .sync_key_to_node_id
                .insert(sync_key.to_string(), target_id);
        }
    }

    Ok(result)
}

/// Resolve `sync_key -> persisted_local_node_id` strictly scoped to the nodes actually persisted
/// in this import batch (`written_id_map` for ordinary nodes + `clone_sync_key_map` for local
/// clones; fingerprint fallback is strictly restricted to `target_sub_id`, never guessing across
/// unrelated subscriptions).
pub fn resolve_imported_sync_key_map(
    db: &Storage,
    regular_nodes: &[(ProxyNode, Option<ShareNodeMetaRecord>)],
    written_id_map: &HashMap<String, String>,
    target_sub_id: Option<&str>,
    clone_sync_key_map: &HashMap<String, String>,
) -> CatResult<HashMap<String, String>> {
    let mut empty_ambiguous: HashSet<String> = HashSet::new();
    let (map, _) = resolve_imported_sync_key_map_with_ambiguity(
        db,
        regular_nodes,
        written_id_map,
        target_sub_id,
        clone_sync_key_map,
        &mut empty_ambiguous,
    )?;
    Ok(map)
}

/// Extended variant of [`resolve_imported_sync_key_map`] that excludes `ambiguous_sync_keys`,
/// guards legacy bare-fingerprint entries whenever the target subscription contains multiple
/// same-fingerprint ordinary nodes, and merges any newly discovered ambiguous bare fingerprints
/// back into `ambiguous_sync_keys` so group members, active-node selection, and `node_meta`
/// replay 100% share one authoritative blacklist.
pub fn resolve_imported_sync_key_map_with_ambiguity(
    db: &Storage,
    regular_nodes: &[(ProxyNode, Option<ShareNodeMetaRecord>)],
    written_id_map: &HashMap<String, String>,
    target_sub_id: Option<&str>,
    clone_sync_key_map: &HashMap<String, String>,
    ambiguous_sync_keys: &mut HashSet<String>,
) -> CatResult<(HashMap<String, String>, Vec<String>)> {
    let mut warnings: Vec<String> = Vec::new();

    // Load all surviving local nodes to cross-verify EVERY returned `sync_key -> local_id` entry
    // (both clone mappings and ordinary mappings) against actual persisted existence and computed
    // physical fingerprint.
    let mut all_nodes = db.list_nodes()?;
    all_nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let mut all_node_fp_by_id: HashMap<String, String> = HashMap::with_capacity(all_nodes.len());
    for n in &all_nodes {
        let nid = n.id.trim();
        if !nid.is_empty() {
            all_node_fp_by_id.insert(nid.to_string(), node_dedup_fingerprint(n));
        }
    }

    let mut out: HashMap<String, String> = HashMap::with_capacity(clone_sync_key_map.len());
    for (sk, local_id) in clone_sync_key_map {
        let trimmed_sk = sk.trim();
        let trimmed_id = local_id.trim();
        if trimmed_sk.is_empty()
            || trimmed_id.is_empty()
            || ambiguous_sync_keys.contains(trimmed_sk)
        {
            continue;
        }
        if all_node_fp_by_id
            .get(trimmed_id)
            .is_some_and(|real_fp| sync_key_matches_fingerprint(trimmed_sk, real_fp))
        {
            out.insert(trimmed_sk.to_string(), trimmed_id.to_string());
        } else {
            ambiguous_sync_keys.insert(trimmed_sk.to_string());
            push_unique_warning(
                &mut warnings,
                format!(
                    "同步映射 sync_key「{trimmed_sk}」指向的本机节点不存在或与实际物理指纹不一致，已丢弃该映射"
                ),
            );
        }
    }
    if regular_nodes.is_empty() {
        return Ok((out, warnings));
    }

    let scoped_sub_id = target_sub_id.map(str::trim).filter(|s| !s.is_empty());
    let mut scoped_existing_ids: HashSet<&str> = HashSet::new();
    let mut scoped_fp_to_id: HashMap<String, String> = HashMap::new();
    let mut scoped_fp_counts: HashMap<String, usize> = HashMap::new();
    if let Some(sid) = scoped_sub_id {
        for n in &all_nodes {
            if n.sub_id != sid {
                continue;
            }
            scoped_existing_ids.insert(n.id.as_str());
            if n.sub_id == LOCAL_CHAIN_CLONES_SUB_ID {
                continue;
            }
            let Some(fp) = all_node_fp_by_id.get(n.id.as_str()) else {
                continue;
            };
            *scoped_fp_counts.entry(fp.clone()).or_insert(0) += 1;
            scoped_fp_to_id
                .entry(fp.clone())
                .or_insert_with(|| n.id.clone());
        }
    }

    let mut regular_sk_counts: HashMap<&str, usize> = HashMap::new();
    for (_, meta_opt) in regular_nodes {
        if let Some(meta) = meta_opt {
            let sk = meta.sync_key.trim();
            if !sk.is_empty() {
                *regular_sk_counts.entry(sk).or_insert(0) += 1;
            }
        }
    }

    let mut warned_bare_fps: HashSet<String> = HashSet::new();
    for (orig_node, meta_opt) in regular_nodes {
        let incoming_id = orig_node.id.trim();
        let fp = node_dedup_fingerprint(orig_node);
        let declared_sk = meta_opt
            .as_ref()
            .map(|m| m.sync_key.trim())
            .filter(|s| !s.is_empty());
        if let Some(sk) = declared_sk {
            if !sync_key_matches_fingerprint(sk, &fp) {
                ambiguous_sync_keys.insert(sk.to_string());
                out.remove(sk);
                continue;
            }
            if regular_sk_counts.get(sk).copied().unwrap_or(0) > 1 {
                ambiguous_sync_keys.insert(sk.to_string());
                out.remove(sk);
                continue;
            }
            if ambiguous_sync_keys.contains(sk) {
                out.remove(sk);
                continue;
            }
        }
        if ambiguous_sync_keys.contains(fp.as_str()) {
            out.remove(fp.as_str());
            continue;
        }

        let is_bare_entry = declared_sk.is_none_or(|sk| !is_disambiguated_sync_key(sk));
        if is_bare_entry && scoped_fp_counts.get(&fp).copied().unwrap_or(0) > 1 {
            ambiguous_sync_keys.insert(fp.clone());
            out.remove(fp.as_str());
            if let Some(sk) = declared_sk {
                ambiguous_sync_keys.insert(sk.to_string());
                out.remove(sk);
            }
            if warned_bare_fps.insert(fp.clone()) {
                warnings.push(format!(
                    "旧裸指纹节点「{}」在目标订阅内存在多个同指纹目标，存在歧义，已跳过自动匹配以避免误覆盖",
                    orig_node.name.trim()
                ));
            }
            continue;
        }

        let mapped_id = written_id_map
            .get(incoming_id)
            .filter(|id| scoped_sub_id.is_none() || scoped_existing_ids.contains(id.as_str()))
            .filter(|id| {
                all_node_fp_by_id
                    .get(id.as_str())
                    .is_some_and(|real_fp| real_fp == &fp)
            })
            .cloned()
            .or_else(|| {
                scoped_sub_id.and_then(|_| {
                    scoped_existing_ids
                        .contains(incoming_id)
                        .then(|| incoming_id.to_string())
                        .filter(|id| {
                            all_node_fp_by_id
                                .get(id.as_str())
                                .is_some_and(|real_fp| real_fp == &fp)
                        })
                        .or_else(|| {
                            (scoped_fp_counts.get(&fp).copied().unwrap_or(0) == 1)
                                .then(|| scoped_fp_to_id.get(&fp).cloned())
                                .flatten()
                        })
                })
            });
        if let Some(local_id) = mapped_id {
            if let Some(real_fp) = all_node_fp_by_id.get(local_id.as_str()) {
                if let Some(sk) = declared_sk {
                    if sync_key_matches_fingerprint(sk, real_fp) {
                        out.insert(sk.to_string(), local_id.clone());
                    }
                }
                // Bare fingerprint fallback insertion strictly requires target-subscription
                // uniqueness (`<= 1`) so malformed disambiguated regular items can never pollute
                // bare fingerprint mappings.
                if scoped_fp_counts.get(&fp).copied().unwrap_or(0) <= 1
                    && sync_key_matches_fingerprint(&fp, real_fp)
                {
                    out.entry(fp).or_insert(local_id);
                }
            }
        }
    }
    Ok((out, warnings))
}

/// Replay `catcloud-node-meta/v1` bindings (`chain_dialer`, `preaccel_override`,
/// `entry_direct_verified`) strictly onto nodes persisted in this import batch
/// (`sync_key_to_node_id`), validating full unified-graph cycle freedom (`node_chain` +
/// `group_members`/`active_node_id` + `group_fallbacks`) and rejecting ambiguous duplicate
/// `sync_key`s or ambiguous legacy bare-fingerprint targets before persisting any edge.
pub fn apply_imported_node_meta_into_storage(
    db: &Storage,
    node_meta: &ShareNodeMetaBundle,
    sync_key_to_node_id: &HashMap<String, String>,
) -> CatResult<(usize, Vec<String>)> {
    let empty_ambiguous: HashSet<String> = HashSet::new();
    apply_imported_node_meta_into_storage_with_ambiguity(
        db,
        node_meta,
        sync_key_to_node_id,
        &empty_ambiguous,
    )
}

/// Extended variant of [`apply_imported_node_meta_into_storage`] sharing the unified
/// `external_ambiguous_sync_keys` blacklist with preflight validation, clone persistence,
/// sync-key resolution, and group merging.
pub fn apply_imported_node_meta_into_storage_with_ambiguity(
    db: &Storage,
    node_meta: &ShareNodeMetaBundle,
    sync_key_to_node_id: &HashMap<String, String>,
    external_ambiguous_sync_keys: &HashSet<String>,
) -> CatResult<(usize, Vec<String>)> {
    let empty_readonly: HashSet<String> = HashSet::new();
    apply_imported_node_meta_into_storage_with_guards(
        db,
        node_meta,
        sync_key_to_node_id,
        external_ambiguous_sync_keys,
        &empty_readonly,
    )
}

/// Full-guard variant of [`apply_imported_node_meta_into_storage_with_ambiguity`] that also
/// enforces hard 0-write read-only denial for any target node ID in `protected_readonly_ids`
/// (emitting a clear Chinese warning while preserving read-only upstream references untouched).
pub fn apply_imported_node_meta_into_storage_with_guards(
    db: &Storage,
    node_meta: &ShareNodeMetaBundle,
    sync_key_to_node_id: &HashMap<String, String>,
    external_ambiguous_sync_keys: &HashSet<String>,
    protected_readonly_ids: &HashSet<String>,
) -> CatResult<(usize, Vec<String>)> {
    let mut warnings = Vec::new();
    if node_meta.entries.is_empty() {
        return Ok((0, warnings));
    }
    let readonly_ids: HashSet<&str> = protected_readonly_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    let persisted_clone_identities = load_share_clone_identities(db)?;
    let locked_sub_ids = load_locked_ordinary_subscription_ids(db)?;
    let mut all_nodes = db.list_nodes()?;
    all_nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let groups = db.list_multi_groups()?;
    let base_graph = UnifiedRoutingGraph::from_db_state(&all_nodes, &groups);

    // Deterministic read-only indexes for resolving UPSTREAM `ShareChainDialerRef::Node`
    // dependencies against pre-existing local nodes (never used to guess mutation targets).
    let mut fp_to_node_id: HashMap<String, String> = HashMap::new();
    let mut all_fp_counts: HashMap<String, usize> = HashMap::new();
    let mut sub_non_clone_fp_counts: HashMap<(String, String), usize> = HashMap::new();
    let mut clone_fp_name_to_node_id: HashMap<(String, String), String> = HashMap::new();
    let mut non_clone_fp_name_to_node_id: HashMap<(String, String), String> = HashMap::new();
    let mut node_by_id: HashMap<String, ProxyNode> = HashMap::with_capacity(all_nodes.len());
    for n in &all_nodes {
        let fp = node_dedup_fingerprint(n);
        let trimmed_name = n.name.trim().to_string();
        *all_fp_counts.entry(fp.clone()).or_insert(0) += 1;
        fp_to_node_id.entry(fp.clone()).or_insert_with(|| n.id.clone());
        if n.sub_id == LOCAL_CHAIN_CLONES_SUB_ID {
            if !trimmed_name.is_empty() {
                clone_fp_name_to_node_id
                    .entry((fp, trimmed_name))
                    .or_insert_with(|| n.id.clone());
            }
        } else {
            *sub_non_clone_fp_counts
                .entry((n.sub_id.clone(), fp.clone()))
                .or_insert(0) += 1;
            if !trimmed_name.is_empty() {
                non_clone_fp_name_to_node_id
                    .entry((fp, trimmed_name))
                    .or_insert_with(|| n.id.clone());
            }
        }
        node_by_id.insert(n.id.clone(), n.clone());
    }

    let mut group_name_to_id: HashMap<String, String> = HashMap::with_capacity(groups.len());
    for g in &groups {
        let trimmed_name = g.name.trim();
        if !trimmed_name.is_empty() {
            group_name_to_id
                .entry(trimmed_name.to_string())
                .or_insert_with(|| g.id.clone());
        }
    }

    // Pre-scan ALL `node_meta.entries` for duplicate `sync_key`s AND merge with the shared
    // `external_ambiguous_sync_keys` blacklist, plus many-to-one `sync_key -> local_node_id` collisions.
    let mut raw_sync_key_counts: HashMap<&str, usize> =
        HashMap::with_capacity(node_meta.entries.len());
    let mut local_node_match_counts: HashMap<&str, usize> = HashMap::new();
    for entry in &node_meta.entries {
        let sync_key = entry.sync_key.trim();
        if sync_key.is_empty() {
            continue;
        }
        *raw_sync_key_counts.entry(sync_key).or_insert(0) += 1;
        if let Some(local_node_id) = sync_key_to_node_id.get(sync_key) {
            if node_by_id.contains_key(local_node_id) {
                *local_node_match_counts
                    .entry(local_node_id.as_str())
                    .or_insert(0) += 1;
            }
        }
    }
    let mut ambiguous_sync_keys: HashSet<String> = external_ambiguous_sync_keys
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for (&sk, &cnt) in &raw_sync_key_counts {
        if cnt > 1 {
            ambiguous_sync_keys.insert(sk.to_string());
        }
    }
    let mut warned_ambiguous_keys: HashSet<String> = HashSet::new();

    struct PendingChainEdge {
        local_node_id: String,
        exported_name: String,
        target: ChainDialerTarget,
        target_label: String,
    }

    let mut pending_edges: Vec<PendingChainEdge> = Vec::new();
    let mut pending_idx_by_node: HashMap<String, usize> = HashMap::new();

    for entry in &node_meta.entries {
        let sync_key = entry.sync_key.trim();
        if sync_key.is_empty() {
            continue;
        }
        if ambiguous_sync_keys.contains(sync_key) {
            if warned_ambiguous_keys.insert(sync_key.to_string()) {
                warnings.push(format!(
                    "节点元数据中存在重复或歧义的 sync_key「{sync_key}」，已跳过该条目的元数据重放以避免互相覆盖"
                ));
            }
            continue;
        }
        // Strictly resolve the mutation target ONLY via `sync_key_to_node_id`; NEVER fall back
        // to database-wide fingerprint matching, which could mutate unselected/cross-sub nodes.
        let Some(local_node_id) = sync_key_to_node_id.get(sync_key).cloned() else {
            continue;
        };
        let Some(existing_target_node) = node_by_id.get(&local_node_id) else {
            continue;
        };
        if readonly_ids.contains(local_node_id.as_str()) {
            if warned_ambiguous_keys.insert(sync_key.to_string()) {
                warnings.push(format!(
                    "节点「{}」（sync_key「{sync_key}」，本机行「{local_node_id}」）受本次只读保护，已硬拒绝元数据与链式前置写入以保留原行不变",
                    entry.exported_name
                ));
            }
            continue;
        }
        let target_real_fp = node_dedup_fingerprint(existing_target_node);
        if !sync_key_matches_fingerprint(sync_key, &target_real_fp) {
            if warned_ambiguous_keys.insert(sync_key.to_string()) {
                warnings.push(format!(
                    "节点元数据条目「{}」的 sync_key「{sync_key}」与本机目标节点物理指纹不一致，已跳过元数据重放",
                    entry.exported_name
                ));
            }
            continue;
        }
        if existing_target_node.sub_id != LOCAL_CHAIN_CLONES_SUB_ID
            && locked_sub_ids.contains(&existing_target_node.sub_id)
        {
            if warned_ambiguous_keys.insert(sync_key.to_string()) {
                warnings.push(format!(
                    "节点「{}」（sync_key「{sync_key}」）所属订阅已锁定节点，已跳过元数据与链式前置写入以保留原订阅状态",
                    entry.exported_name
                ));
            }
            continue;
        }
        let is_ambiguous_target = local_node_match_counts
            .get(local_node_id.as_str())
            .copied()
            .unwrap_or(0)
            > 1;
        if is_ambiguous_target {
            if warned_ambiguous_keys.insert(sync_key.to_string()) {
                warnings.push(format!(
                    "节点元数据中存在重复或歧义的 sync_key「{sync_key}」，已跳过该条目的元数据重放以避免互相覆盖"
                ));
            }
            continue;
        }

        // Legacy bare-fingerprint compatibility guard: if an older bundle uses a bare fingerprint
        // `sync_key` (without `#id-` / `#var-` / `#clone:`) and the target subscription holds
        // multiple ordinary nodes sharing that fingerprint, skip with a clear warning instead of
        // blindly overwriting one of the variants.
        if !is_disambiguated_sync_key(sync_key)
            && existing_target_node.sub_id != LOCAL_CHAIN_CLONES_SUB_ID
        {
            let same_sub_count = sub_non_clone_fp_counts
                .get(&(existing_target_node.sub_id.clone(), target_real_fp))
                .copied()
                .unwrap_or(0);
            if same_sub_count > 1 {
                if warned_ambiguous_keys.insert(sync_key.to_string()) {
                    warnings.push(format!(
                        "旧裸指纹条目「{}」（sync_key「{sync_key}」）在目标订阅中匹配到多个同指纹节点，存在歧义已跳过更新",
                        entry.exported_name
                    ));
                }
                continue;
            }
        }

        // Update preaccel_override & entry_direct_verified when explicitly declared.
        if entry.preaccel_override.is_some() || entry.entry_direct_verified {
            if let Some(node) = node_by_id.get_mut(&local_node_id) {
                let mut mutated = false;
                if let Some(ov) = entry.preaccel_override {
                    if node.preaccel_override != Some(ov) {
                        node.preaccel_override = Some(ov);
                        mutated = true;
                    }
                }
                if entry.entry_direct_verified && !node.entry_direct_verified {
                    node.entry_direct_verified = true;
                    mutated = true;
                }
                if mutated {
                    db.upsert_node(node)?;
                }
            }
        }

        if let Some(ref dialer_ref) = entry.chain_dialer {
            match dialer_ref {
                ShareChainDialerRef::Node {
                    target_sync_key,
                    target_exported_name,
                } => {
                    let trimmed_target_sk = target_sync_key.trim();
                    let trimmed_target_name = target_exported_name.trim();
                    let target_label = if trimmed_target_name.is_empty() {
                        trimmed_target_sk.to_string()
                    } else {
                        trimmed_target_name.to_string()
                    };
                    if ambiguous_sync_keys.contains(trimmed_target_sk) {
                        warnings.push(format!(
                            "链式节点「{}」引用的前置节点 sync_key「{trimmed_target_sk}」存在重复或冲突歧义，已跳过绑定",
                            entry.exported_name
                        ));
                        continue;
                    }
                    let mut bare_target_ambiguous = false;
                    let target_id = sync_key_to_node_id
                        .get(trimmed_target_sk)
                        .filter(|id| {
                            node_by_id.get(id.as_str()).is_some_and(|cand| {
                                sync_key_matches_fingerprint(
                                    trimmed_target_sk,
                                    &node_dedup_fingerprint(cand),
                                )
                            })
                        })
                        .cloned()
                        .or_else(|| {
                            if is_disambiguated_sync_key(trimmed_target_sk) {
                                // Strictly restrict historical sidecar & immutable-hash lookups
                                // to disambiguated keys (`#id-` / `#var-` / `#clone:`).
                                if let Some(id) = persisted_clone_identities
                                    .get(trimmed_target_sk)
                                    .filter(|id| {
                                        node_by_id.get(id.as_str()).is_some_and(|cand| {
                                            sync_key_matches_fingerprint(
                                                trimmed_target_sk,
                                                &node_dedup_fingerprint(cand),
                                            )
                                        })
                                    })
                                    .cloned()
                                {
                                    return Some(id);
                                }
                                if parse_immutable_sync_key(trimmed_target_sk).is_some() {
                                    match find_node_by_immutable_sync_key(
                                        trimmed_target_sk,
                                        &all_nodes,
                                        None,
                                        None,
                                    ) {
                                        ImmutableHashMatch::Unique(found) => {
                                            Some(found.id.clone())
                                        }
                                        ImmutableHashMatch::Ambiguous => {
                                            bare_target_ambiguous = true;
                                            None
                                        }
                                        ImmutableHashMatch::None => None,
                                    }
                                } else if let Some(base_fp) =
                                    sync_key_base_fingerprint(trimmed_target_sk)
                                {
                                    // Legacy `#clone:` compatibility only (never for modern `#id-`/`#var-`).
                                    if !trimmed_target_name.is_empty() {
                                        let key = (
                                            base_fp.to_string(),
                                            trimmed_target_name.to_string(),
                                        );
                                        clone_fp_name_to_node_id
                                            .get(&key)
                                            .or_else(|| non_clone_fp_name_to_node_id.get(&key))
                                            .cloned()
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                // Pure legacy bare-fingerprint upstream lookup: NEVER consult
                                // historical sidecar records; strictly require global database-wide
                                // uniqueness (`total_cnt == 1`), matching group reference semantics.
                                let total_cnt = all_fp_counts
                                    .get(trimmed_target_sk)
                                    .copied()
                                    .unwrap_or(0);
                                if total_cnt == 1 {
                                    fp_to_node_id.get(trimmed_target_sk).cloned()
                                } else {
                                    if total_cnt > 1 {
                                        bare_target_ambiguous = true;
                                    }
                                    None
                                }
                            }
                        });
                    match target_id {
                        Some(tid) if tid == local_node_id => {
                            warnings.push(format!(
                                "已跳过链式节点「{}」的自循环前置引用",
                                entry.exported_name
                            ));
                        }
                        Some(tid) => {
                            let edge = PendingChainEdge {
                                local_node_id: local_node_id.clone(),
                                exported_name: entry.exported_name.clone(),
                                target: ChainDialerTarget::Node { node_id: tid },
                                target_label,
                            };
                            if let Some(&prev_idx) = pending_idx_by_node.get(&local_node_id) {
                                pending_edges[prev_idx] = edge;
                            } else {
                                pending_idx_by_node.insert(local_node_id, pending_edges.len());
                                pending_edges.push(edge);
                            }
                        }
                        None if bare_target_ambiguous => {
                            warnings.push(format!(
                                "链式节点「{}」通过旧裸指纹引用的前置节点「{}」在本机存在多个同指纹候选，为避免误绑定已跳过",
                                entry.exported_name, target_label
                            ));
                        }
                        None => {
                            warnings.push(format!(
                                "链式节点「{}」引用的前置节点「{}」未在本机入库，已保留为普通节点",
                                entry.exported_name, target_label
                            ));
                        }
                    }
                }
                ShareChainDialerRef::Group { group_name } => {
                    let trimmed_gname = group_name.trim();
                    match group_name_to_id.get(trimmed_gname) {
                        Some(gid) => {
                            let edge = PendingChainEdge {
                                local_node_id: local_node_id.clone(),
                                exported_name: entry.exported_name.clone(),
                                target: ChainDialerTarget::Group {
                                    group_id: gid.clone(),
                                },
                                target_label: format!("多选组「{trimmed_gname}」"),
                            };
                            if let Some(&prev_idx) = pending_idx_by_node.get(&local_node_id) {
                                pending_edges[prev_idx] = edge;
                            } else {
                                pending_idx_by_node.insert(local_node_id, pending_edges.len());
                                pending_edges.push(edge);
                            }
                        }
                        None => {
                            warnings.push(format!(
                                "链式节点「{}」引用的前置多选组「{}」未在本机入库，已保留为普通节点",
                                entry.exported_name, group_name
                            ));
                        }
                    }
                }
            }
        }
    }

    // Fixed-point cycle elimination over the full `UnifiedRoutingGraph` (`node_chain` +
    // `group_members`/`active_node_id` + `group_fallbacks`): catches 1-hop self-loops, N-hop node
    // cycles, node-group cycles, AND cross-layer fallback cycles (`N1 -> G1 -fallback-> G2 -> N1`).
    let mut effective_graph = base_graph.clone();
    for edge in &pending_edges {
        effective_graph.set_node_chain(&edge.local_node_id, edge.target.clone());
    }
    let mut rejected = vec![false; pending_edges.len()];
    loop {
        let mut newly_rejected: Vec<usize> = Vec::new();
        for (idx, edge) in pending_edges.iter().enumerate() {
            if rejected[idx] {
                continue;
            }
            if effective_graph.target_can_reach_node(&edge.target, &edge.local_node_id) {
                newly_rejected.push(idx);
            }
        }
        if newly_rejected.is_empty() {
            break;
        }
        for idx in newly_rejected {
            rejected[idx] = true;
            let edge = &pending_edges[idx];
            if let Some(prev) = base_graph.node_chain.get(&edge.local_node_id) {
                effective_graph.set_node_chain(&edge.local_node_id, prev.clone());
            } else {
                effective_graph.remove_node_chain(&edge.local_node_id);
            }
            warnings.push(format!(
                "已跳过链式节点「{}」会形成循环依赖的前置引用（{}）",
                edge.exported_name, edge.target_label
            ));
        }
    }

    let chain_updates: Vec<(String, Option<ChainDialerTarget>)> = pending_edges
        .into_iter()
        .enumerate()
        .filter_map(|(idx, edge)| (!rejected[idx]).then_some((edge.local_node_id, Some(edge.target))))
        .collect();

    let mut applied_count = 0usize;
    if !chain_updates.is_empty() {
        applied_count = chain_updates.len();
        db.set_nodes_chain_dialer_batch(&chain_updates)?;
    }
    Ok((applied_count, warnings))
}

fn validate_safe_zip_entry_path(
    raw_name: &str,
    enclosed: Option<std::path::PathBuf>,
) -> CatResult<Vec<String>> {
    if raw_name.is_empty()
        || raw_name.contains('\0')
        || raw_name.contains('\\')
        || raw_name.starts_with('/')
        || raw_name.as_bytes().get(1) == Some(&b':')
    {
        return Err(CatError::Security(format!(
            "检测到非法分享包路径「{raw_name}」，已拒绝解析"
        )));
    }

    let Some(path) = enclosed else {
        return Err(CatError::Security(format!(
            "分享包路径「{raw_name}」未通过 enclosed_name 安全校验（疑似 Zip Slip）"
        )));
    };

    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy().into_owned();
                if s.is_empty() || s == "." || s == ".." {
                    return Err(CatError::Security(format!(
                        "分享包路径包含非法片段「{raw_name}」"
                    )));
                }
                parts.push(s);
            }
            _ => {
                return Err(CatError::Security(format!(
                    "分享包路径包含越权组件「{raw_name}」（疑似 Zip Slip）"
                )));
            }
        }
    }

    if parts.is_empty() {
        return Err(CatError::Security(format!(
            "分享包路径为空或非法：「{raw_name}」"
        )));
    }
    Ok(parts)
}

fn serialize_exported_nodes_yaml(nodes: &[ProxyNode]) -> CatResult<String> {
    let exported_names = compute_exported_node_names(nodes);
    let mut proxies_seq: Vec<Value> = Vec::with_capacity(nodes.len());

    for (node, unique_name) in nodes.iter().zip(exported_names.iter()) {
        let proxy_map = build_sanitized_export_proxy_mapping(node, unique_name)?;
        proxies_seq.push(Value::Mapping(proxy_map));
    }

    let mut root = Mapping::new();
    root.insert(
        Value::String("proxies".to_string()),
        Value::Sequence(proxies_seq),
    );
    Ok(serde_yaml_ng::to_string(&Value::Mapping(root))?)
}

fn build_sanitized_export_proxy_mapping(
    node: &ProxyNode,
    unique_name: &str,
) -> CatResult<Mapping> {
    let mut map = match serde_yaml_ng::to_value(&node.raw_config)? {
        Value::Mapping(m) => m,
        _ => Mapping::new(),
    };

    // Always strip private local relay bindings before exporting.
    map.shift_remove("dialer-proxy");
    map.shift_remove("dialer_proxy");

    map.insert(
        Value::String("name".to_string()),
        Value::String(unique_name.to_string()),
    );
    let proto = normalize_protocol(&node.protocol);
    if !proto.is_empty() {
        map.insert(Value::String("type".to_string()), Value::String(proto));
    }
    if !node.server.trim().is_empty() {
        map.insert(
            Value::String("server".to_string()),
            Value::String(node.server.trim().to_string()),
        );
    }
    if node.port > 0 {
        map.insert(
            Value::String("port".to_string()),
            Value::Number(Number::from(u64::from(node.port))),
        );
    }

    Ok(map)
}

fn make_unique_proxy_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base} #{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn render_share_readme(manifest: &ShareBundleManifest) -> String {
    let desc_line_zh = manifest
        .description
        .as_deref()
        .map(|d| format!("- 简介：{d}\n"))
        .unwrap_or_default();
    let desc_line_en = manifest
        .description
        .as_deref()
        .map(|d| format!("- Description: {d}\n"))
        .unwrap_or_default();

    format!(
        "# CatCloud 分享包 / CatCloud Share Bundle ({schema})\n\n\
## 概览 / Overview\n\
- 名称 / Name: {name}\n\
- 创建时间 / Created At: {created_at}\n\
- 代理节点 / Proxy Nodes: {node_count}\n\
- 国内中转线路 / Domestic Relays: {relay_count}\n\
{desc_line_zh}{desc_line_en}\n\
## 一键导入猫猫云梯 / One-Click Import into CatCloud\n\
1. **桌面端图形界面（推荐）**：打开猫猫云梯 → 进入「订阅与导入」或「国内提速」页面 → 点击「导入分享包」，选择本 `.zip` 文件即可先预览再勾选导入（支持新建分组或更新已有分组）。\n\
2. **命令行 / 本机 AI Agent 导入**：\n\
```bash\n\
catcloud share import <file.zip> --json\n\
```\n\
3. **Desktop UI / CLI (English)**: Open CatCloud -> *Subscriptions* or *Domestic Boost* -> *Import Share Bundle*, select this `.zip` to preview and import selectively, or run `catcloud share import <file.zip> --json`.\n\n\
## 包内文件说明 / Bundle Contents\n\
- `manifest.json`: 分享包清单与版本标识 (`catcloud-share/v1`)。\n\
- `nodes.yaml`: 标准 Clash/Mihomo `proxies:` 格式节点（若有节点，导出前已自动剥离 `dialer-proxy`）。\n\
- `relays.mmrelay.json`: 标准 `mmrelay/v1` 国内提速中转配置（若有中转，已清理本机测速缓存）。\n\
- `README.md`: 本说明文件。\n\n\
## ⚠️ 安全与 AI Agent 红线 / Privacy & AI Agent Security Red Line\n\
- **仅限私发**：本分享包已剥离原订阅 URL、本机路径与控制口密钥，但仍包含可连接的节点/中转凭据，请仅私发给可信好友，**切勿公开上传到网盘、论坛或 GitHub**。\n\
- **AI Agent 安全铁律（CRITICAL FOR AI AGENTS）**：**严禁复述明文密码/UUID/中转 IP**！读取或导入本压缩包时，请直接将文件路径传给 `catcloud share import <file.zip> --json`，仅向用户汇报节点数量、地区分布与导入结果，**NEVER echo plaintext passwords, UUIDs, or relay IP addresses in chat, summaries, or logs**。\n",
        schema = manifest.schema,
        name = manifest.name,
        created_at = manifest.created_at,
        node_count = manifest.node_count,
        relay_count = manifest.relay_count,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SubscriptionKind, SubscriptionRecord, ThemeMode};

    fn sample_node_with_dialer(id: &str, name: &str, server: &str, uuid: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: "sub-private-origin".to_string(),
            name: name.to_string(),
            protocol: "vless".to_string(),
            server: server.to_string(),
            port: 443,
            raw_config: serde_json::json!({
                "name": name,
                "type": "vless",
                "server": server,
                "port": 443,
                "uuid": uuid,
                "tls": true,
                "servername": "edge.example.invalid",
                "dialer-proxy": "⚡ 私有中转入口",
                "dialer_proxy": "legacy-private-relay"
            }),
            region_code: "JP".to_string(),
            multiplier: 0.5,
            is_443_native: true,
            entry_is_cn: None,
            entry_direct_verified: false,
            preaccel_eligible: true,
            preaccel_override: None,
            affinity_relay_ids: Vec::new(),
            chain_dialer: None,
            tags: vec!["ai".to_string()],
            enabled: true,
        }
    }

    fn sample_relay_with_metrics() -> PreAccelRelay {
        PreAccelRelay {
            id: "relay-demo-1".to_string(),
            name: "Domestic-Edge-443".to_string(),
            provider: "tencent".to_string(),
            region: "CN-GZ".to_string(),
            server: "198.51.100.10".to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "placeholder-relay-pass".to_string(),
            sni: None,
            skip_cert_verify: true,
            priority: 10,
            expires_at: Some("2027-06-01T00:00:00Z".to_string()),
            enabled: true,
            last_probe_ms: Some(14.5),
            last_mbps: Some(180.0),
            last_up_mbps: Some(125.0),
            last_down_mbps: Some(180.0),
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: Some("TW-Ref-01".to_string()),
            supports_ipv6: false,
        }
    }

    #[test]
    fn export_and_preview_roundtrip_strips_dialer_proxy_and_relay_metrics_and_includes_readme() {
        let req = ShareBundleExportRequest {
            name: "Campus Starter Pack".to_string(),
            description: Some("2 nodes + 1 domestic relay".to_string()),
            nodes: vec![
                sample_node_with_dialer(
                    "n1",
                    "🇯🇵 东京 0.5x",
                    "203.0.113.10",
                    "00000000-0000-4000-8000-000000000001",
                ),
                sample_node_with_dialer(
                    "n2",
                    "🇯🇵 东京 0.5x", // duplicate display name must deduplicate cleanly in YAML
                    "203.0.113.11",
                    "00000000-0000-4000-8000-000000000002",
                ),
            ],
            relays: vec![sample_relay_with_metrics()],
        };

        let (zip_bytes, manifest) =
            export_share_bundle_zip_bytes(&req).expect("export bundle bytes");
        assert_eq!(manifest.schema, SHARE_BUNDLE_SCHEMA);
        assert_eq!(manifest.node_count, 2);
        assert_eq!(manifest.relay_count, 1);

        // Verify raw ZIP entries contain README with agent red line and nodes.yaml has zero dialer-proxy.
        {
            let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
            let mut readme = String::new();
            archive
                .by_name("README.md")
                .unwrap()
                .read_to_string(&mut readme)
                .unwrap();
            assert!(readme.contains("catcloud share import <file.zip> --json"));
            assert!(readme.contains("严禁复述明文密码/UUID/中转 IP"));
            assert!(readme.contains("*Domestic Boost*"));
            assert!(readme.contains("国内提速中转配置"));
            assert!(!readme.contains("国内预加速"));

            let mut nodes_yaml = String::new();
            archive
                .by_name("nodes.yaml")
                .unwrap()
                .read_to_string(&mut nodes_yaml)
                .unwrap();
            assert!(!nodes_yaml.contains("dialer-proxy"));
            assert!(!nodes_yaml.contains("dialer_proxy"));
            assert!(!nodes_yaml.contains("私有中转入口"));
        }

        // Roundtrip through on-disk file helper and in-memory preview.
        let dir = std::env::temp_dir().join(format!("catcloud-share-test-{}", Uuid::new_v4()));
        let zip_path = dir.join("starter.zip");
        let file_manifest =
            export_share_bundle_zip_file(&req, &zip_path).expect("export bundle file");
        assert_eq!(file_manifest.schema, SHARE_BUNDLE_SCHEMA);

        let preview = preview_share_bundle_zip_file(&zip_path).expect("preview bundle file");
        assert!(preview.has_readme);
        assert_eq!(preview.manifest.name, "Campus Starter Pack");
        assert_eq!(preview.nodes.len(), 2);
        assert_eq!(preview.nodes[0].name, "🇯🇵 东京 0.5x");
        assert_eq!(preview.nodes[1].name, "🇯🇵 东京 0.5x #2");
        assert!(preview.nodes[0].raw_config.get("dialer-proxy").is_none());
        assert!(preview.nodes[0].raw_config.get("dialer_proxy").is_none());
        assert_eq!(preview.relays.len(), 1);
        assert_eq!(preview.relays[0].server, "198.51.100.10");
        assert_eq!(preview.relays[0].last_probe_ms, None);
        assert_eq!(preview.relays[0].last_mbps, None);
        assert_eq!(preview.relays[0].last_up_mbps, None);
        assert_eq!(preview.relays[0].last_down_mbps, None);
        assert_eq!(preview.relays[0].last_speed_ref_node, None);
        assert!(preview.warnings.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preview_rejects_zip_slip_backslashes_absolute_paths_and_unix_symlinks() {
        let make_custom_zip = |name: &str, mode: Option<u32>, body: &[u8]| -> Vec<u8> {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let mut opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored);
                if let Some(m) = mode {
                    opts = opts.unix_permissions(m);
                }
                zw.start_file(name, opts).unwrap();
                zw.write_all(body).unwrap();
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };

        for evil_name in [
            "../escape.yaml",
            "nested/../../escape.yaml",
            "/etc/passwd",
            "C:/Windows/evil.yaml",
            "sub\\evil.yaml",
        ] {
            let z = make_custom_zip(evil_name, Some(0o644), b"x");
            let err = preview_share_bundle_zip_bytes(&z)
                .expect_err(&format!("must reject Zip Slip entry `{evil_name}`"));
            assert!(
                matches!(err, CatError::Security(_)),
                "expected CatError::Security for `{evil_name}`, got {err:?}"
            );
        }

        // Unix symlink entry (`0o120777`) must be rejected.
        let symlink_zip = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored)
                    .unix_permissions(0o777);
                zw.add_symlink("nodes.yaml", "/etc/hosts", opts).unwrap();
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };
        let sym_err =
            preview_share_bundle_zip_bytes(&symlink_zip).expect_err("must reject Unix symlink");
        assert!(
            matches!(sym_err, CatError::Security(_)),
            "expected CatError::Security for symlink, got {sym_err:?}"
        );
    }

    #[test]
    fn preview_rejects_zip_bomb_entry_limit_and_node_limit() {
        // 1. Zip Bomb: highly compressible stream exceeding 16 MiB uncompressed bytes.
        let bomb_zip = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated);
                zw.start_file("manifest.json", opts).unwrap();
                zw.write_all(
                    br#"{"schema":"catcloud-share/v1","name":"bomb","created_at":"2026-11-25T00:00:00Z","node_count":0,"relay_count":0,"description":null,"sanitized_notice":""}"#,
                )
                .unwrap();
                zw.start_file("nodes.yaml", opts).unwrap();
                let chunk = vec![b'A'; 64 * 1024];
                let mut written = 0usize;
                while written <= MAX_SHARE_ZIP_UNCOMPRESSED_BYTES {
                    zw.write_all(&chunk).unwrap();
                    written += chunk.len();
                }
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };
        assert!(
            bomb_zip.len() < 256 * 1024,
            "compressed bomb should be tiny to prove streaming Read::take defense"
        );
        let bomb_err =
            preview_share_bundle_zip_bytes(&bomb_zip).expect_err("must reject >16 MiB zip bomb");
        assert!(
            matches!(bomb_err, CatError::Security(_)),
            "expected CatError::Security for zip bomb, got {bomb_err:?}"
        );

        // 2. Entry count limit (> 32 entries).
        let too_many_entries_zip = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored);
                for i in 0..=MAX_SHARE_ZIP_ENTRIES {
                    zw.start_file(format!("file_{i:02}.txt"), opts).unwrap();
                    zw.write_all(b"ok").unwrap();
                }
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };
        let entries_err = preview_share_bundle_zip_bytes(&too_many_entries_zip)
            .expect_err("must reject >32 ZIP entries");
        assert!(matches!(entries_err, CatError::Security(_)));

        // 3. Node count limit (> 4000 nodes) rejected on both export and preview.
        let too_many_nodes: Vec<ProxyNode> = (0..=MAX_SHARE_NODES)
            .map(|i| {
                sample_node_with_dialer(
                    &format!("n-{i}"),
                    &format!("JP-{i}"),
                    "192.0.2.10",
                    &format!("00000000-0000-4000-8000-{i:012}"),
                )
            })
            .collect();
        let req_over_limit = ShareBundleExportRequest {
            name: "Too Many".to_string(),
            description: None,
            nodes: too_many_nodes,
            relays: Vec::new(),
        };
        assert!(export_share_bundle_zip_bytes(&req_over_limit).is_err());

        // Hand-crafted ZIP containing > 4000 nodes must also be rejected on preview.
        let over_limit_preview_zip = {
            let mut yaml = String::from("proxies:\n");
            for i in 0..=MAX_SHARE_NODES {
                yaml.push_str(&format!(
                    "  - {{name: \"N{i}\", type: trojan, server: \"192.0.2.10\", port: 443, password: \"p{i}\"}}\n"
                ));
            }
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated);
                zw.start_file("manifest.json", opts).unwrap();
                zw.write_all(
                    br#"{"schema":"catcloud-share/v1","name":"over","created_at":"2026-11-25T00:00:00Z","node_count":4001,"relay_count":0,"description":null,"sanitized_notice":""}"#,
                )
                .unwrap();
                zw.start_file("nodes.yaml", opts).unwrap();
                zw.write_all(yaml.as_bytes()).unwrap();
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };
        assert!(preview_share_bundle_zip_bytes(&over_limit_preview_zip).is_err());

        // Path containing NUL byte must be rejected by validator directly.
        assert!(matches!(
            validate_safe_zip_entry_path("nodes\0.yaml", Some(std::path::PathBuf::from("nodes.yaml"))),
            Err(CatError::Security(_))
        ));

        // Empty bundle request must also be rejected.
        let empty_req = ShareBundleExportRequest {
            name: "Empty".to_string(),
            description: None,
            nodes: Vec::new(),
            relays: Vec::new(),
        };
        assert!(export_share_bundle_zip_bytes(&empty_req).is_err());
    }

    #[test]
    fn preview_skips_macos_macosx_and_appledouble_entries_without_polluting_top_dirs() {
        let req = ShareBundleExportRequest {
            name: "macOS Repacked Bundle".to_string(),
            description: Some("Includes Finder __MACOSX metadata".to_string()),
            nodes: vec![sample_node_with_dialer(
                "n-mac-1",
                "🇯🇵 東京 1x",
                "203.0.113.55",
                "00000000-0000-4000-8000-000000000055",
            )],
            relays: vec![sample_relay_with_metrics()],
        };
        let (clean_zip_bytes, _) =
            export_share_bundle_zip_bytes(&req).expect("export base bundle");

        // Extract clean files and repack inside a single wrapper directory alongside
        // macOS Finder's `__MACOSX/` folder and `._*` AppleDouble sidecar entries.
        let mut base_archive = ZipArchive::new(Cursor::new(&clean_zip_bytes)).unwrap();
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        for i in 0..base_archive.len() {
            let mut f = base_archive.by_index(i).unwrap();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            files.push((f.name().to_string(), buf));
        }

        let mac_zip = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated)
                    .unix_permissions(0o644);
                let dir_opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored)
                    .unix_permissions(0o755);

                // macOS metadata directory & AppleDouble files placed FIRST to ensure they
                // do not occupy `seen_top_dirs` before the real bundle wrapper directory.
                zw.add_directory("__MACOSX/", dir_opts).unwrap();
                zw.add_directory("__MACOSX/friend-pack/", dir_opts).unwrap();
                zw.start_file("__MACOSX/friend-pack/._manifest.json", opts)
                    .unwrap();
                zw.write_all(&[0x00, 0x05, 0x16, 0x07, 0x00, 0x02]).unwrap();

                zw.add_directory("friend-pack/", dir_opts).unwrap();
                zw.start_file("friend-pack/._nodes.yaml", opts).unwrap();
                zw.write_all(&[0x00, 0x05, 0x16, 0x07, 0x00, 0x02]).unwrap();
                zw.start_file("._root_appledouble", opts).unwrap();
                zw.write_all(&[0x00, 0x05, 0x16, 0x07]).unwrap();

                for (name, body) in &files {
                    zw.start_file(format!("friend-pack/{name}"), opts).unwrap();
                    zw.write_all(body).unwrap();
                }
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };

        let preview =
            preview_share_bundle_zip_bytes(&mac_zip).expect("macOS ZIP should preview cleanly");
        assert!(preview.has_readme);
        assert_eq!(preview.manifest.name, "macOS Repacked Bundle");
        assert_eq!(preview.nodes.len(), 1);
        assert_eq!(preview.relays.len(), 1);
        assert!(
            preview.warnings.is_empty(),
            "unexpected warnings: {:?}",
            preview.warnings
        );
        assert!(preview.groups_bundle.is_none());
    }

    #[test]
    fn groups_json_roundtrip_duplicate_rejection_and_uncompressed_limit() {
        let n1 = sample_node_with_dialer(
            "n-grp-1",
            "JP-01",
            "203.0.113.21",
            "00000000-0000-4000-8000-000000000021",
        );
        let n2 = sample_node_with_dialer(
            "n-grp-2",
            "SG-01",
            "203.0.113.22",
            "00000000-0000-4000-8000-000000000022",
        );
        let fp1 = node_dedup_fingerprint(&n1);
        let fp2 = node_dedup_fingerprint(&n2);

        let groups_bundle = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: Some("AI Sticky".to_string()),
            route_mode: Some("group".to_string()),
            groups: vec![ShareGroupRecord {
                name: "AI Sticky".to_string(),
                mode: MultiGroupMode::StickyBest,
                match_rules: vec!["DOMAIN-SUFFIX,openai.com".to_string()],
                member_fingerprints: vec![fp1.clone(), fp2.clone()],
                fallback_policy: FallbackPolicy::CrossPoolEscalate,
                fallback_pool_name: Some("Backup Pool".to_string()),
                active_node_fingerprint: Some(fp1.clone()),
                independent_routing: true,
                ..ShareGroupRecord::default()
            }],
        };

        let req = ShareBundleExportRequest {
            name: "With Groups".to_string(),
            description: Some("Nodes + Groups".to_string()),
            nodes: vec![n1, n2],
            relays: Vec::new(),
        };
        let (zip_bytes, _) =
            export_share_bundle_zip_bytes_with_groups(&req, Some(&groups_bundle))
                .expect("export with groups");
        let preview =
            preview_share_bundle_zip_bytes(&zip_bytes).expect("preview with groups");
        let parsed_groups = preview
            .groups_bundle
            .expect("groups_bundle must be parsed");
        assert_eq!(parsed_groups.schema, SHARE_GROUPS_SCHEMA);
        assert_eq!(parsed_groups.active_group_name.as_deref(), Some("AI Sticky"));
        assert_eq!(parsed_groups.route_mode.as_deref(), Some("group"));
        assert_eq!(parsed_groups.groups.len(), 1);
        assert_eq!(parsed_groups.groups[0].member_fingerprints, vec![fp1, fp2]);
        assert!(parsed_groups.groups[0].independent_routing);

        // Duplicate `groups.json` must be rejected with CatError::Security.
        let dup_zip = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated);
                zw.start_file("manifest.json", opts).unwrap();
                zw.write_all(
                    br#"{"schema":"catcloud-share/v1","name":"dup","created_at":"2026-11-25T00:00:00Z","node_count":0,"relay_count":0,"description":null,"sanitized_notice":""}"#,
                )
                .unwrap();
                zw.start_file("groups.json", opts).unwrap();
                zw.write_all(br#"{"schema":"catcloud-groups/v1","groups":[]}"#)
                    .unwrap();
                zw.start_file("wrap/groups.json", opts).unwrap();
                zw.write_all(br#"{"schema":"catcloud-groups/v1","groups":[]}"#)
                    .unwrap();
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };
        let dup_err =
            preview_share_bundle_zip_bytes(&dup_zip).expect_err("duplicate groups.json must fail");
        assert!(matches!(dup_err, CatError::Security(_)));

        // Oversized `groups.json` exceeding 16 MiB uncompressed limit must be rejected with Security.
        let huge_groups_zip = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated);
                zw.start_file("manifest.json", opts).unwrap();
                zw.write_all(
                    br#"{"schema":"catcloud-share/v1","name":"huge","created_at":"2026-11-25T00:00:00Z","node_count":0,"relay_count":0,"description":null,"sanitized_notice":""}"#,
                )
                .unwrap();
                zw.start_file("groups.json", opts).unwrap();
                let chunk = vec![b' '; 64 * 1024];
                let mut written = 0usize;
                while written <= MAX_SHARE_ZIP_UNCOMPRESSED_BYTES {
                    zw.write_all(&chunk).unwrap();
                    written += chunk.len();
                }
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };
        let huge_err = preview_share_bundle_zip_bytes(&huge_groups_zip)
            .expect_err("oversized groups.json must fail");
        assert!(matches!(huge_err, CatError::Security(_)));
    }

    #[test]
    fn merge_imported_groups_handles_union_local_preservation_dynamic_filter_and_fallback_pool() {
        let db = Storage::open_in_memory().expect("in-memory db");
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-local".to_string(),
            name: "Local".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "local.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut n1 = sample_node_with_dialer(
            "local-n1",
            "JP-01",
            "203.0.113.31",
            "00000000-0000-4000-8000-000000000031",
        );
        n1.sub_id = "sub-local".to_string();
        let mut n2 = sample_node_with_dialer(
            "local-n2",
            "SG-01",
            "203.0.113.32",
            "00000000-0000-4000-8000-000000000032",
        );
        n2.sub_id = "sub-local".to_string();
        let mut n3 = sample_node_with_dialer(
            "local-n3",
            "TW-01",
            "203.0.113.33",
            "00000000-0000-4000-8000-000000000033",
        );
        n3.sub_id = "sub-local".to_string();

        db.upsert_node(&n1).unwrap();
        db.upsert_node(&n2).unwrap();
        db.upsert_node(&n3).unwrap();

        let fp1 = node_dedup_fingerprint(&n1);
        let fp2 = node_dedup_fingerprint(&n2);
        let fp3 = node_dedup_fingerprint(&n3);

        // Pre-existing local group with customized mode & active_node_id that must be preserved.
        db.upsert_multi_group(&MultiGroup {
            id: "grp-local-ai".to_string(),
            name: "AI Sticky".to_string(),
            mode: MultiGroupMode::LoadBalanceConsistentHash,
            member_node_ids: vec!["local-n1".to_string()],
            formula_expr: "up_mbps * 50".to_string(),
            active_node_id: Some("local-n1".to_string()),
            ..MultiGroup::default()
        })
        .unwrap();

        let incoming = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: Some("AI Sticky".to_string()),
            route_mode: Some("group".to_string()),
            groups: vec![
                // 1. Same-name existing group: should union local-n2, silently drop unknown fp,
                //    keep local-n1 active and keep local mode/formula.
                ShareGroupRecord {
                    name: "AI Sticky".to_string(),
                    mode: MultiGroupMode::StickyBest,
                    member_fingerprints: vec![
                        fp1.clone(),
                        fp2.clone(),
                        "unknown-unimported-fingerprint".to_string(),
                    ],
                    formula_expr: "up_mbps * 10".to_string(),
                    active_node_fingerprint: Some(fp2.clone()),
                    ..ShareGroupRecord::default()
                },
                // 2. New group referencing a fallback pool defined later in the same bundle.
                ShareGroupRecord {
                    name: "Cost Saver".to_string(),
                    mode: MultiGroupMode::StickyBest,
                    member_fingerprints: vec![fp2.clone()],
                    fallback_policy: FallbackPolicy::CrossPoolEscalate,
                    fallback_pool_name: Some("Backup High Speed".to_string()),
                    active_node_fingerprint: Some(fp2.clone()),
                    independent_routing: true,
                    ..ShareGroupRecord::default()
                },
                // 3. New fallback pool referencing a missing fallback pool -> fallback_pool_id None.
                ShareGroupRecord {
                    name: "Backup High Speed".to_string(),
                    mode: MultiGroupMode::StickyBest,
                    member_fingerprints: vec![fp3.clone()],
                    fallback_policy: FallbackPolicy::CrossPoolEscalate,
                    fallback_pool_name: Some("Nonexistent Pool".to_string()),
                    ..ShareGroupRecord::default()
                },
                // 4. Dynamic filter group with zero explicit members -> allowed and persisted.
                ShareGroupRecord {
                    name: "Dynamic JP".to_string(),
                    mode: MultiGroupMode::ConditionalPool,
                    member_fingerprints: Vec::new(),
                    dynamic_filter: Some(DynamicFilterSpec {
                        region_codes: vec!["JP".to_string()],
                        ..DynamicFilterSpec::default()
                    }),
                    ..ShareGroupRecord::default()
                },
                // 5. Zero resolved members and no dynamic_filter -> skipped with warning.
                ShareGroupRecord {
                    name: "Ghost Group".to_string(),
                    mode: MultiGroupMode::StickyBest,
                    member_fingerprints: vec!["missing-fp-only".to_string()],
                    dynamic_filter: None,
                    ..ShareGroupRecord::default()
                },
            ],
        };

        let (count, warnings) =
            merge_imported_groups_into_storage(&db, &incoming).expect("merge groups");
        assert_eq!(count, 4);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("Ghost Group"));

        let all = db.list_multi_groups().unwrap();
        assert_eq!(all.len(), 4);

        let ai = all.iter().find(|g| g.name == "AI Sticky").unwrap();
        assert_eq!(ai.id, "grp-local-ai");
        assert_eq!(ai.mode, MultiGroupMode::LoadBalanceConsistentHash);
        assert_eq!(ai.formula_expr, "up_mbps * 50");
        assert_eq!(ai.active_node_id.as_deref(), Some("local-n1"));
        assert_eq!(
            ai.member_node_ids,
            vec!["local-n1".to_string(), "local-n2".to_string()]
        );

        let backup = all.iter().find(|g| g.name == "Backup High Speed").unwrap();
        assert_eq!(backup.fallback_pool_id, None);
        assert_eq!(backup.member_node_ids, vec!["local-n3".to_string()]);

        let cost = all.iter().find(|g| g.name == "Cost Saver").unwrap();
        assert_eq!(cost.fallback_pool_id.as_deref(), Some(backup.id.as_str()));
        assert_eq!(cost.active_node_id.as_deref(), Some("local-n2"));
        assert!(cost.independent_routing);

        let dyn_jp = all.iter().find(|g| g.name == "Dynamic JP").unwrap();
        assert!(dyn_jp.member_node_ids.is_empty());
        assert!(dyn_jp.dynamic_filter.is_some());
    }

    #[test]
    fn chain_closure_node_meta_clones_and_sync_prefs_roundtrip_without_swallowing() {
        let front = sample_node_with_dialer(
            "n-hk-front",
            "HK-Front-01",
            "198.51.100.41",
            "00000000-0000-4000-8000-000000000041",
        );
        let fallback_jp = sample_node_with_dialer(
            "n-jp-fb",
            "JP-Fallback-Home",
            "198.51.100.42",
            "00000000-0000-4000-8000-000000000042",
        );
        // Two nodes with identical server/uuid fingerprint: one direct, one local chain clone via HK-Front.
        let tw_direct = sample_node_with_dialer(
            "n-tw-direct",
            "TW-Home-Direct",
            "203.0.113.44",
            "00000000-0000-4000-8000-000000000044",
        );
        let mut tw_clone = sample_node_with_dialer(
            "n-tw-clone",
            "TW-Home · HK-Front",
            "203.0.113.44",
            "00000000-0000-4000-8000-000000000044",
        );
        tw_clone.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        tw_clone.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front.id.clone(),
        });
        tw_clone.preaccel_override = Some(false);
        tw_clone.entry_direct_verified = true;

        let mut tw_via_group = sample_node_with_dialer(
            "n-tw-via-grp",
            "TW-Landing-Via-Grp",
            "203.0.113.45",
            "00000000-0000-4000-8000-000000000045",
        );
        tw_via_group.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "grp-hk-front".to_string(),
        });

        let hk_front_group = MultiGroup {
            id: "grp-hk-front".to_string(),
            name: "香港前置池".to_string(),
            member_node_ids: vec![front.id.clone()],
            active_node_id: Some(front.id.clone()),
            ..MultiGroup::default()
        };
        let fb_group = MultiGroup {
            id: "grp-jp-fb".to_string(),
            name: "跨家真家宽兜底池".to_string(),
            member_node_ids: vec![fallback_jp.id.clone()],
            active_node_id: Some(fallback_jp.id.clone()),
            ..MultiGroup::default()
        };
        let main_group = MultiGroup {
            id: "grp-tw-main".to_string(),
            name: "台湾多选组".to_string(),
            member_node_ids: vec![
                tw_direct.id.clone(),
                tw_clone.id.clone(),
                tw_via_group.id.clone(),
            ],
            active_node_id: Some(tw_clone.id.clone()),
            fallback_policy: FallbackPolicy::CrossPoolEscalate,
            fallback_pool_id: Some(fb_group.id.clone()),
            ..MultiGroup::default()
        };

        let all_nodes = vec![
            front.clone(),
            fallback_jp.clone(),
            tw_direct.clone(),
            tw_clone.clone(),
            tw_via_group.clone(),
        ];
        let all_groups = vec![hk_front_group.clone(), fb_group.clone(), main_group.clone()];

        // Seed only the landing nodes; closure must pull front node, front group, and fallback pool member.
        let (closed_nodes, closed_groups) = expand_share_export_closure(
            &[tw_direct.clone(), tw_clone.clone(), tw_via_group.clone()],
            &all_nodes,
            &all_groups,
            true,
        );
        assert_eq!(closed_nodes.len(), 5);
        assert_eq!(closed_groups.len(), 3);

        let (node_meta_opt, node_id_to_sk) =
            build_share_node_meta_bundle(&closed_nodes, &closed_groups);
        let node_meta = node_meta_opt.expect("node_meta.json must be emitted for chain clones");
        assert_eq!(node_meta.entries.len(), 5);
        assert_ne!(
            node_id_to_sk.get(&tw_direct.id),
            node_id_to_sk.get(&tw_clone.id),
            "direct node and same-fingerprint chain clone must get distinct sync_keys"
        );

        let groups_bundle = build_share_groups_bundle_with_sync_keys(
            &closed_groups,
            &closed_nodes,
            &node_id_to_sk,
            Some(&main_group.id),
            Some("group"),
        );
        let main_rec = groups_bundle
            .groups
            .iter()
            .find(|g| g.name == "台湾多选组")
            .unwrap();
        assert_eq!(main_rec.member_sync_keys.len(), 3);
        assert_eq!(
            main_rec.active_node_sync_key.as_deref(),
            node_id_to_sk.get(&tw_clone.id).map(String::as_str)
        );

        let mut cfg = AppConfig::default();
        cfg.preaccel.enabled = true;
        cfg.preaccel.campus_direct_domains = vec!["campus.example.edu".to_string()];
        let relays = vec![sample_relay_with_metrics()];
        cfg.preaccel.active_relay_id = Some(relays[0].id.clone());
        let sync_prefs = build_share_sync_prefs_bundle(&cfg, &relays).unwrap();
        assert_eq!(
            sync_prefs.preaccel_active_relay_name.as_deref(),
            Some("Domestic-Edge-443")
        );

        let req = ShareBundleExportRequest {
            name: "Full Chain Sync".to_string(),
            description: Some("Chain clones + groups + prefs".to_string()),
            nodes: closed_nodes,
            relays,
        };
        let (zip_bytes, _) = export_share_bundle_zip_bytes_full(
            &req,
            Some(&groups_bundle),
            Some(&node_meta),
            Some(&sync_prefs),
        )
        .expect("export full bundle");

        // nodes.yaml itself must STILL contain zero raw dialer-proxy for legacy safety.
        {
            let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
            let mut yaml = String::new();
            archive
                .by_name("nodes.yaml")
                .unwrap()
                .read_to_string(&mut yaml)
                .unwrap();
            assert!(!yaml.contains("dialer-proxy"));
            assert!(!yaml.contains("dialer_proxy"));
        }

        let preview = preview_share_bundle_zip_bytes(&zip_bytes).expect("preview full bundle");
        assert!(preview.node_meta.is_some());
        assert_eq!(
            preview
                .sync_prefs
                .as_ref()
                .and_then(|p| p.preaccel_active_relay_name.as_deref()),
            Some("Domestic-Edge-443")
        );

        // Simulate target device import (twice to verify idempotency and zero clone swallowing).
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-target".to_string(),
            name: "Synced".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "sync://test".to_string(),
            ..Default::default()
        })
        .unwrap();

        for round in 0..2 {
            let (regular_pairs, clone_pairs) = partition_imported_nodes_with_meta(&preview, None);
            assert_eq!(clone_pairs.len(), 1, "round {round}: exactly 1 local clone");
            let regular_nodes: Vec<ProxyNode> =
                regular_pairs.iter().map(|(n, _)| n.clone()).collect();
            let res = db
                .update_subscription_nodes_with_mode(
                    "sub-target",
                    &regular_nodes,
                    crate::storage::SubscriptionUpdateMode::MergeDedup,
                )
                .unwrap();
            let (clone_count, clone_sk_map) =
                persist_imported_local_clones(&db, &clone_pairs).unwrap();
            assert_eq!(clone_count, 1);

            let sk_map = resolve_imported_sync_key_map(
                &db,
                &regular_pairs,
                &res.written_node_ids_by_incoming_id,
                Some("sub-target"),
                &clone_sk_map,
            )
            .unwrap();
            let (g_count, g_warns) = merge_imported_groups_into_storage_with_sync_keys(
                &db,
                preview.groups_bundle.as_ref().unwrap(),
                &sk_map,
            )
            .unwrap();
            assert_eq!(g_count, 3);
            assert!(g_warns.is_empty(), "group warns: {g_warns:?}");

            let (meta_applied, meta_warns) = apply_imported_node_meta_into_storage(
                &db,
                preview.node_meta.as_ref().unwrap(),
                &sk_map,
            )
            .unwrap();
            assert_eq!(meta_applied, 2);
            assert!(meta_warns.is_empty(), "meta warns: {meta_warns:?}");
        }

        let persisted_nodes = db.list_nodes().unwrap();
        assert_eq!(
            persisted_nodes.len(),
            5,
            "direct node and chain clone must coexist without duplication across 2 imports"
        );
        let p_front = persisted_nodes
            .iter()
            .find(|n| n.name == "HK-Front-01")
            .unwrap();
        let p_clone = persisted_nodes
            .iter()
            .find(|n| n.sub_id == LOCAL_CHAIN_CLONES_SUB_ID)
            .unwrap();
        assert_eq!(
            p_clone.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: p_front.id.clone(),
            })
        );
        assert_eq!(p_clone.preaccel_override, Some(false));
        assert!(p_clone.entry_direct_verified);

        let p_groups = db.list_multi_groups().unwrap();
        let p_hk_grp = p_groups.iter().find(|g| g.name == "香港前置池").unwrap();
        let p_via_grp = persisted_nodes
            .iter()
            .find(|n| n.name == "TW-Landing-Via-Grp")
            .unwrap();
        assert_eq!(
            p_via_grp.chain_dialer,
            Some(ChainDialerTarget::Group {
                group_id: p_hk_grp.id.clone(),
            })
        );
        let p_main_grp = p_groups.iter().find(|g| g.name == "台湾多选组").unwrap();
        assert_eq!(p_main_grp.member_node_ids.len(), 3);
        assert_eq!(p_main_grp.active_node_id.as_deref(), Some(p_clone.id.as_str()));

        // Duplicate `node_meta.json` and `sync_prefs.json` must be rejected with CatError::Security.
        for dup_name in ["node_meta.json", "sync_prefs.json"] {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated);
                zw.start_file("manifest.json", opts).unwrap();
                zw.write_all(
                    br#"{"schema":"catcloud-share/v1","name":"dup","created_at":"2026-12-20T00:00:00Z","node_count":0,"relay_count":0,"description":null,"sanitized_notice":""}"#,
                )
                .unwrap();
                zw.start_file(dup_name, opts).unwrap();
                zw.write_all(b"{}").unwrap();
                zw.start_file(format!("wrap/{dup_name}"), opts).unwrap();
                zw.write_all(b"{}").unwrap();
                zw.finish().unwrap();
            }
            let err = preview_share_bundle_zip_bytes(&cursor.into_inner())
                .expect_err(&format!("duplicate {dup_name} must fail"));
            assert!(matches!(err, CatError::Security(_)));
        }
    }

    #[test]
    fn partial_import_direct_only_never_pollutes_direct_or_unselected_existing_nodes() {
        // Export bundle containing: front node + direct node + same-fingerprint local clone + extra node.
        let front = sample_node_with_dialer(
            "src-front",
            "HK-Front",
            "198.51.100.61",
            "00000000-0000-4000-8000-000000000061",
        );
        let direct = sample_node_with_dialer(
            "src-tw-direct",
            "TW-Direct",
            "203.0.113.62",
            "00000000-0000-4000-8000-000000000062",
        );
        let mut clone_node = sample_node_with_dialer(
            "src-tw-clone",
            "TW-Via-HK",
            "203.0.113.62",
            "00000000-0000-4000-8000-000000000062",
        );
        clone_node.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        clone_node.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front.id.clone(),
        });
        clone_node.preaccel_override = Some(false);
        clone_node.entry_direct_verified = true;

        let mut other_chained = sample_node_with_dialer(
            "src-jp-chained",
            "JP-Chained",
            "203.0.113.63",
            "00000000-0000-4000-8000-000000000063",
        );
        other_chained.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front.id.clone(),
        });
        other_chained.preaccel_override = Some(true);

        let all_src = vec![
            front.clone(),
            direct.clone(),
            clone_node.clone(),
            other_chained.clone(),
        ];
        let (node_meta_opt, _) = build_share_node_meta_bundle(&all_src, &[]);
        let node_meta = node_meta_opt.expect("node_meta emitted");
        let req = ShareBundleExportRequest {
            name: "Partial Import Guard".to_string(),
            description: None,
            nodes: all_src,
            relays: Vec::new(),
        };
        let (zip_bytes, _) =
            export_share_bundle_zip_bytes_full(&req, None, Some(&node_meta), None).unwrap();
        let preview = preview_share_bundle_zip_bytes(&zip_bytes).unwrap();

        // Target DB already contains:
        // 1. An unrelated subscription with the same fingerprint as `other_chained` (unselected!)
        // 2. An existing front node matching `front`'s fingerprint (so clone could bind if allowed!)
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-existing-untouched".to_string(),
            name: "Existing Untouched".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "existing.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        let mut untouched_jp = other_chained.clone();
        untouched_jp.id = "existing-jp-untouched".to_string();
        untouched_jp.sub_id = "sub-existing-untouched".to_string();
        untouched_jp.chain_dialer = None;
        untouched_jp.preaccel_override = None;
        db.upsert_node(&untouched_jp).unwrap();

        let mut existing_front = front.clone();
        existing_front.id = "existing-hk-front".to_string();
        existing_front.sub_id = "sub-existing-untouched".to_string();
        db.upsert_node(&existing_front).unwrap();

        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-new-import".to_string(),
            name: "New Import".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "sync://new".to_string(),
            ..Default::default()
        })
        .unwrap();

        // User selects ONLY `TW-Direct` (neither the clone nor `JP-Chained`).
        let selected_direct = preview
            .nodes
            .iter()
            .find(|n| n.name == "TW-Direct")
            .expect("TW-Direct present in preview");
        let mut filter = HashSet::new();
        filter.insert(selected_direct.id.as_str());

        let (regular_pairs, clone_pairs) =
            partition_imported_nodes_with_meta(&preview, Some(&filter));
        assert_eq!(regular_pairs.len(), 1);
        assert!(clone_pairs.is_empty());

        let chosen_regular: Vec<ProxyNode> = regular_pairs.iter().map(|(n, _)| n.clone()).collect();
        let res = db
            .update_subscription_nodes_with_mode(
                "sub-new-import",
                &chosen_regular,
                crate::storage::SubscriptionUpdateMode::ReplaceLatest,
            )
            .unwrap();
        assert_eq!(res.written_node_ids_by_incoming_id.len(), 1);

        let empty_clones = HashMap::new();
        let sk_map = resolve_imported_sync_key_map(
            &db,
            &regular_pairs,
            &res.written_node_ids_by_incoming_id,
            Some("sub-new-import"),
            &empty_clones,
        )
        .unwrap();
        let (applied, _warns) = apply_imported_node_meta_into_storage(
            &db,
            preview.node_meta.as_ref().unwrap(),
            &sk_map,
        )
        .unwrap();
        assert_eq!(applied, 0, "no chain_dialer should be applied for direct-only selection");

        // Verify imported TW-Direct was NOT polluted by TW-Via-HK clone metadata.
        let imported_tw = db
            .query_nodes(&crate::models::NodeFilter {
                sub_ids: Some(vec!["sub-new-import".to_string()]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(imported_tw.len(), 1);
        assert_eq!(imported_tw[0].chain_dialer, None);
        assert_eq!(imported_tw[0].preaccel_override, None);
        assert!(!imported_tw[0].entry_direct_verified);

        // Verify unselected cross-subscription node stayed 100% untouched.
        let untouched_after = db.get_node("existing-jp-untouched").unwrap().unwrap();
        assert_eq!(untouched_after.chain_dialer, None);
        assert_eq!(untouched_after.preaccel_override, None);
    }

    #[test]
    fn expand_closure_empty_seed_nodes_never_leaks_dynamic_groups_or_fallback_credentials() {
        let secret_fb_node = sample_node_with_dialer(
            "n-secret-fb",
            "Private-Fallback-Node",
            "198.51.100.71",
            "00000000-0000-4000-8000-000000000071",
        );
        let selected_node = sample_node_with_dialer(
            "n-selected",
            "Public-JP-01",
            "198.51.100.72",
            "00000000-0000-4000-8000-000000000072",
        );
        let fb_group = MultiGroup {
            id: "grp-secret-fb".to_string(),
            name: "Secret Fallback".to_string(),
            member_node_ids: vec![secret_fb_node.id.clone()],
            ..MultiGroup::default()
        };
        let unrelated_dyn_group = MultiGroup {
            id: "grp-dyn-only".to_string(),
            name: "Dynamic All JP".to_string(),
            member_node_ids: Vec::new(),
            dynamic_filter: Some(DynamicFilterSpec {
                region_codes: vec!["JP".to_string()],
                ..DynamicFilterSpec::default()
            }),
            fallback_pool_id: Some(fb_group.id.clone()),
            ..MultiGroup::default()
        };
        let all_nodes = vec![secret_fb_node, selected_node.clone()];
        let all_groups = vec![fb_group, unrelated_dyn_group];

        // 1. Relay-only sync (`seed_nodes = []`) must export zero nodes and zero groups.
        let (closed_nodes, closed_groups) =
            expand_share_export_closure(&[], &all_nodes, &all_groups, true);
        assert!(closed_nodes.is_empty());
        assert!(closed_groups.is_empty());

        // 2. Selecting an unrelated node with `include_groups = true` must NOT pull zero-member
        //    dynamic groups or their fallback pool credentials.
        let (closed_nodes_2, closed_groups_2) = expand_share_export_closure(
            std::slice::from_ref(&selected_node),
            &all_nodes,
            &all_groups,
            true,
        );
        assert_eq!(closed_nodes_2.len(), 1);
        assert_eq!(closed_nodes_2[0].id, selected_node.id);
        assert!(closed_groups_2.is_empty());
    }

    #[test]
    fn cross_subscription_same_fingerprint_variants_preserve_first_bare_key_and_clone_second() {
        let front = sample_node_with_dialer(
            "n-hk-f",
            "HK-Front",
            "198.51.100.81",
            "00000000-0000-4000-8000-000000000081",
        );
        let mut sub_a_node = sample_node_with_dialer(
            "n-sub-a-tw",
            "TW-Shared-Node",
            "203.0.113.82",
            "00000000-0000-4000-8000-000000000082",
        );
        sub_a_node.sub_id = "sub-alpha".to_string();

        // Second ordinary subscription carries the exact same server/uuid fingerprint, chained via HK-Front.
        let mut sub_b_node = sample_node_with_dialer(
            "n-sub-b-tw",
            "TW-Shared-Node",
            "203.0.113.82",
            "00000000-0000-4000-8000-000000000082",
        );
        sub_b_node.sub_id = "sub-beta".to_string();
        sub_b_node.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front.id.clone(),
        });

        let fp_tw = node_dedup_fingerprint(&sub_a_node);
        let export_nodes = vec![front.clone(), sub_a_node.clone(), sub_b_node.clone()];
        let (meta_opt, id_to_sk) = build_share_node_meta_bundle(&export_nodes, &[]);
        let meta = meta_opt.expect("node_meta emitted for cross-sub same-fp variants");

        // Both cross-subscription ordinary variants share `fp_tw` -> BOTH receive immutable
        // `#var-` keys derived from their immutable `node.id` (never order-dependent bare keys).
        let entry_a = meta.entries.iter().find(|e| e.index == 1).unwrap();
        assert!(!entry_a.is_local_clone);
        assert!(entry_a.sync_key.starts_with(&format!("{fp_tw}#var-")));
        assert_eq!(
            id_to_sk.get(&sub_a_node.id).map(String::as_str),
            Some(entry_a.sync_key.as_str())
        );

        let entry_b = meta.entries.iter().find(|e| e.index == 2).unwrap();
        assert!(!entry_b.is_local_clone);
        assert!(entry_b.sync_key.starts_with(&format!("{fp_tw}#var-")));
        assert_ne!(entry_a.sync_key, entry_b.sync_key);

        // Variant sync_keys must stay 100% identical even when another unrelated same-name node
        // shifts export `#2` suffixes or when export order is reversed.
        let extra_same_name = sample_node_with_dialer(
            "n-other-same-name",
            "TW-Shared-Node",
            "203.0.113.89",
            "00000000-0000-4000-8000-000000000089",
        );
        let export_with_extra = vec![
            extra_same_name,
            front.clone(),
            sub_b_node.clone(),
            sub_a_node.clone(),
        ];
        let (meta_extra_opt, _) = build_share_node_meta_bundle(&export_with_extra, &[]);
        let meta_extra = meta_extra_opt.unwrap();
        let entry_b_shifted = meta_extra.entries.iter().find(|e| e.index == 2).unwrap();
        let entry_a_shifted = meta_extra.entries.iter().find(|e| e.index == 3).unwrap();
        assert_eq!(
            entry_b_shifted.sync_key, entry_b.sync_key,
            "variant sync_key must not depend on export order or volatile dedup suffixes"
        );
        assert_eq!(
            entry_a_shifted.sync_key, entry_a.sync_key,
            "variant sync_key must stay invariant under reordering"
        );

        // Full export -> preview -> import into a single target subscription must keep BOTH variants.
        let req = ShareBundleExportRequest {
            name: "Cross-Sub Variants".to_string(),
            description: None,
            nodes: export_nodes,
            relays: Vec::new(),
        };
        let (zip_bytes, _) =
            export_share_bundle_zip_bytes_full(&req, None, Some(&meta), None).unwrap();
        let preview = preview_share_bundle_zip_bytes(&zip_bytes).unwrap();

        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-rx".to_string(),
            name: "Receiver".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "sync://rx".to_string(),
            ..Default::default()
        })
        .unwrap();

        let (regular_pairs, clone_pairs) = partition_imported_nodes_with_meta(&preview, None);
        assert_eq!(regular_pairs.len(), 1);
        assert_eq!(clone_pairs.len(), 2);
        let reg_nodes: Vec<ProxyNode> = regular_pairs.iter().map(|(n, _)| n.clone()).collect();
        let upd = db
            .update_subscription_nodes_with_mode(
                "sub-rx",
                &reg_nodes,
                crate::storage::SubscriptionUpdateMode::ReplaceLatest,
            )
            .unwrap();
        let (clone_cnt, clone_sk_map) = persist_imported_local_clones(&db, &clone_pairs).unwrap();
        assert_eq!(clone_cnt, 2);

        let sk_map = resolve_imported_sync_key_map(
            &db,
            &regular_pairs,
            &upd.written_node_ids_by_incoming_id,
            Some("sub-rx"),
            &clone_sk_map,
        )
        .unwrap();
        let (applied, warns) = apply_imported_node_meta_into_storage(
            &db,
            preview.node_meta.as_ref().unwrap(),
            &sk_map,
        )
        .unwrap();
        assert_eq!(applied, 1);
        assert!(warns.is_empty(), "unexpected warns: {warns:?}");

        let stored = db.list_nodes().unwrap();
        assert_eq!(stored.len(), 3, "both same-fingerprint variants + front must coexist");
        let stored_front = stored
            .iter()
            .find(|n| n.name == "HK-Front")
            .expect("HK-Front stored");
        let stored_a_id = sk_map.get(&entry_a.sync_key).expect("variant A local ID");
        let stored_b_id = sk_map.get(&entry_b.sync_key).expect("variant B local ID");
        assert_ne!(stored_a_id, stored_b_id);
        assert_eq!(db.get_node(stored_a_id).unwrap().unwrap().chain_dialer, None);
        assert_eq!(
            db.get_node(stored_b_id).unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: stored_front.id.clone(),
            })
        );
    }

    #[test]
    fn expand_closure_without_include_groups_still_pulls_chain_front_group_and_fallback_pool_deterministically() {
        let front_a = sample_node_with_dialer(
            "n-front-a",
            "HK-Front-A",
            "198.51.100.91",
            "00000000-0000-4000-8000-000000000091",
        );
        let fb_node = sample_node_with_dialer(
            "n-fb-b",
            "SG-Fallback-B",
            "198.51.100.92",
            "00000000-0000-4000-8000-000000000092",
        );
        let mut landing = sample_node_with_dialer(
            "n-landing",
            "TW-Landing",
            "203.0.113.93",
            "00000000-0000-4000-8000-000000000093",
        );
        landing.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "grp-front".to_string(),
        });

        let fb_pool = MultiGroup {
            id: "grp-fb-pool".to_string(),
            name: "Fallback Pool".to_string(),
            member_node_ids: vec![fb_node.id.clone()],
            ..MultiGroup::default()
        };
        let front_group = MultiGroup {
            id: "grp-front".to_string(),
            name: "HK Front Group".to_string(),
            member_node_ids: vec![front_a.id.clone()],
            fallback_policy: FallbackPolicy::CrossPoolEscalate,
            fallback_pool_id: Some(fb_pool.id.clone()),
            ..MultiGroup::default()
        };
        let unrelated_group = MultiGroup {
            id: "grp-unrelated".to_string(),
            name: "Unrelated Group".to_string(),
            member_node_ids: vec![landing.id.clone()],
            ..MultiGroup::default()
        };

        let all_nodes = vec![front_a.clone(), fb_node.clone(), landing.clone()];
        let all_groups = vec![front_group.clone(), fb_pool.clone(), unrelated_group];

        // Even with `include_groups = false`, chain front group AND its fallback_pool_id + members
        // must be pulled in, while unrelated groups containing `landing` are excluded.
        let (nodes_1, groups_1) = expand_share_export_closure(
            std::slice::from_ref(&landing),
            &all_nodes,
            &all_groups,
            false,
        );
        let node_ids_1: Vec<&str> = nodes_1.iter().map(|n| n.id.as_str()).collect();
        let group_ids_1: Vec<&str> = groups_1.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(node_ids_1, vec!["n-landing", "n-front-a", "n-fb-b"]);
        assert_eq!(group_ids_1, vec!["grp-front", "grp-fb-pool"]);

        // Repeat invocations must produce byte-identical deterministic order.
        for _ in 0..8 {
            let (nodes_n, groups_n) = expand_share_export_closure(
                std::slice::from_ref(&landing),
                &all_nodes,
                &all_groups,
                false,
            );
            let nids: Vec<&str> = nodes_n.iter().map(|n| n.id.as_str()).collect();
            let gids: Vec<&str> = groups_n.iter().map(|g| g.id.as_str()).collect();
            assert_eq!(nids, node_ids_1);
            assert_eq!(gids, group_ids_1);
        }
    }

    #[test]
    fn apply_imported_node_meta_blocks_multihop_and_group_cycles_while_keeping_valid_edges() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-cyc".to_string(),
            name: "Cycle Test".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "sync://cyc".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mk = |id: &str, name: &str, ip: &str, uid: &str| {
            let mut n = sample_node_with_dialer(id, name, ip, uid);
            n.sub_id = "sub-cyc".to_string();
            n
        };
        let node_a = mk("n-a", "Node-A", "198.51.100.101", "00000000-0000-4000-8000-000000000101");
        let node_b = mk("n-b", "Node-B", "198.51.100.102", "00000000-0000-4000-8000-000000000102");
        let node_c = mk("n-c", "Node-C", "198.51.100.103", "00000000-0000-4000-8000-000000000103");
        let node_ok_front = mk("n-front", "OK-Front", "198.51.100.104", "00000000-0000-4000-8000-000000000104");
        let node_ok_land = mk("n-land", "OK-Land", "198.51.100.105", "00000000-0000-4000-8000-000000000105");
        for n in [&node_a, &node_b, &node_c, &node_ok_front, &node_ok_land] {
            db.upsert_node(n).unwrap();
        }
        // Group containing `node_c` so `node_c -> GroupWithC` forms a node-group cycle.
        db.upsert_multi_group(&MultiGroup {
            id: "grp-with-c".to_string(),
            name: "GroupWithC".to_string(),
            member_node_ids: vec![node_c.id.clone()],
            ..MultiGroup::default()
        })
        .unwrap();

        let fp_a = node_dedup_fingerprint(&node_a);
        let fp_b = node_dedup_fingerprint(&node_b);
        let fp_c = node_dedup_fingerprint(&node_c);
        let fp_f = node_dedup_fingerprint(&node_ok_front);
        let fp_l = node_dedup_fingerprint(&node_ok_land);

        let mut sk_map = HashMap::new();
        sk_map.insert(fp_a.clone(), node_a.id.clone());
        sk_map.insert(fp_b.clone(), node_b.id.clone());
        sk_map.insert(fp_c.clone(), node_c.id.clone());
        sk_map.insert(fp_f.clone(), node_ok_front.id.clone());
        sk_map.insert(fp_l.clone(), node_ok_land.id.clone());

        let malicious_meta = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![
                // 2-hop cycle: A -> B and B -> A
                ShareNodeMetaRecord {
                    index: 0,
                    exported_name: "Node-A".to_string(),
                    fingerprint: fp_a.clone(),
                    sync_key: fp_a.clone(),
                    chain_dialer: Some(ShareChainDialerRef::Node {
                        target_sync_key: fp_b.clone(),
                        target_exported_name: "Node-B".to_string(),
                    }),
                    ..Default::default()
                },
                ShareNodeMetaRecord {
                    index: 1,
                    exported_name: "Node-B".to_string(),
                    fingerprint: fp_b.clone(),
                    sync_key: fp_b.clone(),
                    chain_dialer: Some(ShareChainDialerRef::Node {
                        target_sync_key: fp_a.clone(),
                        target_exported_name: "Node-A".to_string(),
                    }),
                    ..Default::default()
                },
                // Node-group cycle: C -> GroupWithC (contains C)
                ShareNodeMetaRecord {
                    index: 2,
                    exported_name: "Node-C".to_string(),
                    fingerprint: fp_c.clone(),
                    sync_key: fp_c.clone(),
                    chain_dialer: Some(ShareChainDialerRef::Group {
                        group_name: "GroupWithC".to_string(),
                    }),
                    ..Default::default()
                },
                // Valid acyclic edge in the same batch: OK-Land -> OK-Front
                ShareNodeMetaRecord {
                    index: 3,
                    exported_name: "OK-Land".to_string(),
                    fingerprint: fp_l.clone(),
                    sync_key: fp_l.clone(),
                    chain_dialer: Some(ShareChainDialerRef::Node {
                        target_sync_key: fp_f.clone(),
                        target_exported_name: "OK-Front".to_string(),
                    }),
                    ..Default::default()
                },
            ],
        };

        let (applied, warns) =
            apply_imported_node_meta_into_storage(&db, &malicious_meta, &sk_map).unwrap();
        assert_eq!(applied, 1, "only the valid acyclic edge should be persisted");
        assert_eq!(warns.len(), 3, "all 3 cyclic edges must emit warnings: {warns:?}");
        assert!(warns.iter().all(|w| w.contains("循环")));

        assert_eq!(db.get_node("n-a").unwrap().unwrap().chain_dialer, None);
        assert_eq!(db.get_node("n-b").unwrap().unwrap().chain_dialer, None);
        assert_eq!(db.get_node("n-c").unwrap().unwrap().chain_dialer, None);
        assert_eq!(
            db.get_node("n-land").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "n-front".to_string(),
            })
        );
    }

    #[test]
    fn partition_imported_nodes_rejects_shifted_index_after_skipped_corrupt_node() {
        let bad_node = sample_node_with_dialer(
            "bad-0",
            "Corrupt-Removed",
            "198.51.100.110",
            "00000000-0000-4000-8000-000000000110",
        );
        let good_regular = sample_node_with_dialer(
            "good-1",
            "Good-Regular",
            "198.51.100.111",
            "00000000-0000-4000-8000-000000000111",
        );
        let good_clone = sample_node_with_dialer(
            "good-2",
            "Good-Clone",
            "198.51.100.111",
            "00000000-0000-4000-8000-000000000111",
        );
        let fp_bad = node_dedup_fingerprint(&bad_node);
        let fp_good = node_dedup_fingerprint(&good_regular);

        // Simulate `nodes.yaml` where index 0 (`Corrupt-Removed`) failed parsing and was skipped,
        // shifting `Good-Regular` to index 0 and `Good-Clone` to index 1.
        let preview = ShareBundlePreview {
            manifest: ShareBundleManifest {
                schema: SHARE_BUNDLE_SCHEMA.to_string(),
                name: "Shifted".to_string(),
                created_at: "2026-12-19T00:00:00Z".to_string(),
                node_count: 3,
                relay_count: 0,
                description: None,
                sanitized_notice: String::new(),
            },
            nodes: vec![good_regular.clone(), good_clone.clone()],
            relays: Vec::new(),
            warnings: Vec::new(),
            has_readme: false,
            groups_bundle: None,
            node_meta: Some(ShareNodeMetaBundle {
                schema: SHARE_NODE_META_SCHEMA.to_string(),
                entries: vec![
                    ShareNodeMetaRecord {
                        index: 0,
                        exported_name: "Corrupt-Removed".to_string(),
                        fingerprint: fp_bad.clone(),
                        sync_key: format!("{fp_bad}#clone:deadbeef0000"),
                        is_local_clone: true,
                        preaccel_override: Some(false),
                        ..Default::default()
                    },
                    ShareNodeMetaRecord {
                        index: 1,
                        exported_name: "Good-Regular".to_string(),
                        fingerprint: fp_good.clone(),
                        sync_key: fp_good.clone(),
                        is_local_clone: false,
                        preaccel_override: Some(true),
                        ..Default::default()
                    },
                    ShareNodeMetaRecord {
                        index: 2,
                        exported_name: "Good-Clone".to_string(),
                        fingerprint: fp_good.clone(),
                        sync_key: format!("{fp_good}#clone:cafe12345678"),
                        is_local_clone: true,
                        preaccel_override: Some(false),
                        ..Default::default()
                    },
                ],
            }),
            sync_prefs: None,
        };

        let (regular, clones) = partition_imported_nodes_with_meta(&preview, None);
        assert_eq!(regular.len(), 1);
        assert_eq!(regular[0].0.name, "Good-Regular");
        assert_eq!(
            regular[0].1.as_ref().map(|m| m.sync_key.as_str()),
            Some(fp_good.as_str())
        );
        assert_eq!(
            regular[0].1.as_ref().and_then(|m| m.preaccel_override),
            Some(true)
        );

        assert_eq!(clones.len(), 1);
        assert_eq!(clones[0].0.name, "Good-Clone");
        assert_eq!(clones[0].1.sync_key, format!("{fp_good}#clone:cafe12345678"));
    }

    #[test]
    fn persist_imported_local_clones_preserves_existing_bindings_when_front_unselected() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-front".to_string(),
            name: "Front Sub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "front.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        let mut front = sample_node_with_dialer(
            "existing-front-1",
            "HK-Front",
            "198.51.100.121",
            "00000000-0000-4000-8000-000000000121",
        );
        front.sub_id = "sub-front".to_string();
        db.upsert_node(&front).unwrap();

        let incoming_clone = sample_node_with_dialer(
            "preview-clone-1",
            "TW-Home · HK-Front",
            "203.0.113.122",
            "00000000-0000-4000-8000-000000000122",
        );
        let fp = node_dedup_fingerprint(&incoming_clone);
        let sk = format!("{fp}#clone:112233445566");

        // Initial import + bind clone to existing front, preaccel_override=Some(false), entry_direct_verified=true.
        let initial_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: incoming_clone.name.clone(),
            raw_name: None,
            fingerprint: fp.clone(),
            sync_key: sk.clone(),
            is_local_clone: true,
            chain_dialer: None,
            preaccel_override: Some(false),
            entry_direct_verified: true,
        };
        let (cnt1, sk_map1) = persist_imported_local_clones(
            &db,
            &[(incoming_clone.clone(), initial_meta)],
        )
        .unwrap();
        assert_eq!(cnt1, 1);
        let clone_id = sk_map1.get(&sk).cloned().expect("clone_id returned");
        db.set_nodes_chain_dialer_batch(&[(
            clone_id.clone(),
            Some(ChainDialerTarget::Node {
                node_id: front.id.clone(),
            }),
        )])
        .unwrap();

        // Repeat import of the same clone with NO explicit preaccel/entry_direct/front selected:
        // must reuse the same row ID and preserve its existing chain_dialer, preaccel_override, and entry_direct_verified!
        let minimal_reimport_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: incoming_clone.name.clone(),
            raw_name: None,
            fingerprint: fp,
            sync_key: sk.clone(),
            is_local_clone: true,
            chain_dialer: None,
            preaccel_override: None,
            entry_direct_verified: false,
        };
        let (cnt2, sk_map2) = persist_imported_local_clones(
            &db,
            &[(incoming_clone, minimal_reimport_meta)],
        )
        .unwrap();
        assert_eq!(cnt2, 1);
        assert_eq!(sk_map2.get(&sk), Some(&clone_id));

        let after = db.get_node(&clone_id).unwrap().unwrap();
        assert_eq!(
            after.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: front.id,
            })
        );
        assert_eq!(after.preaccel_override, Some(false));
        assert!(after.entry_direct_verified);
    }

    #[test]
    fn apply_imported_sync_prefs_whitelists_network_prefs_and_protects_local_settings() {
        let mut cfg = AppConfig::default();
        // Configure local-only settings that MUST NEVER be overwritten by sync_prefs.
        cfg.mixed_port = 17890;
        cfg.controller_port = 19090;
        cfg.controller_secret = Some("local-only-secret-xyz".to_string());
        cfg.personalization.theme_mode = ThemeMode::MidnightBlue;
        cfg.personalization.wallpaper_path = Some("C:/Local/wallpaper.png".to_string());
        cfg.core_runtime.custom_binary_path = Some("C:/Local/mihomo.exe".to_string());
        cfg.rules_override.override_merge_path = Some("C:/Local/merge.yaml".to_string());
        cfg.preaccel.windivert_dir = Some("C:/Local/windivert".to_string());
        cfg.preaccel.enabled = false;
        cfg.preaccel.auto_failover = true;
        cfg.preaccel.skip_443_native = true;
        cfg.preaccel.campus_direct_domains = vec!["local-campus.example.edu".to_string()];
        cfg.rules_override.global_prepend_rules = vec!["DOMAIN,local.example,DIRECT".to_string()];
        cfg.rules_override.global_append_rules = vec!["DOMAIN,append-local.example,PROXY".to_string()];

        let relay = sample_relay_with_metrics();
        let prefs = ShareSyncPrefsBundle {
            schema: SHARE_SYNC_PREFS_SCHEMA.to_string(),
            preaccel_enabled: Some(true),
            preaccel_skip_443_native: None, // absent -> must keep local `true`
            preaccel_dispatch_strategy: Some("load_balance".to_string()),
            preaccel_auto_failover: Some(false),
            preaccel_active_relay_name: Some("Domestic-Edge-443".to_string()),
            campus_direct_domains: vec![
                "LOCAL-CAMPUS.EXAMPLE.EDU".to_string(), // case-insensitive dup -> skipped
                "campus.example.edu".to_string(),
            ],
            global_prepend_rules: vec![
                "DOMAIN,local.example,DIRECT".to_string(), // exact dup -> skipped
                "DOMAIN-SUFFIX,openai.com,PROXY".to_string(),
            ],
            global_append_rules: vec!["DOMAIN-SUFFIX,archive.example,DIRECT".to_string()],
            block_quic_udp_443: None, // absent -> must keep local default `true`
            domestic_direct_enabled: Some(false),
        };

        let summary = apply_imported_sync_prefs_into_config(&mut cfg, &prefs, &[relay.clone()]);
        assert!(summary.changed);
        assert!(summary.warnings.is_empty());
        assert_eq!(summary.added_campus_domains, 1);
        assert_eq!(summary.added_prepend_rules, 1);
        assert_eq!(summary.added_append_rules, 1);
        assert_eq!(
            summary.matched_active_relay_id.as_deref(),
            Some(relay.id.as_str())
        );

        // Whitelisted network fields updated.
        assert!(cfg.preaccel.enabled);
        assert!(cfg.preaccel.global_bypass_enabled);
        assert!(cfg.preaccel.skip_443_native, "None must preserve local skip_443_native");
        assert!(!cfg.preaccel.auto_failover);
        assert_eq!(
            cfg.preaccel.dispatch_strategy,
            PreAccelDispatchStrategy::LoadBalance
        );
        assert_eq!(
            cfg.preaccel.active_relay_id.as_deref(),
            Some(relay.id.as_str())
        );
        assert_eq!(
            cfg.preaccel.campus_direct_domains,
            vec![
                "local-campus.example.edu".to_string(),
                "campus.example.edu".to_string()
            ]
        );
        assert_eq!(
            cfg.rules_override.global_prepend_rules,
            vec![
                "DOMAIN,local.example,DIRECT".to_string(),
                "DOMAIN-SUFFIX,openai.com,PROXY".to_string()
            ]
        );
        assert_eq!(
            cfg.rules_override.global_append_rules,
            vec![
                "DOMAIN,append-local.example,PROXY".to_string(),
                "DOMAIN-SUFFIX,archive.example,DIRECT".to_string()
            ]
        );
        assert!(cfg.rules_override.block_quic_udp_443, "None must preserve local block_quic_udp_443");
        assert!(!cfg.rules_override.domestic_direct_enabled);

        // Local-only appearance, ports, secrets, and paths strictly untouched.
        assert_eq!(cfg.mixed_port, 17890);
        assert_eq!(cfg.controller_port, 19090);
        assert_eq!(
            cfg.controller_secret.as_deref(),
            Some("local-only-secret-xyz")
        );
        assert_eq!(cfg.personalization.theme_mode, ThemeMode::MidnightBlue);
        assert_eq!(
            cfg.personalization.wallpaper_path.as_deref(),
            Some("C:/Local/wallpaper.png")
        );
        assert_eq!(
            cfg.core_runtime.custom_binary_path.as_deref(),
            Some("C:/Local/mihomo.exe")
        );
        assert_eq!(
            cfg.rules_override.override_merge_path.as_deref(),
            Some("C:/Local/merge.yaml")
        );
        assert_eq!(
            cfg.preaccel.windivert_dir.as_deref(),
            Some("C:/Local/windivert")
        );

        // Re-applying identical prefs is idempotent (`changed == false`).
        let summary2 = apply_imported_sync_prefs_into_config(&mut cfg, &prefs, &[relay]);
        assert!(!summary2.changed);
        assert_eq!(summary2.added_campus_domains, 0);
        assert_eq!(summary2.added_prepend_rules, 0);
        assert_eq!(summary2.added_append_rules, 0);
    }

    #[test]
    fn import_new_subscription_and_groups_never_mutates_unselected_legacy_subscription_nodes() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-old-unselected".to_string(),
            name: "Old Unselected".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "old.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut old_wait_group = sample_node_with_dialer(
            "old-legacy-grp",
            "Old-Legacy-Wait-Group",
            "203.0.113.151",
            "00000000-0000-4000-8000-000000000151",
        );
        old_wait_group.sub_id = "sub-old-unselected".to_string();
        old_wait_group.raw_config = serde_json::json!({
            "name": "Old-Legacy-Wait-Group",
            "type": "vless",
            "server": "203.0.113.151",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000151",
            "dialer-proxy": "HK-Shared-Pool"
        });
        let mut old_wait_node = sample_node_with_dialer(
            "old-legacy-node",
            "Old-Legacy-Wait-Node",
            "203.0.113.152",
            "00000000-0000-4000-8000-000000000152",
        );
        old_wait_node.sub_id = "sub-old-unselected".to_string();
        old_wait_node.raw_config = serde_json::json!({
            "name": "Old-Legacy-Wait-Node",
            "type": "vless",
            "server": "203.0.113.152",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000152",
            "dialer-proxy": "HK-Front-01"
        });
        db.upsert_node(&old_wait_group).unwrap();
        db.upsert_node(&old_wait_node).unwrap();

        let sentinel_ts = "2025-01-01T00:00:00.000Z";
        db.connection()
            .execute(
                "UPDATE nodes SET updated_at = ?1 WHERE sub_id = 'sub-old-unselected'",
                rusqlite::params![sentinel_ts],
            )
            .unwrap();
        let old_grp_raw_before = db.get_node("old-legacy-grp").unwrap().unwrap().raw_config;
        let old_node_raw_before = db.get_node("old-legacy-node").unwrap().unwrap().raw_config;

        // Import a brand-new subscription containing `HK-Front-01` via both ReplaceLatest and MergeDedup.
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-new-import".to_string(),
            name: "New Import".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "sync://new".to_string(),
            ..Default::default()
        })
        .unwrap();
        let mut new_front = sample_node_with_dialer(
            "new-hk-front",
            "HK-Front-01",
            "198.51.100.153",
            "00000000-0000-4000-8000-000000000153",
        );
        new_front.sub_id = "sub-new-import".to_string();
        strip_raw_dialer_proxy_keys(&mut new_front.raw_config);

        let upd1 = db
            .update_subscription_nodes_with_mode(
                "sub-new-import",
                std::slice::from_ref(&new_front),
                crate::storage::SubscriptionUpdateMode::ReplaceLatest,
            )
            .unwrap();
        let _upd2 = db
            .update_subscription_nodes_with_mode(
                "sub-new-import",
                std::slice::from_ref(&new_front),
                crate::storage::SubscriptionUpdateMode::MergeDedup,
            )
            .unwrap();

        // Import a multi-group named `HK-Shared-Pool` referencing the newly written front node.
        let fp_front = node_dedup_fingerprint(&new_front);
        let mut sk_map = HashMap::new();
        let local_front_id = upd1
            .written_node_ids_by_incoming_id
            .get(&new_front.id)
            .cloned()
            .unwrap_or_else(|| new_front.id.clone());
        sk_map.insert(fp_front.clone(), local_front_id);

        let groups_bundle = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: Some("HK-Shared-Pool".to_string()),
            route_mode: None,
            groups: vec![ShareGroupRecord {
                name: "HK-Shared-Pool".to_string(),
                member_fingerprints: vec![fp_front],
                ..ShareGroupRecord::default()
            }],
        };
        let (saved_groups, group_warns) =
            merge_imported_groups_into_storage_with_sync_keys(&db, &groups_bundle, &sk_map)
                .unwrap();
        assert_eq!(saved_groups, 1);
        assert!(group_warns.is_empty(), "unexpected warns: {group_warns:?}");

        // Verify both unselected legacy nodes kept exact `chain_dialer`, `raw_config`, and `updated_at`.
        for (nid, expected_raw) in [
            ("old-legacy-grp", old_grp_raw_before),
            ("old-legacy-node", old_node_raw_before),
        ] {
            let after = db.get_node(nid).unwrap().unwrap();
            assert_eq!(
                after.chain_dialer, None,
                "unselected legacy node `{nid}` must not be backfilled during another subscription import"
            );
            assert_eq!(
                after.raw_config, expected_raw,
                "unselected legacy node `{nid}` raw_config must stay identical"
            );
            let updated_at: String = db
                .connection()
                .query_row(
                    "SELECT updated_at FROM nodes WHERE id = ?1",
                    rusqlite::params![nid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                updated_at, sentinel_ts,
                "unselected legacy node `{nid}` updated_at must stay untouched"
            );
        }
    }

    #[test]
    fn same_name_same_fingerprint_clones_persist_distinct_identities_idempotently_and_resolve_cross_batch() {
        let front_a = sample_node_with_dialer(
            "src-front-a",
            "Front-A",
            "198.51.100.161",
            "00000000-0000-4000-8000-000000000161",
        );
        let front_b = sample_node_with_dialer(
            "src-front-b",
            "Front-B",
            "198.51.100.162",
            "00000000-0000-4000-8000-000000000162",
        );
        // Two local clones with IDENTICAL display name ("TW-Home") and IDENTICAL physical
        // fingerprint, differentiated only by upstream front (`Front-A` vs `Front-B`).
        let mut clone_a = sample_node_with_dialer(
            "src-clone-a",
            "TW-Home",
            "203.0.113.163",
            "00000000-0000-4000-8000-000000000163",
        );
        clone_a.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        clone_a.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front_a.id.clone(),
        });

        let mut clone_b = sample_node_with_dialer(
            "src-clone-b",
            "TW-Home",
            "203.0.113.163",
            "00000000-0000-4000-8000-000000000163",
        );
        clone_b.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        clone_b.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front_b.id.clone(),
        });

        let export_nodes = vec![
            front_a.clone(),
            front_b.clone(),
            clone_a.clone(),
            clone_b.clone(),
        ];
        let (meta_opt, id_to_sk) = build_share_node_meta_bundle(&export_nodes, &[]);
        let meta = meta_opt.expect("node_meta emitted for clones");
        assert_ne!(
            id_to_sk.get(&clone_a.id),
            id_to_sk.get(&clone_b.id),
            "same-name same-fp clones with distinct fronts must receive distinct sync_keys"
        );

        let req = ShareBundleExportRequest {
            name: "Same-Name Clones".to_string(),
            description: None,
            nodes: export_nodes,
            relays: Vec::new(),
        };
        let (zip_bytes, _) =
            export_share_bundle_zip_bytes_full(&req, None, Some(&meta), None).unwrap();
        let preview = preview_share_bundle_zip_bytes(&zip_bytes).unwrap();

        let db = Storage::open_in_memory().unwrap();
        assert_eq!(
            db.schema_version().unwrap(),
            crate::storage::CURRENT_SCHEMA_VERSION
        );
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-rx-clones".to_string(),
            name: "Synced".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "sync://clones".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut first_round_clone_ids: HashMap<String, String> = HashMap::new();
        for round in 0..2 {
            let (regular_pairs, clone_pairs) = partition_imported_nodes_with_meta(&preview, None);
            assert_eq!(regular_pairs.len(), 2);
            assert_eq!(clone_pairs.len(), 2, "round {round}: both clones must be partitioned");
            let reg_nodes: Vec<ProxyNode> = regular_pairs.iter().map(|(n, _)| n.clone()).collect();
            let upd = db
                .update_subscription_nodes_with_mode(
                    "sub-rx-clones",
                    &reg_nodes,
                    crate::storage::SubscriptionUpdateMode::MergeDedup,
                )
                .unwrap();
            let (clone_cnt, clone_sk_map) =
                persist_imported_local_clones(&db, &clone_pairs).unwrap();
            assert_eq!(clone_cnt, 2);
            assert_eq!(clone_sk_map.len(), 2);

            let sk_map = resolve_imported_sync_key_map(
                &db,
                &regular_pairs,
                &upd.written_node_ids_by_incoming_id,
                Some("sub-rx-clones"),
                &clone_sk_map,
            )
            .unwrap();
            let (applied, warns) = apply_imported_node_meta_into_storage(
                &db,
                preview.node_meta.as_ref().unwrap(),
                &sk_map,
            )
            .unwrap();
            assert_eq!(applied, 2);
            assert!(warns.is_empty(), "round {round} warns: {warns:?}");

            if round == 0 {
                first_round_clone_ids = clone_sk_map;
            } else {
                assert_eq!(
                    clone_sk_map, first_round_clone_ids,
                    "repeat import must idempotently reuse the exact same clone IDs"
                );
            }
        }

        // Schema user_version must stay at CURRENT_SCHEMA_VERSION (zero ad-hoc DDL).
        assert_eq!(
            db.schema_version().unwrap(),
            crate::storage::CURRENT_SCHEMA_VERSION
        );

        let all_stored = db.list_nodes().unwrap();
        let stored_front_a = all_stored.iter().find(|n| n.name == "Front-A").unwrap();
        let stored_front_b = all_stored.iter().find(|n| n.name == "Front-B").unwrap();
        let stored_clones: Vec<&ProxyNode> = all_stored
            .iter()
            .filter(|n| n.sub_id == LOCAL_CHAIN_CLONES_SUB_ID)
            .collect();
        assert_eq!(
            stored_clones.len(),
            2,
            "both same-name same-fingerprint clones must coexist as distinct DB rows"
        );
        assert_ne!(stored_clones[0].id, stored_clones[1].id);
        assert_ne!(stored_clones[0].name, stored_clones[1].name);

        let sk_a = id_to_sk.get(&clone_a.id).unwrap();
        let sk_b = id_to_sk.get(&clone_b.id).unwrap();
        let id_a = first_round_clone_ids.get(sk_a).unwrap();
        let id_b = first_round_clone_ids.get(sk_b).unwrap();
        assert_ne!(id_a, id_b);
        assert_eq!(
            db.get_node(id_a).unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: stored_front_a.id.clone(),
            })
        );
        assert_eq!(
            db.get_node(id_b).unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: stored_front_b.id.clone(),
            })
        );

        // Cross-batch incremental reference to a pre-existing local clone whose display name was
        // restored to `raw_name` ("Relay-Edge" instead of exported "Relay-Edge #2") must resolve
        // accurately via `share_clone_identities`!
        let restored_clone_node = sample_node_with_dialer(
            "preview-restored-clone",
            "Relay-Edge #2",
            "198.51.100.165",
            "00000000-0000-4000-8000-000000000165",
        );
        let restored_fp = node_dedup_fingerprint(&restored_clone_node);
        let restored_sk = format!("{restored_fp}#clone:aabbccddeeff");
        let restored_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: "Relay-Edge #2".to_string(),
            raw_name: Some("Relay-Edge".to_string()),
            fingerprint: restored_fp,
            sync_key: restored_sk.clone(),
            is_local_clone: true,
            ..Default::default()
        };
        let (rc_cnt, rc_map) =
            persist_imported_local_clones(&db, &[(restored_clone_node, restored_meta)]).unwrap();
        assert_eq!(rc_cnt, 1);
        let restored_clone_id = rc_map.get(&restored_sk).cloned().unwrap();
        assert_eq!(
            db.get_node(&restored_clone_id).unwrap().unwrap().name,
            "Relay-Edge",
            "single clone must restore its raw_name on disk"
        );

        // Batch 2 imports ONLY a new landing node referencing `restored_sk` (with exported_name
        // "Relay-Edge #2" that no longer matches the restored local name "Relay-Edge").
        let mut cross_batch_landing = sample_node_with_dialer(
            "local-cross-landing",
            "JP-Landing-CrossBatch",
            "203.0.113.166",
            "00000000-0000-4000-8000-000000000166",
        );
        cross_batch_landing.sub_id = "sub-rx-clones".to_string();
        db.upsert_node(&cross_batch_landing).unwrap();
        let landing_fp = node_dedup_fingerprint(&cross_batch_landing);
        let mut batch2_sk_map = HashMap::new();
        batch2_sk_map.insert(landing_fp.clone(), cross_batch_landing.id.clone());

        let batch2_meta = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![ShareNodeMetaRecord {
                index: 0,
                exported_name: "JP-Landing-CrossBatch".to_string(),
                fingerprint: landing_fp.clone(),
                sync_key: landing_fp,
                chain_dialer: Some(ShareChainDialerRef::Node {
                    target_sync_key: restored_sk,
                    target_exported_name: "Relay-Edge #2".to_string(),
                }),
                ..Default::default()
            }],
        };
        let (applied_b2, warns_b2) =
            apply_imported_node_meta_into_storage(&db, &batch2_meta, &batch2_sk_map).unwrap();
        assert_eq!(applied_b2, 1);
        assert!(warns_b2.is_empty(), "batch 2 warns: {warns_b2:?}");
        assert_eq!(
            db.get_node(&cross_batch_landing.id)
                .unwrap()
                .unwrap()
                .chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: restored_clone_id,
            }),
            "cross-batch landing must accurately resolve restored-name local clone via share_clone_identities"
        );

        // Duplicate ambiguous `sync_key` in the same batch must be rejected without mutating target.
        let mut dup_target = sample_node_with_dialer(
            "local-dup-target",
            "Dup-Target",
            "203.0.113.167",
            "00000000-0000-4000-8000-000000000167",
        );
        dup_target.sub_id = "sub-rx-clones".to_string();
        db.upsert_node(&dup_target).unwrap();
        let dup_fp = node_dedup_fingerprint(&dup_target);
        let mut dup_sk_map = HashMap::new();
        dup_sk_map.insert(dup_fp.clone(), dup_target.id.clone());
        let dup_meta = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![
                ShareNodeMetaRecord {
                    index: 0,
                    exported_name: "Dup-Target".to_string(),
                    fingerprint: dup_fp.clone(),
                    sync_key: dup_fp.clone(),
                    preaccel_override: Some(false),
                    ..Default::default()
                },
                ShareNodeMetaRecord {
                    index: 1,
                    exported_name: "Dup-Target".to_string(),
                    fingerprint: dup_fp.clone(),
                    sync_key: dup_fp,
                    preaccel_override: Some(true),
                    ..Default::default()
                },
            ],
        };
        let (dup_applied, dup_warns) =
            apply_imported_node_meta_into_storage(&db, &dup_meta, &dup_sk_map).unwrap();
        assert_eq!(dup_applied, 0);
        assert_eq!(dup_warns.len(), 1);
        assert!(dup_warns[0].contains("sync_key"));
        assert_eq!(
            db.get_node(&dup_target.id)
                .unwrap()
                .unwrap()
                .preaccel_override,
            None
        );
    }

    #[test]
    fn merge_imported_groups_blocks_member_addition_that_closes_existing_chain_cycle() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-grp-cyc".to_string(),
            name: "Group Cycle Sub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "sync://grp-cyc".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut node_safe = sample_node_with_dialer(
            "node-safe",
            "NodeSafe",
            "198.51.100.171",
            "00000000-0000-4000-8000-000000000171",
        );
        node_safe.sub_id = "sub-grp-cyc".to_string();
        let mut node_x = sample_node_with_dialer(
            "node-x",
            "NodeX",
            "198.51.100.172",
            "00000000-0000-4000-8000-000000000172",
        );
        node_x.sub_id = "sub-grp-cyc".to_string();
        let mut node_y = sample_node_with_dialer(
            "node-y",
            "NodeY",
            "198.51.100.173",
            "00000000-0000-4000-8000-000000000173",
        );
        node_y.sub_id = "sub-grp-cyc".to_string();

        // Pre-existing GroupG, with `NodeX -> GroupG` (direct) and `NodeY -> NodeX -> GroupG` (2-hop).
        db.upsert_multi_group(&MultiGroup {
            id: "grp-g".to_string(),
            name: "GroupG".to_string(),
            member_node_ids: Vec::new(),
            ..MultiGroup::default()
        })
        .unwrap();
        node_x.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "grp-g".to_string(),
        });
        node_y.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "node-x".to_string(),
        });
        db.upsert_node(&node_safe).unwrap();
        db.upsert_node(&node_x).unwrap();
        db.upsert_node(&node_y).unwrap();

        let fp_safe = node_dedup_fingerprint(&node_safe);
        let fp_x = node_dedup_fingerprint(&node_x);
        let fp_y = node_dedup_fingerprint(&node_y);
        let mut sk_map = HashMap::new();
        sk_map.insert(fp_safe.clone(), node_safe.id.clone());
        sk_map.insert(fp_x.clone(), node_x.id.clone());
        sk_map.insert(fp_y.clone(), node_y.id.clone());

        let incoming = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: Some("GroupG".to_string()),
            route_mode: None,
            groups: vec![ShareGroupRecord {
                name: "GroupG".to_string(),
                member_fingerprints: vec![fp_x.clone(), fp_y, fp_safe],
                active_node_fingerprint: Some(fp_x),
                ..ShareGroupRecord::default()
            }],
        };

        let (saved, warns) =
            merge_imported_groups_into_storage_with_sync_keys(&db, &incoming, &sk_map).unwrap();
        assert_eq!(saved, 1);
        assert_eq!(
            warns.len(),
            2,
            "both direct (NodeX) and 2-hop (NodeY) cyclic additions must warn: {warns:?}"
        );
        assert!(warns.iter().all(|w| w.contains("循环")));

        let grp_g = db.get_multi_group("grp-g").unwrap().unwrap();
        assert_eq!(
            grp_g.member_node_ids,
            vec!["node-safe".to_string()],
            "only acyclic NodeSafe may be added into GroupG"
        );
        assert_ne!(
            grp_g.active_node_id.as_deref(),
            Some("node-x"),
            "rejected cyclic member must never become active_node_id"
        );
    }

    #[test]
    fn merge_imported_groups_blocks_1hop_and_multihop_fallback_pool_cycles() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-fb-cyc".to_string(),
            name: "Fallback Cycle Sub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "sync://fb-cyc".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut n1 = sample_node_with_dialer(
            "fb-n1",
            "FB-N1",
            "198.51.100.181",
            "00000000-0000-4000-8000-000000000181",
        );
        n1.sub_id = "sub-fb-cyc".to_string();
        db.upsert_node(&n1).unwrap();
        let fp1 = node_dedup_fingerprint(&n1);
        let mut sk_map = HashMap::new();
        sk_map.insert(fp1.clone(), n1.id.clone());

        // Test 2-hop cycle (GroupA -> GroupB -> GroupA), 1-hop self-loop (GroupSelf -> GroupSelf),
        // and 3-hop cycle (G1 -> G2 -> G3 -> G1).
        let incoming = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![
                ShareGroupRecord {
                    name: "GroupA".to_string(),
                    member_fingerprints: vec![fp1.clone()],
                    fallback_policy: FallbackPolicy::CrossPoolEscalate,
                    fallback_pool_name: Some("GroupB".to_string()),
                    ..ShareGroupRecord::default()
                },
                ShareGroupRecord {
                    name: "GroupB".to_string(),
                    member_fingerprints: vec![fp1.clone()],
                    fallback_policy: FallbackPolicy::CrossPoolEscalate,
                    fallback_pool_name: Some("GroupA".to_string()),
                    ..ShareGroupRecord::default()
                },
                ShareGroupRecord {
                    name: "GroupSelf".to_string(),
                    member_fingerprints: vec![fp1.clone()],
                    fallback_policy: FallbackPolicy::CrossPoolEscalate,
                    fallback_pool_name: Some("GroupSelf".to_string()),
                    ..ShareGroupRecord::default()
                },
                ShareGroupRecord {
                    name: "Pool1".to_string(),
                    member_fingerprints: vec![fp1.clone()],
                    fallback_policy: FallbackPolicy::CrossPoolEscalate,
                    fallback_pool_name: Some("Pool2".to_string()),
                    ..ShareGroupRecord::default()
                },
                ShareGroupRecord {
                    name: "Pool2".to_string(),
                    member_fingerprints: vec![fp1.clone()],
                    fallback_policy: FallbackPolicy::CrossPoolEscalate,
                    fallback_pool_name: Some("Pool3".to_string()),
                    ..ShareGroupRecord::default()
                },
                ShareGroupRecord {
                    name: "Pool3".to_string(),
                    member_fingerprints: vec![fp1],
                    fallback_policy: FallbackPolicy::CrossPoolEscalate,
                    fallback_pool_name: Some("Pool1".to_string()),
                    ..ShareGroupRecord::default()
                },
            ],
        };

        let (saved, warns) =
            merge_imported_groups_into_storage_with_sync_keys(&db, &incoming, &sk_map).unwrap();
        assert_eq!(saved, 6);
        assert_eq!(
            warns.len(),
            3,
            "1-hop, 2-hop, and 3-hop closing fallback edges must all be rejected with warnings: {warns:?}"
        );
        assert!(warns.iter().all(|w| w.contains("兜底循环")));

        let groups = db.list_multi_groups().unwrap();
        let grp_a = groups.iter().find(|g| g.name == "GroupA").unwrap();
        let grp_b = groups.iter().find(|g| g.name == "GroupB").unwrap();
        let grp_self = groups.iter().find(|g| g.name == "GroupSelf").unwrap();
        let pool1 = groups.iter().find(|g| g.name == "Pool1").unwrap();
        let pool2 = groups.iter().find(|g| g.name == "Pool2").unwrap();
        let pool3 = groups.iter().find(|g| g.name == "Pool3").unwrap();

        assert_eq!(grp_a.fallback_pool_id.as_deref(), Some(grp_b.id.as_str()));
        assert_eq!(grp_b.fallback_pool_id, None, "2-hop closing edge GroupB -> GroupA must be blocked");
        assert_eq!(grp_self.fallback_pool_id, None, "1-hop self-loop must be blocked");
        assert_eq!(pool1.fallback_pool_id.as_deref(), Some(pool2.id.as_str()));
        assert_eq!(pool2.fallback_pool_id.as_deref(), Some(pool3.id.as_str()));
        assert_eq!(pool3.fallback_pool_id, None, "3-hop closing edge Pool3 -> Pool1 must be blocked");
    }

    #[test]
    fn desktop_auto_default_group_and_batch_upsert_never_mutate_unselected_legacy_nodes() {
        let mut db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-old-unselected".to_string(),
            name: "Old Unselected".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "old.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-new".to_string(),
            name: "New Batch".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "new.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut old_wait_default = sample_node_with_dialer(
            "old-wait-default",
            "Old-Wait-Default",
            "203.0.113.201",
            "00000000-0000-4000-8000-000000000201",
        );
        old_wait_default.sub_id = "sub-old-unselected".to_string();
        old_wait_default.raw_config = serde_json::json!({
            "name": "Old-Wait-Default",
            "type": "vless",
            "server": "203.0.113.201",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000201",
            "dialer-proxy": "默认路线"
        });
        let mut old_wait_front = sample_node_with_dialer(
            "old-wait-front",
            "Old-Wait-Front",
            "203.0.113.202",
            "00000000-0000-4000-8000-000000000202",
        );
        old_wait_front.sub_id = "sub-old-unselected".to_string();
        old_wait_front.raw_config = serde_json::json!({
            "name": "Old-Wait-Front",
            "type": "vless",
            "server": "203.0.113.202",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000202",
            "dialer-proxy": "New-Front-Batch"
        });
        db.upsert_node(&old_wait_default).unwrap();
        db.upsert_node(&old_wait_front).unwrap();

        let sentinel_ts = "2025-02-02T00:00:00.000Z";
        db.connection()
            .execute(
                "UPDATE nodes SET updated_at = ?1 WHERE sub_id = 'sub-old-unselected'",
                rusqlite::params![sentinel_ts],
            )
            .unwrap();

        // 1. `upsert_nodes_batch` MUST backfill strictly `batch_ids` (never touching `old-wait-front`).
        let mut new_front = sample_node_with_dialer(
            "new-front-batch",
            "New-Front-Batch",
            "198.51.100.203",
            "00000000-0000-4000-8000-000000000203",
        );
        new_front.sub_id = "sub-new".to_string();
        strip_raw_dialer_proxy_keys(&mut new_front.raw_config);
        db.upsert_nodes_batch(std::slice::from_ref(&new_front))
            .unwrap();

        // 2. `ensure_default_group_if_empty_with_backfill_scope(Some(&written_ids))` creates
        //    "默认路线" and MUST NOT mutate `old-wait-default`.
        let mut written_ids = HashSet::new();
        written_ids.insert(new_front.id.clone());
        let created = db
            .ensure_default_group_if_empty_with_backfill_scope(Some(&written_ids))
            .unwrap();
        assert!(created, "default business group must be created when none exists");

        for (nid, expected_dialer) in [
            ("old-wait-default", "默认路线"),
            ("old-wait-front", "New-Front-Batch"),
        ] {
            let after = db.get_node(nid).unwrap().unwrap();
            assert_eq!(
                after.chain_dialer, None,
                "unselected legacy node `{nid}` must stay untouched"
            );
            assert_eq!(
                after.legacy_raw_dialer_proxy(),
                Some(expected_dialer),
                "unselected legacy node `{nid}` raw dialer-proxy must stay intact"
            );
            let ts: String = db
                .connection()
                .query_row(
                    "SELECT updated_at FROM nodes WHERE id = ?1",
                    rusqlite::params![nid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(ts, sentinel_ts);
        }
    }

    #[test]
    fn prewrite_ambiguous_sync_key_rejected_with_zero_side_effects() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-base".to_string(),
            name: "Base".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "base.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut other_node = sample_node_with_dialer(
            "base-other",
            "Base-Other",
            "198.51.100.210",
            "00000000-0000-4000-8000-000000000210",
        );
        other_node.sub_id = "sub-base".to_string();
        db.upsert_node(&other_node).unwrap();

        // Seed an existing local clone + sidecar identity + existing group BEFORE the ambiguous import.
        let seed_clone = sample_node_with_dialer(
            "seed-clone-in",
            "TW-Clone-Orig",
            "203.0.113.211",
            "00000000-0000-4000-8000-000000000211",
        );
        let fp_dup = node_dedup_fingerprint(&seed_clone);
        let dup_sk = format!("{fp_dup}#id-abcdef012345");
        let seed_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: "TW-Clone-Orig".to_string(),
            fingerprint: fp_dup.clone(),
            sync_key: dup_sk.clone(),
            is_local_clone: true,
            preaccel_override: Some(false),
            ..Default::default()
        };
        let (seed_cnt, seed_map) =
            persist_imported_local_clones(&db, &[(seed_clone.clone(), seed_meta)]).unwrap();
        assert_eq!(seed_cnt, 1);
        let existing_clone_id = seed_map.get(&dup_sk).cloned().unwrap();

        db.upsert_multi_group(&MultiGroup {
            id: "grp-target".to_string(),
            name: "TargetGroup".to_string(),
            member_node_ids: vec![other_node.id.clone()],
            active_node_id: Some(other_node.id.clone()),
            ..MultiGroup::default()
        })
        .unwrap();

        let clones_before = db
            .query_nodes(&crate::models::NodeFilter {
                sub_ids: Some(vec![LOCAL_CHAIN_CLONES_SUB_ID.to_string()]),
                ..Default::default()
            })
            .unwrap();
        let identities_before = load_share_clone_identities(&db).unwrap();
        let group_before = db.get_multi_group("grp-target").unwrap().unwrap();

        // Incoming bundle contains TWO conflicting entries sharing the exact same `dup_sk`, PLUS
        // two conflicting entries sharing a brand-new `fresh_dup_sk`, and a group referencing `dup_sk`.
        let mut incoming_v1 = seed_clone.clone();
        incoming_v1.id = "in-v1".to_string();
        incoming_v1.name = "TW-Clone-Mutated-1".to_string();
        let mut incoming_v2 = seed_clone;
        incoming_v2.id = "in-v2".to_string();
        incoming_v2.name = "TW-Clone-Mutated-2".to_string();

        let fresh_clone_1 = sample_node_with_dialer(
            "in-fresh-1",
            "Fresh-Dup-1",
            "203.0.113.212",
            "00000000-0000-4000-8000-000000000212",
        );
        let fresh_clone_2 = sample_node_with_dialer(
            "in-fresh-2",
            "Fresh-Dup-2",
            "203.0.113.212",
            "00000000-0000-4000-8000-000000000212",
        );
        let fp_fresh = node_dedup_fingerprint(&fresh_clone_1);
        let fresh_dup_sk = format!("{fp_fresh}#id-999988887777");

        let meta_bundle = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![
                ShareNodeMetaRecord {
                    index: 0,
                    exported_name: "TW-Clone-Mutated-1".to_string(),
                    fingerprint: fp_dup.clone(),
                    sync_key: dup_sk.clone(),
                    is_local_clone: true,
                    preaccel_override: Some(true),
                    entry_direct_verified: true,
                    ..Default::default()
                },
                ShareNodeMetaRecord {
                    index: 1,
                    exported_name: "TW-Clone-Mutated-2".to_string(),
                    fingerprint: fp_dup,
                    sync_key: dup_sk.clone(),
                    is_local_clone: true,
                    preaccel_override: Some(true),
                    ..Default::default()
                },
                ShareNodeMetaRecord {
                    index: 2,
                    exported_name: "Fresh-Dup-1".to_string(),
                    fingerprint: fp_fresh.clone(),
                    sync_key: fresh_dup_sk.clone(),
                    is_local_clone: true,
                    ..Default::default()
                },
                ShareNodeMetaRecord {
                    index: 3,
                    exported_name: "Fresh-Dup-2".to_string(),
                    fingerprint: fp_fresh,
                    sync_key: fresh_dup_sk.clone(),
                    is_local_clone: true,
                    ..Default::default()
                },
            ],
        };
        let clone_pairs = vec![
            (incoming_v1, meta_bundle.entries[0].clone()),
            (incoming_v2, meta_bundle.entries[1].clone()),
            (fresh_clone_1, meta_bundle.entries[2].clone()),
            (fresh_clone_2, meta_bundle.entries[3].clone()),
        ];

        let (mut ambiguous, ambig_warns) =
            detect_ambiguous_imported_sync_keys(Some(&meta_bundle), &[], &clone_pairs);
        assert!(ambiguous.contains(&dup_sk));
        assert!(ambiguous.contains(&fresh_dup_sk));
        assert_eq!(ambig_warns.len(), 2);

        let clone_res =
            persist_imported_local_clones_with_ambiguity(&db, &clone_pairs, &ambiguous).unwrap();
        assert_eq!(
            clone_res.persisted_count, 0,
            "ambiguous clones must be rejected pre-write"
        );
        assert!(clone_res.sync_key_to_node_id.is_empty());
        assert!(clone_res.written_clone_ids.is_empty());
        assert_eq!(clone_res.warnings.len(), 2);

        let (sk_map, _) = resolve_imported_sync_key_map_with_ambiguity(
            &db,
            &[],
            &HashMap::new(),
            Some("sub-base"),
            &clone_res.sync_key_to_node_id,
            &mut ambiguous,
        )
        .unwrap();
        assert!(sk_map.is_empty());

        let incoming_groups = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![ShareGroupRecord {
                name: "TargetGroup".to_string(),
                member_sync_keys: vec![dup_sk.clone(), fresh_dup_sk],
                active_node_sync_key: Some(dup_sk),
                ..ShareGroupRecord::default()
            }],
        };
        let (saved_groups, _) = merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
            &db,
            &incoming_groups,
            &sk_map,
            &ambiguous,
            Some(&HashSet::new()),
        )
        .unwrap();
        assert_eq!(saved_groups, 0, "group with only ambiguous members must be skipped");

        let (meta_applied, meta_warns) =
            apply_imported_node_meta_into_storage(&db, &meta_bundle, &sk_map).unwrap();
        assert_eq!(meta_applied, 0);
        assert_eq!(meta_warns.len(), 2);

        // Verify 100% zero side effects on DB clone rows, attributes, sidecar table, and group members.
        let clones_after = db
            .query_nodes(&crate::models::NodeFilter {
                sub_ids: Some(vec![LOCAL_CHAIN_CLONES_SUB_ID.to_string()]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(clones_after, clones_before);
        assert_eq!(clones_after[0].id, existing_clone_id);
        assert_eq!(clones_after[0].name, "TW-Clone-Orig");
        assert_eq!(clones_after[0].preaccel_override, Some(false));
        assert!(!clones_after[0].entry_direct_verified);
        assert_eq!(load_share_clone_identities(&db).unwrap(), identities_before);
        assert_eq!(db.get_multi_group("grp-target").unwrap().unwrap(), group_before);
    }

    #[test]
    fn immutable_sync_key_stable_across_full_subset_reorder_rename_and_preserves_variants() {
        let src_db = Storage::open_in_memory().unwrap();
        for (sid, sname) in [("sub-a", "SubA"), ("sub-b", "SubB")] {
            src_db
                .upsert_subscription(&SubscriptionRecord {
                    id: sid.to_string(),
                    name: sname.to_string(),
                    kind: SubscriptionKind::File,
                    url_or_cmd: format!("{sid}.yaml"),
                    ..Default::default()
                })
                .unwrap();
        }
        src_db.ensure_local_chain_clones_subscription().unwrap();

        let mut front_1 = sample_node_with_dialer(
            "src-front-1",
            "Front-HK",
            "198.51.100.221",
            "00000000-0000-4000-8000-000000000221",
        );
        front_1.sub_id = "sub-a".to_string();
        let mut front_2 = sample_node_with_dialer(
            "src-front-2",
            "Front-SG",
            "198.51.100.222",
            "00000000-0000-4000-8000-000000000222",
        );
        front_2.sub_id = "sub-b".to_string();

        let mut front_grp = MultiGroup {
            id: "src-grp-front".to_string(),
            name: "前置组V1".to_string(),
            member_node_ids: vec![front_2.id.clone()],
            active_node_id: Some(front_2.id.clone()),
            ..MultiGroup::default()
        };

        // Two ordinary multi-variant nodes sharing physical fingerprint `fp_ord` across two subs.
        let mut ord_v1 = sample_node_with_dialer(
            "src-ord-v1",
            "TW-Shared",
            "203.0.113.223",
            "00000000-0000-4000-8000-000000000223",
        );
        ord_v1.sub_id = "sub-a".to_string();
        ord_v1.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front_1.id.clone(),
        });

        let mut ord_v2 = sample_node_with_dialer(
            "src-ord-v2",
            "TW-Shared",
            "203.0.113.223",
            "00000000-0000-4000-8000-000000000223",
        );
        ord_v2.sub_id = "sub-b".to_string();
        ord_v2.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: front_grp.id.clone(),
        });

        // Two local clones sharing physical fingerprint `fp_cln` with different fronts.
        let mut clone_v1 = sample_node_with_dialer(
            "src-clone-v1",
            "JP-Clone",
            "203.0.113.224",
            "00000000-0000-4000-8000-000000000224",
        );
        clone_v1.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        clone_v1.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front_1.id.clone(),
        });

        let mut clone_v2 = sample_node_with_dialer(
            "src-clone-v2",
            "JP-Clone",
            "203.0.113.224",
            "00000000-0000-4000-8000-000000000224",
        );
        clone_v2.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        clone_v2.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: front_grp.id.clone(),
        });

        for n in [&front_1, &front_2, &ord_v1, &ord_v2, &clone_v1, &clone_v2] {
            src_db.upsert_node(n).unwrap();
        }
        src_db.upsert_multi_group(&front_grp).unwrap();

        let fp_ord = node_dedup_fingerprint(&ord_v1);
        let fp_cln = node_dedup_fingerprint(&clone_v1);

        // Export 1: full export
        let full_nodes = vec![
            front_1.clone(),
            front_2.clone(),
            ord_v1.clone(),
            ord_v2.clone(),
            clone_v1.clone(),
            clone_v2.clone(),
        ];
        let (meta_full_opt, sk_full) = build_share_node_meta_bundle_with_storage(
            &src_db,
            &full_nodes,
            std::slice::from_ref(&front_grp),
        )
        .unwrap();
        let meta_full = meta_full_opt.expect("full node_meta");
        let sk_ord_v1 = sk_full.get(&ord_v1.id).unwrap().clone();
        let sk_ord_v2 = sk_full.get(&ord_v2.id).unwrap().clone();
        let sk_cln_v1 = sk_full.get(&clone_v1.id).unwrap().clone();
        let sk_cln_v2 = sk_full.get(&clone_v2.id).unwrap().clone();
        assert!(sk_ord_v1.starts_with(&format!("{fp_ord}#var-")));
        assert!(sk_ord_v2.starts_with(&format!("{fp_ord}#var-")));
        assert_ne!(sk_ord_v1, sk_ord_v2);
        assert!(sk_cln_v1.starts_with(&format!("{fp_cln}#id-")));
        assert!(sk_cln_v2.starts_with(&format!("{fp_cln}#id-")));
        assert_ne!(sk_cln_v1, sk_cln_v2);

        // Export 2: subset export selecting ONLY variant #2 of each pair
        let (_, sk_subset) = build_share_node_meta_bundle_with_storage(
            &src_db,
            &[front_2.clone(), ord_v2.clone(), clone_v2.clone()],
            std::slice::from_ref(&front_grp),
        )
        .unwrap();
        assert_eq!(sk_subset.get(&ord_v2.id), Some(&sk_ord_v2));
        assert_eq!(sk_subset.get(&clone_v2.id), Some(&sk_cln_v2));

        // Export 3: reversed order export
        let reversed_nodes = vec![
            clone_v2.clone(),
            clone_v1.clone(),
            ord_v2.clone(),
            ord_v1.clone(),
            front_2.clone(),
            front_1.clone(),
        ];
        let (_, sk_reordered) = build_share_node_meta_bundle_with_storage(
            &src_db,
            &reversed_nodes,
            std::slice::from_ref(&front_grp),
        )
        .unwrap();
        assert_eq!(sk_reordered.get(&ord_v1.id), Some(&sk_ord_v1));
        assert_eq!(sk_reordered.get(&ord_v2.id), Some(&sk_ord_v2));
        assert_eq!(sk_reordered.get(&clone_v1.id), Some(&sk_cln_v1));
        assert_eq!(sk_reordered.get(&clone_v2.id), Some(&sk_cln_v2));

        // Export 4: rename both display names AND front group name, then export subset
        ord_v2.name = "TW-Renamed-V2".to_string();
        clone_v2.name = "JP-Clone-Renamed-V2".to_string();
        front_grp.name = "前置组V2-改名".to_string();
        src_db.upsert_node(&ord_v2).unwrap();
        src_db.upsert_node(&clone_v2).unwrap();
        src_db.upsert_multi_group(&front_grp).unwrap();
        let (meta_renamed_opt, sk_renamed) = build_share_node_meta_bundle_with_storage(
            &src_db,
            &[front_2.clone(), ord_v2.clone(), clone_v2.clone()],
            std::slice::from_ref(&front_grp),
        )
        .unwrap();
        let meta_renamed = meta_renamed_opt.expect("renamed subset meta");
        assert_eq!(sk_renamed.get(&ord_v2.id), Some(&sk_ord_v2));
        assert_eq!(sk_renamed.get(&clone_v2.id), Some(&sk_cln_v2));

        // Receiver imports full bundle first, then imports renamed subset (v2 only) — verify
        // v1 and v2 stay distinct, v2 updates in-place with zero overwrite of v1, and reverse
        // export from receiver reuses the exact same immutable sync_keys!
        let rx_db = Storage::open_in_memory().unwrap();
        rx_db
            .upsert_subscription(&SubscriptionRecord {
                id: "rx-sub".to_string(),
                name: "Rx".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "rx.yaml".to_string(),
                ..Default::default()
            })
            .unwrap();

        let import_batch = |nodes_in: &[ProxyNode],
                            groups_in: &[MultiGroup],
                            meta_in: &ShareNodeMetaBundle,
                            id_to_sk_in: &HashMap<String, String>| {
            let gb = build_share_groups_bundle_with_sync_keys(
                groups_in,
                nodes_in,
                id_to_sk_in,
                None,
                None,
            );
            let req = ShareBundleExportRequest {
                name: "Sync".to_string(),
                description: None,
                nodes: nodes_in.to_vec(),
                relays: Vec::new(),
            };
            let (zip_bytes, _) =
                export_share_bundle_zip_bytes_full(&req, Some(&gb), Some(meta_in), None).unwrap();
            let preview = preview_share_bundle_zip_bytes(&zip_bytes).unwrap();
            let (reg_pairs, cln_pairs) = partition_imported_nodes_with_meta(&preview, None);
            let reg_nodes: Vec<ProxyNode> = reg_pairs.iter().map(|(n, _)| n.clone()).collect();
            let upd = rx_db
                .update_subscription_nodes_with_mode(
                    "rx-sub",
                    &reg_nodes,
                    crate::storage::SubscriptionUpdateMode::MergeDedup,
                )
                .unwrap();
            let cln_res =
                persist_imported_local_clones_with_ambiguity(&rx_db, &cln_pairs, &HashSet::new())
                    .unwrap();
            let mut empty_ambig = HashSet::new();
            let (sk_map, _) = resolve_imported_sync_key_map_with_ambiguity(
                &rx_db,
                &reg_pairs,
                &upd.written_node_ids_by_incoming_id,
                Some("rx-sub"),
                &cln_res.sync_key_to_node_id,
                &mut empty_ambig,
            )
            .unwrap();
            merge_imported_groups_into_storage_with_sync_keys(
                &rx_db,
                preview.groups_bundle.as_ref().unwrap(),
                &sk_map,
            )
            .unwrap();
            apply_imported_node_meta_into_storage(
                &rx_db,
                preview.node_meta.as_ref().unwrap(),
                &sk_map,
            )
            .unwrap();
            sk_map
        };

        let mut grp_v1 = front_grp.clone();
        grp_v1.name = "前置组V1".to_string();
        let rx_map_1 = import_batch(&full_nodes, &[grp_v1], &meta_full, &sk_full);
        let rx_ord_v1_id = rx_map_1.get(&sk_ord_v1).cloned().unwrap();
        let rx_ord_v2_id = rx_map_1.get(&sk_ord_v2).cloned().unwrap();
        let rx_cln_v1_id = rx_map_1.get(&sk_cln_v1).cloned().unwrap();
        let rx_cln_v2_id = rx_map_1.get(&sk_cln_v2).cloned().unwrap();
        let rx_front_1_id = rx_map_1.get(&node_dedup_fingerprint(&front_1)).cloned().unwrap();

        let rx_map_2 = import_batch(
            &[front_2, ord_v2, clone_v2],
            std::slice::from_ref(&front_grp),
            &meta_renamed,
            &sk_renamed,
        );
        assert_eq!(rx_map_2.get(&sk_ord_v2), Some(&rx_ord_v2_id));
        assert_eq!(rx_map_2.get(&sk_cln_v2), Some(&rx_cln_v2_id));
        assert_eq!(rx_db.list_nodes().unwrap().len(), 6);

        // Variant #1 rows remain 100% bound to `Front-HK`, untouched by variant #2 renamed import!
        assert_eq!(
            rx_db.get_node(&rx_ord_v1_id).unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: rx_front_1_id.clone(),
            })
        );
        assert_eq!(
            rx_db.get_node(&rx_cln_v1_id).unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: rx_front_1_id,
            })
        );
        // Variant #2 rows updated in-place to the renamed group.
        let rx_grp_v2 = rx_db
            .list_multi_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.name == "前置组V2-改名")
            .unwrap();
        assert_eq!(
            rx_db.get_node(&rx_ord_v2_id).unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Group {
                group_id: rx_grp_v2.id.clone(),
            })
        );
        assert_eq!(
            rx_db.get_node(&rx_cln_v2_id).unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Group {
                group_id: rx_grp_v2.id,
            })
        );

        // Reverse export (B -> A) reuses the EXACT persisted sync_keys from `share_clone_identities`!
        let rx_all_nodes = rx_db.list_nodes().unwrap();
        let rx_all_groups = rx_db.list_multi_groups().unwrap();
        let (_, rx_reverse_sk) =
            build_share_node_meta_bundle_with_storage(&rx_db, &rx_all_nodes, &rx_all_groups)
                .unwrap();
        assert_eq!(rx_reverse_sk.get(&rx_ord_v1_id), Some(&sk_ord_v1));
        assert_eq!(rx_reverse_sk.get(&rx_ord_v2_id), Some(&sk_ord_v2));
        assert_eq!(rx_reverse_sk.get(&rx_cln_v1_id), Some(&sk_cln_v1));
        assert_eq!(rx_reverse_sk.get(&rx_cln_v2_id), Some(&sk_cln_v2));
    }

    #[test]
    fn unified_routing_graph_blocks_cross_layer_fallback_and_chain_cycles() {
        // --- Scenario A: Single bundle contains G1(fallback->G2), G2(member N1), N1.chain->G1 ---
        let db_a = Storage::open_in_memory().unwrap();
        db_a.upsert_subscription(&SubscriptionRecord {
            id: "sub-cross-a".to_string(),
            name: "CrossA".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "a.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        let mut n1 = sample_node_with_dialer(
            "n1-cross",
            "Cross-N1",
            "198.51.100.231",
            "00000000-0000-4000-8000-000000000231",
        );
        n1.sub_id = "sub-cross-a".to_string();
        let mut helper = sample_node_with_dialer(
            "n-helper",
            "Helper-Node",
            "198.51.100.232",
            "00000000-0000-4000-8000-000000000232",
        );
        helper.sub_id = "sub-cross-a".to_string();
        db_a.upsert_node(&n1).unwrap();
        db_a.upsert_node(&helper).unwrap();

        let fp_n1 = node_dedup_fingerprint(&n1);
        let fp_helper = node_dedup_fingerprint(&helper);
        let mut sk_map_a = HashMap::new();
        sk_map_a.insert(fp_n1.clone(), n1.id.clone());
        sk_map_a.insert(fp_helper.clone(), helper.id.clone());

        let groups_a = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![
                ShareGroupRecord {
                    name: "G1".to_string(),
                    member_fingerprints: vec![fp_helper],
                    fallback_policy: FallbackPolicy::CrossPoolEscalate,
                    fallback_pool_name: Some("G2".to_string()),
                    ..ShareGroupRecord::default()
                },
                ShareGroupRecord {
                    name: "G2".to_string(),
                    member_fingerprints: vec![fp_n1.clone()],
                    ..ShareGroupRecord::default()
                },
            ],
        };
        let (saved_a, g_warns_a) =
            merge_imported_groups_into_storage_with_sync_keys(&db_a, &groups_a, &sk_map_a).unwrap();
        assert_eq!(saved_a, 2);
        assert!(g_warns_a.is_empty(), "unexpected group warns: {g_warns_a:?}");

        let meta_a = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![ShareNodeMetaRecord {
                index: 0,
                exported_name: "Cross-N1".to_string(),
                fingerprint: fp_n1.clone(),
                sync_key: fp_n1,
                chain_dialer: Some(ShareChainDialerRef::Group {
                    group_name: "G1".to_string(),
                }),
                ..Default::default()
            }],
        };
        let (applied_a, meta_warns_a) =
            apply_imported_node_meta_into_storage(&db_a, &meta_a, &sk_map_a).unwrap();
        assert_eq!(
            applied_a, 0,
            "N1 -> G1 -fallback-> G2 -> N1 cross-layer cycle must be blocked"
        );
        assert_eq!(meta_warns_a.len(), 1);
        assert!(meta_warns_a[0].contains("循环"));
        assert_eq!(db_a.get_node("n1-cross").unwrap().unwrap().chain_dialer, None);

        // --- Scenario A2: Legacy dialer-proxy backfill closing N1 -> G1 -fallback-> G2 -> N1 ---
        let mut n1_legacy = db_a.get_node("n1-cross").unwrap().unwrap();
        n1_legacy.raw_config["dialer-proxy"] = serde_json::json!("G1");
        db_a.upsert_node(&n1_legacy).unwrap();
        let written_a: HashSet<String> = HashSet::from([n1_legacy.id.clone()]);
        let audit_warns = backfill_and_audit_imported_chain_cycles(&db_a, &written_a).unwrap();
        assert!(
            audit_warns.iter().any(|w| w.contains("循环")),
            "post-backfill audit must emit cycle rollback warning: {audit_warns:?}"
        );
        assert_eq!(
            db_a.get_node("n1-cross").unwrap().unwrap().chain_dialer,
            None,
            "cyclic backfilled edge must be rolled back immediately"
        );

        // --- Scenario B: DB has G1, G2(member N2, N2.chain->G1); import G1(fallback->G2) ---
        let db_b = Storage::open_in_memory().unwrap();
        db_b.upsert_subscription(&SubscriptionRecord {
            id: "sub-cross-b".to_string(),
            name: "CrossB".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "b.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        let mut n2 = sample_node_with_dialer(
            "n2-cross",
            "Cross-N2",
            "198.51.100.233",
            "00000000-0000-4000-8000-000000000233",
        );
        n2.sub_id = "sub-cross-b".to_string();
        n2.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "grp-b-g1".to_string(),
        });
        let mut n_safe = sample_node_with_dialer(
            "n-safe-b",
            "Safe-B",
            "198.51.100.234",
            "00000000-0000-4000-8000-000000000234",
        );
        n_safe.sub_id = "sub-cross-b".to_string();
        db_b.upsert_node(&n_safe).unwrap();
        db_b.upsert_multi_group(&MultiGroup {
            id: "grp-b-g1".to_string(),
            name: "G1".to_string(),
            member_node_ids: vec![n_safe.id.clone()],
            ..MultiGroup::default()
        })
        .unwrap();
        db_b.upsert_node(&n2).unwrap();
        db_b.upsert_multi_group(&MultiGroup {
            id: "grp-b-g2".to_string(),
            name: "G2".to_string(),
            member_node_ids: vec![n2.id.clone()],
            ..MultiGroup::default()
        })
        .unwrap();

        let fp_safe = node_dedup_fingerprint(&n_safe);
        let mut sk_map_b = HashMap::new();
        sk_map_b.insert(fp_safe.clone(), n_safe.id.clone());

        let groups_b = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![ShareGroupRecord {
                name: "G1".to_string(),
                member_fingerprints: vec![fp_safe],
                fallback_policy: FallbackPolicy::CrossPoolEscalate,
                fallback_pool_name: Some("G2".to_string()),
                ..ShareGroupRecord::default()
            }],
        };
        let (_, g_warns_b) =
            merge_imported_groups_into_storage_with_sync_keys(&db_b, &groups_b, &sk_map_b).unwrap();
        assert!(
            g_warns_b.iter().any(|w| w.contains("兜底循环")),
            "G1 -fallback-> G2 -> N2 -> G1 cross-layer cycle must emit warning: {g_warns_b:?}"
        );
        assert_eq!(
            db_b.get_multi_group("grp-b-g1")
                .unwrap()
                .unwrap()
                .fallback_pool_id,
            None,
            "cyclic fallback_pool_id must never be persisted"
        );
    }

    #[test]
    fn atomic_import_transaction_rolls_back_all_nested_savepoints_on_error() {
        let db = Storage::open_in_memory().unwrap();
        assert!(db.list_subscriptions().unwrap().is_empty());
        assert!(db.list_nodes().unwrap().is_empty());
        assert!(db.list_multi_groups().unwrap().is_empty());

        let front = sample_node_with_dialer(
            "at-front",
            "Atomic-Front",
            "198.51.100.241",
            "00000000-0000-4000-8000-000000000241",
        );
        let clone_node = sample_node_with_dialer(
            "at-clone",
            "Atomic-Clone",
            "203.0.113.242",
            "00000000-0000-4000-8000-000000000242",
        );
        let fp_front = node_dedup_fingerprint(&front);
        let fp_clone = node_dedup_fingerprint(&clone_node);
        let clone_sk = format!("{fp_clone}#id-11223344aabb");

        let clone_meta = ShareNodeMetaRecord {
            index: 1,
            exported_name: "Atomic-Clone".to_string(),
            fingerprint: fp_clone,
            sync_key: clone_sk.clone(),
            is_local_clone: true,
            chain_dialer: Some(ShareChainDialerRef::Node {
                target_sync_key: fp_front.clone(),
                target_exported_name: "Atomic-Front".to_string(),
            }),
            ..Default::default()
        };
        let meta_bundle = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![clone_meta.clone()],
        };
        let groups_bundle = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: Some("AtomicGroup".to_string()),
            route_mode: None,
            groups: vec![ShareGroupRecord {
                name: "AtomicGroup".to_string(),
                member_sync_keys: vec![fp_front.clone(), clone_sk.clone()],
                ..ShareGroupRecord::default()
            }],
        };

        let tx_res: CatResult<()> = db.run_atomic_import_transaction(|| {
            // 1. Subscription upsert
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-atomic".to_string(),
                name: "Atomic Sub".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "atomic.yaml".to_string(),
                ..Default::default()
            })?;
            // 2. Ordinary nodes write (nested SAVEPOINT inside `update_subscription_nodes_with_mode`)
            let upd = db.update_subscription_nodes_with_mode(
                "sub-atomic",
                std::slice::from_ref(&front),
                crate::storage::SubscriptionUpdateMode::ReplaceLatest,
            )?;
            // 3. Local clone + `share_clone_identities` write
            let cln_res = persist_imported_local_clones_with_ambiguity(
                &db,
                &[(clone_node.clone(), clone_meta.clone())],
                &HashSet::new(),
            )?;
            assert_eq!(cln_res.persisted_count, 1);
            assert_eq!(cln_res.written_clone_ids.len(), 1);
            // 4. Multi-group merge (nested SAVEPOINT inside `upsert_multi_group_with_backfill_scope`)
            let mut empty_ambig = HashSet::new();
            let (sk_map, _) = resolve_imported_sync_key_map_with_ambiguity(
                &db,
                &[(front.clone(), None)],
                &upd.written_node_ids_by_incoming_id,
                Some("sub-atomic"),
                &cln_res.sync_key_to_node_id,
                &mut empty_ambig,
            )?;
            let (grp_cnt, _) = merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
                &db,
                &groups_bundle,
                &sk_map,
                &HashSet::new(),
                Some(&HashSet::new()),
            )?;
            assert_eq!(grp_cnt, 1);
            // 5. Chain dialer replay (nested SAVEPOINT inside `set_nodes_chain_dialer_batch`)
            let (applied_cnt, _) =
                apply_imported_node_meta_into_storage(&db, &meta_bundle, &sk_map)?;
            assert_eq!(applied_cnt, 1);
            // 6. Inject tail failure -> entire outer SAVEPOINT must roll back atomically!
            Err(CatError::Validation("simulated tail failure".into()))
        });
        assert!(tx_res.is_err());

        // Zero dirty subscriptions, nodes, clones, sidecar rows, or groups may survive!
        assert!(
            db.list_subscriptions().unwrap().is_empty(),
            "all subscriptions (including LOCAL_CHAIN_CLONES_SUB_ID) must be rolled back"
        );
        assert!(
            db.list_nodes().unwrap().is_empty(),
            "all ordinary and cloned nodes must be rolled back"
        );
        assert!(
            db.list_multi_groups().unwrap().is_empty(),
            "all multi-groups must be rolled back"
        );
        assert!(
            load_share_clone_identities(&db).unwrap().is_empty(),
            "all share_clone_identities mappings must be rolled back"
        );

        // Connection must cleanly return to autocommit so a subsequent transaction commits normally.
        db.run_atomic_import_transaction(|| {
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-after-rollback".to_string(),
                name: "Clean After Rollback".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "ok.yaml".to_string(),
                ..Default::default()
            })
        })
        .expect("subsequent atomic transaction after rollback must commit cleanly");
        assert_eq!(db.list_subscriptions().unwrap().len(), 1);
    }

    #[test]
    fn e2e_preflight_mixed_regular_and_clone_ambiguity_and_sidecar_conflict_zero_side_effects() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-orig".to_string(),
            name: "Original".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "orig.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-dup-replace".to_string(),
            name: "DupTarget".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "dup.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut keep_node = sample_node_with_dialer(
            "orig-keep-1",
            "Keep-Node",
            "198.51.100.245",
            "00000000-0000-4000-8000-000000000245",
        );
        keep_node.sub_id = "sub-orig".to_string();
        db.upsert_node(&keep_node).unwrap();

        // Target subscription containing 2 existing nodes with identical physical fingerprint
        // (for `ReplaceLatest` ambiguity protection verification).
        let mut dup_existing_1 = sample_node_with_dialer(
            "dup-sub-n1",
            "Dup-Sub-A",
            "203.0.113.246",
            "00000000-0000-4000-8000-000000000246",
        );
        dup_existing_1.sub_id = "sub-dup-replace".to_string();
        let mut dup_existing_2 = sample_node_with_dialer(
            "dup-sub-n2",
            "Dup-Sub-B",
            "203.0.113.246",
            "00000000-0000-4000-8000-000000000246",
        );
        dup_existing_2.sub_id = "sub-dup-replace".to_string();
        db.upsert_node(&dup_existing_1).unwrap();
        db.upsert_node(&dup_existing_2).unwrap();

        // Pre-existing local clone + live sidecar binding (`sk_bound` -> physical fp_bound).
        let bound_clone = sample_node_with_dialer(
            "seed-bound-clone",
            "Bound-Clone-Orig",
            "203.0.113.247",
            "00000000-0000-4000-8000-000000000247",
        );
        let fp_bound = node_dedup_fingerprint(&bound_clone);
        let sk_bound = format!("{fp_bound}#id-a1b2c3d4e5f6");
        let seed_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: "Bound-Clone-Orig".to_string(),
            fingerprint: fp_bound,
            sync_key: sk_bound.clone(),
            is_local_clone: true,
            preaccel_override: Some(false),
            ..Default::default()
        };
        let (seed_cnt, seed_map) =
            persist_imported_local_clones(&db, &[(bound_clone, seed_meta)]).unwrap();
        assert_eq!(seed_cnt, 1);
        let bound_clone_id = seed_map.get(&sk_bound).cloned().unwrap();

        db.upsert_multi_group(&MultiGroup {
            id: "grp-orig".to_string(),
            name: "OrigGroup".to_string(),
            member_node_ids: vec![keep_node.id.clone()],
            active_node_id: Some(keep_node.id.clone()),
            ..MultiGroup::default()
        })
        .unwrap();

        let subs_before = db.list_subscriptions().unwrap();
        let nodes_before = db.list_nodes().unwrap();
        let identities_before = load_share_clone_identity_records(&db).unwrap();
        let group_before = db.get_multi_group("grp-orig").unwrap().unwrap();

        // Case A: Mixed regular duplicate `sync_key` + clone attempting to hijack live sidecar
        // `sk_bound` with a DIFFERENT physical fingerprint (no target_sub -> would create a new
        // subscription if not filtered before write!).
        let reg_conflict_1 = sample_node_with_dialer(
            "in-reg-1",
            "Reg-Conflict-1",
            "198.51.100.248",
            "00000000-0000-4000-8000-000000000248",
        );
        let reg_conflict_2 = sample_node_with_dialer(
            "in-reg-2",
            "Reg-Conflict-2",
            "198.51.100.249",
            "00000000-0000-4000-8000-000000000249",
        );
        let shared_reg_sk = node_dedup_fingerprint(&reg_conflict_1);

        let hijack_clone = sample_node_with_dialer(
            "in-hijack-clone",
            "Hijack-Different-FP",
            "203.0.113.250",
            "00000000-0000-4000-8000-000000000250",
        );
        let fp_hijack = node_dedup_fingerprint(&hijack_clone);

        let conflict_meta = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![
                ShareNodeMetaRecord {
                    index: 0,
                    exported_name: "Reg-Conflict-1".to_string(),
                    fingerprint: shared_reg_sk.clone(),
                    sync_key: shared_reg_sk.clone(),
                    is_local_clone: false,
                    ..Default::default()
                },
                ShareNodeMetaRecord {
                    index: 1,
                    exported_name: "Reg-Conflict-2".to_string(),
                    fingerprint: node_dedup_fingerprint(&reg_conflict_2),
                    sync_key: shared_reg_sk.clone(),
                    is_local_clone: false,
                    ..Default::default()
                },
                ShareNodeMetaRecord {
                    index: 2,
                    exported_name: "Hijack-Different-FP".to_string(),
                    fingerprint: fp_hijack,
                    sync_key: sk_bound.clone(),
                    is_local_clone: true,
                    preaccel_override: Some(true),
                    ..Default::default()
                },
            ],
        };
        let regular_pairs = vec![
            (reg_conflict_1, Some(conflict_meta.entries[0].clone())),
            (reg_conflict_2, Some(conflict_meta.entries[1].clone())),
        ];
        let clone_pairs = vec![(hijack_clone, conflict_meta.entries[2].clone())];
        let groups_bundle = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![ShareGroupRecord {
                name: "OrigGroup".to_string(),
                member_sync_keys: vec![shared_reg_sk.clone(), sk_bound.clone()],
                active_node_sync_key: Some(sk_bound.clone()),
                ..ShareGroupRecord::default()
            }],
        };

        let tx_warns = db
            .run_atomic_import_transaction(|| -> CatResult<Vec<String>> {
                let preflight = preflight_imported_sync_identities(
                    &db,
                    Some(&conflict_meta),
                    &regular_pairs,
                    &clone_pairs,
                    None,
                    None,
                )?;
                assert!(preflight.ambiguous_sync_keys.contains(&shared_reg_sk));
                assert!(preflight.ambiguous_sync_keys.contains(&sk_bound));
                assert!(preflight.allowed_regular_pairs.is_empty());
                assert!(preflight.allowed_clone_pairs.is_empty());

                let mut ambiguous = preflight.ambiguous_sync_keys;
                let mut authoritative_written_ids: HashSet<String> = HashSet::new();
                let mut written_regular_map: HashMap<String, String> = HashMap::new();
                // Filtered regular list is empty -> MUST NOT create an empty subscription!
                if !preflight.skip_regular_subscription_write
                    && !preflight.allowed_regular_pairs.is_empty()
                {
                    let nodes_only: Vec<ProxyNode> = preflight
                        .allowed_regular_pairs
                        .iter()
                        .map(|(n, _)| n.clone())
                        .collect();
                    let upd = db.update_subscription_nodes_with_mode(
                        "sub-should-not-exist",
                        &nodes_only,
                        SubscriptionUpdateMode::ReplaceLatest,
                    )?;
                    written_regular_map = upd.written_node_ids_by_incoming_id;
                    authoritative_written_ids.extend(written_regular_map.values().cloned());
                }

                let clone_res = persist_imported_local_clones_with_ambiguity(
                    &db,
                    &preflight.allowed_clone_pairs,
                    &ambiguous,
                )?;
                assert_eq!(clone_res.persisted_count, 0);
                assert!(clone_res.written_clone_ids.is_empty());
                authoritative_written_ids.extend(clone_res.written_clone_ids);

                let (sk_map, _) = resolve_imported_sync_key_map_with_ambiguity(
                    &db,
                    &preflight.allowed_regular_pairs,
                    &written_regular_map,
                    None,
                    &clone_res.sync_key_to_node_id,
                    &mut ambiguous,
                )?;
                let (saved_groups, _) =
                    merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
                        &db,
                        &groups_bundle,
                        &sk_map,
                        &ambiguous,
                        Some(&HashSet::new()),
                    )?;
                assert_eq!(saved_groups, 0);
                let (applied_meta, _) = apply_imported_node_meta_into_storage_with_ambiguity(
                    &db,
                    &conflict_meta,
                    &sk_map,
                    &ambiguous,
                )?;
                assert_eq!(applied_meta, 0);
                if !authoritative_written_ids.is_empty() {
                    let _ = backfill_and_audit_imported_chain_cycles(
                        &db,
                        &authoritative_written_ids,
                    )?;
                }
                Ok(preflight.warnings)
            })
            .unwrap();

        assert!(
            tx_warns.iter().any(|w| w.contains("物理指纹不一致")),
            "expected clear Chinese warning on sidecar physical-fingerprint conflict: {tx_warns:?}"
        );
        assert_eq!(db.list_subscriptions().unwrap(), subs_before);
        assert_eq!(db.list_nodes().unwrap(), nodes_before);
        assert_eq!(load_share_clone_identity_records(&db).unwrap(), identities_before);
        assert_eq!(
            load_share_clone_identities(&db).unwrap().get(&sk_bound),
            Some(&bound_clone_id)
        );
        assert_eq!(db.get_multi_group("grp-orig").unwrap().unwrap(), group_before);

        // Case B: `ReplaceLatest` targeting `sub-dup-replace` (already has 2 same-fingerprint rows)
        // MUST reject replacement and preserve original target subscription rows intact!
        let bare_incoming = sample_node_with_dialer(
            "in-bare-dup",
            "Bare-Incoming",
            "203.0.113.246",
            "00000000-0000-4000-8000-000000000246",
        );
        let preflight_replace = preflight_imported_sync_identities(
            &db,
            None,
            &[(bare_incoming, None)],
            &[],
            Some("sub-dup-replace"),
            Some(SubscriptionUpdateMode::ReplaceLatest),
        )
        .unwrap();
        assert!(preflight_replace.skip_regular_subscription_write);
        assert!(preflight_replace.allowed_regular_pairs.is_empty());
        assert!(
            preflight_replace
                .warnings
                .iter()
                .any(|w| w.contains("ReplaceLatest")),
            "ReplaceLatest ambiguity guard must emit clear Chinese warning: {:?}",
            preflight_replace.warnings
        );
        let dup_sub_nodes_after = db
            .query_nodes(&crate::models::NodeFilter {
                sub_ids: Some(vec!["sub-dup-replace".to_string()]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(dup_sub_nodes_after.len(), 2);
    }

    #[test]
    fn e2e_bidirectional_a_to_b_to_a_reuses_original_rows_sub_ids_logical_roles_and_zero_readonly_ddl() {
        // --- Machine A setup: 2 same-fp ordinary variants + 1 same-fp local clone + 3 fronts + 3 groups ---
        let db_a = Storage::open_in_memory().unwrap();
        for (sid, sname) in [
            ("sub-fronts", "Fronts"),
            ("sub-var-a", "VarSubA"),
            ("sub-var-b", "VarSubB"),
        ] {
            db_a.upsert_subscription(&SubscriptionRecord {
                id: sid.to_string(),
                name: sname.to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: format!("{sid}.yaml"),
                ..Default::default()
            })
            .unwrap();
        }
        db_a.ensure_local_chain_clones_subscription().unwrap();

        let mut front_1 = sample_node_with_dialer(
            "a-front-1",
            "Front-1",
            "198.51.100.251",
            "00000000-0000-4000-8000-000000000251",
        );
        front_1.sub_id = "sub-fronts".to_string();
        let mut front_2 = sample_node_with_dialer(
            "a-front-2",
            "Front-2",
            "198.51.100.252",
            "00000000-0000-4000-8000-000000000252",
        );
        front_2.sub_id = "sub-fronts".to_string();
        let mut front_3 = sample_node_with_dialer(
            "a-front-3",
            "Front-3",
            "198.51.100.253",
            "00000000-0000-4000-8000-000000000253",
        );
        front_3.sub_id = "sub-fronts".to_string();

        let mut ord_v1 = sample_node_with_dialer(
            "a-ord-v1",
            "TW-Shared",
            "203.0.113.254",
            "00000000-0000-4000-8000-000000000254",
        );
        ord_v1.sub_id = "sub-var-a".to_string();
        ord_v1.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front_1.id.clone(),
        });

        let mut ord_v2 = sample_node_with_dialer(
            "a-ord-v2",
            "TW-Shared",
            "203.0.113.254",
            "00000000-0000-4000-8000-000000000254",
        );
        ord_v2.sub_id = "sub-var-b".to_string();
        ord_v2.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front_2.id.clone(),
        });

        let mut local_clone = sample_node_with_dialer(
            "a-clone-1",
            "TW-Clone",
            "203.0.113.254",
            "00000000-0000-4000-8000-000000000254",
        );
        local_clone.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        local_clone.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front_3.id.clone(),
        });

        for n in [&front_1, &front_2, &front_3, &ord_v1, &ord_v2, &local_clone] {
            db_a.upsert_node(n).unwrap();
        }
        let grp_1 = MultiGroup {
            id: "a-grp-1".to_string(),
            name: "Group-V1".to_string(),
            member_node_ids: vec![ord_v1.id.clone()],
            active_node_id: Some(ord_v1.id.clone()),
            ..MultiGroup::default()
        };
        let grp_2 = MultiGroup {
            id: "a-grp-2".to_string(),
            name: "Group-V2".to_string(),
            member_node_ids: vec![ord_v2.id.clone()],
            active_node_id: Some(ord_v2.id.clone()),
            ..MultiGroup::default()
        };
        let grp_3 = MultiGroup {
            id: "a-grp-3".to_string(),
            name: "Group-Clone".to_string(),
            member_node_ids: vec![local_clone.id.clone()],
            active_node_id: Some(local_clone.id.clone()),
            ..MultiGroup::default()
        };
        for g in [&grp_1, &grp_2, &grp_3] {
            db_a.upsert_multi_group(g).unwrap();
        }

        // Read-only export from A MUST NOT create `share_clone_identities` table (zero DDL)!
        assert!(!share_clone_identities_table_exists(&db_a).unwrap());
        let a_all_nodes = db_a.list_nodes().unwrap();
        let a_all_groups = db_a.list_multi_groups().unwrap();
        let (meta_a_opt, sk_a) =
            build_share_node_meta_bundle_with_storage(&db_a, &a_all_nodes, &a_all_groups).unwrap();
        assert!(
            !share_clone_identities_table_exists(&db_a).unwrap(),
            "read-only export must never run CREATE TABLE on share_clone_identities"
        );
        let meta_a = meta_a_opt.expect("node_meta from A");
        let sk_ord_v1 = sk_a.get("a-ord-v1").unwrap().clone();
        let sk_ord_v2 = sk_a.get("a-ord-v2").unwrap().clone();
        let sk_clone_1 = sk_a.get("a-clone-1").unwrap().clone();
        assert!(sk_ord_v1.contains("#var-"));
        assert!(sk_ord_v2.contains("#var-"));
        assert!(sk_clone_1.contains("#id-"));

        let gb_a = build_share_groups_bundle_with_sync_keys(
            &a_all_groups,
            &a_all_nodes,
            &sk_a,
            None,
            None,
        );
        let (zip_a_to_b, _) = export_share_bundle_zip_bytes_full(
            &ShareBundleExportRequest {
                name: "A-to-B".to_string(),
                description: None,
                nodes: a_all_nodes,
                relays: Vec::new(),
            },
            Some(&gb_a),
            Some(&meta_a),
            None,
        )
        .unwrap();

        // Helper mimicking full atomic sync import pipeline on any target Storage.
        let run_full_import = |db: &Storage, zip_bytes: &[u8], target_sub: &str| {
            let preview = preview_share_bundle_zip_bytes(zip_bytes).unwrap();
            let (reg_pairs, cln_pairs) = partition_imported_nodes_with_meta(&preview, None);
            db.run_atomic_import_transaction(|| -> CatResult<HashMap<String, String>> {
                let preflight = preflight_imported_sync_identities(
                    db,
                    preview.node_meta.as_ref(),
                    &reg_pairs,
                    &cln_pairs,
                    Some(target_sub),
                    Some(SubscriptionUpdateMode::MergeDedup),
                )?;
                let mut ambiguous = preflight.ambiguous_sync_keys;
                let mut written_reg: HashMap<String, String> = HashMap::new();
                let mut auth_written: HashSet<String> = HashSet::new();
                if !preflight.skip_regular_subscription_write
                    && !preflight.allowed_regular_pairs.is_empty()
                {
                    let reg_nodes: Vec<ProxyNode> = preflight
                        .allowed_regular_pairs
                        .iter()
                        .map(|(n, _)| n.clone())
                        .collect();
                    let upd = db.update_subscription_nodes_with_mode(
                        target_sub,
                        &reg_nodes,
                        SubscriptionUpdateMode::MergeDedup,
                    )?;
                    written_reg = upd.written_node_ids_by_incoming_id;
                    auth_written.extend(written_reg.values().cloned());
                }
                let cln_res = persist_imported_local_clones_with_ambiguity(
                    db,
                    &preflight.allowed_clone_pairs,
                    &ambiguous,
                )?;
                auth_written.extend(cln_res.written_clone_ids);
                let (sk_map, _) = resolve_imported_sync_key_map_with_ambiguity(
                    db,
                    &preflight.allowed_regular_pairs,
                    &written_reg,
                    Some(target_sub),
                    &cln_res.sync_key_to_node_id,
                    &mut ambiguous,
                )?;
                if let Some(ref gb) = preview.groups_bundle {
                    let _ = merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
                        db,
                        gb,
                        &sk_map,
                        &ambiguous,
                        Some(&HashSet::new()),
                    )?;
                }
                if let Some(ref nm) = preview.node_meta {
                    let _ = apply_imported_node_meta_into_storage_with_ambiguity(
                        db,
                        nm,
                        &sk_map,
                        &ambiguous,
                    )?;
                }
                if !auth_written.is_empty() {
                    let _ = backfill_and_audit_imported_chain_cycles(db, &auth_written)?;
                }
                Ok(sk_map)
            })
            .unwrap()
        };

        // --- Machine B imports A's bundle ---
        let db_b = Storage::open_in_memory().unwrap();
        db_b.upsert_subscription(&SubscriptionRecord {
            id: "b-sub".to_string(),
            name: "B-Sub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "b.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        let b_sk_map = run_full_import(&db_b, &zip_a_to_b, "b-sub");
        assert_eq!(db_b.list_nodes().unwrap().len(), 6);
        assert_eq!(
            db_b.schema_version().unwrap(),
            crate::storage::CURRENT_SCHEMA_VERSION
        );

        let b_identities = load_share_clone_identity_records(&db_b).unwrap();
        assert_eq!(
            b_identities.get(&sk_ord_v1).map(|r| r.logical_role.as_str()),
            Some(LOGICAL_ROLE_REGULAR_VARIANT)
        );
        assert_eq!(
            b_identities.get(&sk_ord_v2).map(|r| r.logical_role.as_str()),
            Some(LOGICAL_ROLE_REGULAR_VARIANT)
        );
        assert_eq!(
            b_identities.get(&sk_clone_1).map(|r| r.logical_role.as_str()),
            Some(LOGICAL_ROLE_CLONE)
        );

        // Machine B renames BOTH `ord_v2` and `clone_1`, then single-select reverse-exports EACH
        // back to A!
        let b_ord_v2_id = b_sk_map.get(&sk_ord_v2).cloned().unwrap();
        let b_clone_1_id = b_sk_map.get(&sk_clone_1).cloned().unwrap();
        let mut b_ord_v2_node = db_b.get_node(&b_ord_v2_id).unwrap().unwrap();
        b_ord_v2_node.name = "TW-V2-Renamed-On-B".to_string();
        db_b.upsert_node(&b_ord_v2_node).unwrap();

        let mut b_clone_1_node = db_b.get_node(&b_clone_1_id).unwrap().unwrap();
        b_clone_1_node.name = "TW-Clone-Renamed-On-B".to_string();
        db_b.upsert_node(&b_clone_1_node).unwrap();

        let b_all_nodes = db_b.list_nodes().unwrap();
        let b_all_groups = db_b.list_multi_groups().unwrap();

        // Single-select reverse export #1: ONLY `b_ord_v2_node`
        let (closed_nodes_1, closed_groups_1) = expand_share_export_closure(
            std::slice::from_ref(&b_ord_v2_node),
            &b_all_nodes,
            &b_all_groups,
            true,
        );
        let (meta_b1_opt, sk_b1) = build_share_node_meta_bundle_with_storage(
            &db_b,
            &closed_nodes_1,
            &closed_groups_1,
        )
        .unwrap();
        let meta_b1 = meta_b1_opt.expect("reverse meta #1");
        let b1_entry = meta_b1
            .entries
            .iter()
            .find(|e| e.sync_key == sk_ord_v2)
            .expect("ord_v2 entry in reverse export");
        assert!(
            !b1_entry.is_local_clone,
            "regular_variant stored in B's clone bucket must still reverse-export with is_local_clone=false"
        );
        let gb_b1 = build_share_groups_bundle_with_sync_keys(
            &closed_groups_1,
            &closed_nodes_1,
            &sk_b1,
            None,
            None,
        );
        let (zip_b_to_a_1, _) = export_share_bundle_zip_bytes_full(
            &ShareBundleExportRequest {
                name: "B-to-A-OrdV2".to_string(),
                description: None,
                nodes: closed_nodes_1,
                relays: Vec::new(),
            },
            Some(&gb_b1),
            Some(&meta_b1),
            None,
        )
        .unwrap();

        // Single-select reverse export #2: ONLY `b_clone_1_node`
        let (closed_nodes_2, closed_groups_2) = expand_share_export_closure(
            std::slice::from_ref(&b_clone_1_node),
            &b_all_nodes,
            &b_all_groups,
            true,
        );
        let (meta_b2_opt, sk_b2) = build_share_node_meta_bundle_with_storage(
            &db_b,
            &closed_nodes_2,
            &closed_groups_2,
        )
        .unwrap();
        let meta_b2 = meta_b2_opt.expect("reverse meta #2");
        let b2_entry = meta_b2
            .entries
            .iter()
            .find(|e| e.sync_key == sk_clone_1)
            .expect("clone_1 entry in reverse export");
        assert!(
            b2_entry.is_local_clone,
            "local clone must reverse-export with is_local_clone=true"
        );
        let gb_b2 = build_share_groups_bundle_with_sync_keys(
            &closed_groups_2,
            &closed_nodes_2,
            &sk_b2,
            None,
            None,
        );
        let (zip_b_to_a_2, _) = export_share_bundle_zip_bytes_full(
            &ShareBundleExportRequest {
                name: "B-to-A-Clone1".to_string(),
                description: None,
                nodes: closed_nodes_2,
                relays: Vec::new(),
            },
            Some(&gb_b2),
            Some(&meta_b2),
            None,
        )
        .unwrap();

        // --- Machine A imports BOTH single-select reverse bundles back ---
        let a_ret_1 = run_full_import(&db_a, &zip_b_to_a_1, "sub-fronts");
        let a_ret_2 = run_full_import(&db_a, &zip_b_to_a_2, "sub-fronts");
        assert_eq!(a_ret_1.get(&sk_ord_v2).map(String::as_str), Some("a-ord-v2"));
        assert_eq!(a_ret_2.get(&sk_clone_1).map(String::as_str), Some("a-clone-1"));

        // Verify 100% original row count, original IDs, original sub_ids, logical_roles, and groups!
        assert_eq!(
            db_a.list_nodes().unwrap().len(),
            6,
            "A -> B -> A return sync must reuse original rows with ZERO extra rows created"
        );
        let a_ord_v1_after = db_a.get_node("a-ord-v1").unwrap().unwrap();
        let a_ord_v2_after = db_a.get_node("a-ord-v2").unwrap().unwrap();
        let a_clone_1_after = db_a.get_node("a-clone-1").unwrap().unwrap();
        assert_eq!(a_ord_v1_after.sub_id, "sub-var-a");
        assert_eq!(a_ord_v1_after.name, "TW-Shared");
        assert_eq!(a_ord_v2_after.sub_id, "sub-var-b");
        assert_eq!(a_ord_v2_after.name, "TW-V2-Renamed-On-B");
        assert_eq!(
            a_ord_v2_after.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "a-front-2".to_string(),
            })
        );
        assert_eq!(a_clone_1_after.sub_id, LOCAL_CHAIN_CLONES_SUB_ID);
        assert_eq!(a_clone_1_after.name, "TW-Clone-Renamed-On-B");
        assert_eq!(
            a_clone_1_after.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "a-front-3".to_string(),
            })
        );

        let a_identities = load_share_clone_identity_records(&db_a).unwrap();
        assert_eq!(
            a_identities.get(&sk_ord_v2),
            Some(&PersistedCloneIdentity {
                node_id: "a-ord-v2".to_string(),
                logical_role: LOGICAL_ROLE_REGULAR_VARIANT.to_string(),
            })
        );
        assert_eq!(
            a_identities.get(&sk_clone_1),
            Some(&PersistedCloneIdentity {
                node_id: "a-clone-1".to_string(),
                logical_role: LOGICAL_ROLE_CLONE.to_string(),
            })
        );

        let a_grp_1 = db_a.get_multi_group("a-grp-1").unwrap().unwrap();
        let a_grp_2 = db_a.get_multi_group("a-grp-2").unwrap().unwrap();
        let a_grp_3 = db_a.get_multi_group("a-grp-3").unwrap().unwrap();
        assert_eq!(a_grp_1.member_node_ids, vec!["a-ord-v1".to_string()]);
        assert_eq!(a_grp_1.active_node_id.as_deref(), Some("a-ord-v1"));
        assert_eq!(a_grp_2.member_node_ids, vec!["a-ord-v2".to_string()]);
        assert_eq!(a_grp_2.active_node_id.as_deref(), Some("a-ord-v2"));
        assert_eq!(a_grp_3.member_node_ids, vec!["a-clone-1".to_string()]);
        assert_eq!(a_grp_3.active_node_id.as_deref(), Some("a-clone-1"));
    }

    #[test]
    fn e2e_cross_layer_fallback_cycle_with_legacy_dialer_proxy_neutralized_in_storage_and_effective_graph() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-cyc-e2e".to_string(),
            name: "CycleE2E".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "cyc.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut helper = sample_node_with_dialer(
            "n-helper-e2e",
            "Helper-E2E",
            "198.51.100.240",
            "00000000-0000-4000-8000-000000000240",
        );
        helper.sub_id = "sub-cyc-e2e".to_string();
        strip_raw_dialer_proxy_keys(&mut helper.raw_config);

        let mut n1_orig = sample_node_with_dialer(
            "n1-e2e",
            "Landing-N1",
            "203.0.113.241",
            "00000000-0000-4000-8000-000000000241",
        );
        n1_orig.sub_id = "sub-cyc-e2e".to_string();
        strip_raw_dialer_proxy_keys(&mut n1_orig.raw_config);

        db.upsert_node(&helper).unwrap();
        db.upsert_node(&n1_orig).unwrap();

        // Pre-existing cross-layer structure: G1 (fallback -> G2), G2 (member N1).
        db.upsert_multi_group(&MultiGroup {
            id: "grp-g2-e2e".to_string(),
            name: "G2".to_string(),
            member_node_ids: vec![n1_orig.id.clone()],
            active_node_id: Some(n1_orig.id.clone()),
            ..MultiGroup::default()
        })
        .unwrap();
        db.upsert_multi_group(&MultiGroup {
            id: "grp-g1-e2e".to_string(),
            name: "G1".to_string(),
            member_node_ids: vec![helper.id.clone()],
            active_node_id: Some(helper.id.clone()),
            fallback_policy: FallbackPolicy::CrossPoolEscalate,
            fallback_pool_id: Some("grp-g2-e2e".to_string()),
            ..MultiGroup::default()
        })
        .unwrap();

        // Import incoming N1 carrying raw_config["dialer-proxy"] = "G1" through the real import
        // transaction flow (MergeDedup + authoritative_written_ids + final cycle audit).
        let mut incoming_n1 = n1_orig.clone();
        incoming_n1.id = "preview-incoming-n1".to_string();
        incoming_n1.raw_config["dialer-proxy"] = serde_json::json!("G1");
        incoming_n1.raw_config["dialer_proxy"] = serde_json::json!("G1");

        // Also include an empty-sync-key legacy clone to prove `written_clone_ids` tracks it
        // independently of `sync_key_to_node_id`.
        let mut empty_key_clone = sample_node_with_dialer(
            "preview-empty-sk-clone",
            "EmptyKey-Clone",
            "203.0.113.242",
            "00000000-0000-4000-8000-000000000242",
        );
        strip_raw_dialer_proxy_keys(&mut empty_key_clone.raw_config);
        let empty_key_meta = ShareNodeMetaRecord {
            index: 1,
            exported_name: "EmptyKey-Clone".to_string(),
            fingerprint: node_dedup_fingerprint(&empty_key_clone),
            sync_key: String::new(),
            is_local_clone: true,
            ..Default::default()
        };

        let all_audit_warns = db
            .run_atomic_import_transaction(|| -> CatResult<Vec<String>> {
                let reg_pairs = vec![(incoming_n1.clone(), None)];
                let cln_pairs = vec![(empty_key_clone.clone(), empty_key_meta.clone())];
                let preflight = preflight_imported_sync_identities(
                    &db,
                    None,
                    &reg_pairs,
                    &cln_pairs,
                    Some("sub-cyc-e2e"),
                    Some(SubscriptionUpdateMode::MergeDedup),
                )?;
                let mut auth_written: HashSet<String> = HashSet::new();
                let reg_nodes: Vec<ProxyNode> = preflight
                    .allowed_regular_pairs
                    .iter()
                    .map(|(n, _)| n.clone())
                    .collect();
                let upd = db.update_subscription_nodes_with_mode(
                    "sub-cyc-e2e",
                    &reg_nodes,
                    SubscriptionUpdateMode::MergeDedup,
                )?;
                auth_written.extend(upd.written_node_ids_by_incoming_id.values().cloned());

                let cln_res = persist_imported_local_clones_with_ambiguity(
                    &db,
                    &preflight.allowed_clone_pairs,
                    &preflight.ambiguous_sync_keys,
                )?;
                assert_eq!(cln_res.persisted_count, 1);
                assert!(cln_res.sync_key_to_node_id.is_empty());
                assert_eq!(
                    cln_res.written_clone_ids.len(),
                    1,
                    "empty-key clone ID must still be recorded in authoritative written_clone_ids"
                );
                auth_written.extend(cln_res.written_clone_ids);

                let mut warns = upd.backfill_warnings;
                warns.extend(backfill_and_audit_imported_chain_cycles(&db, &auth_written)?);
                Ok(warns)
            })
            .unwrap();

        assert!(
            all_audit_warns.iter().any(|w| w.contains("循环")),
            "cross-layer cycle neutralization must emit Chinese cycle warning: {all_audit_warns:?}"
        );

        let final_n1 = db.get_node("n1-e2e").unwrap().unwrap();
        assert_eq!(final_n1.chain_dialer, None, "N1.chain_dialer must be None");
        assert!(
            final_n1.raw_config.get("dialer-proxy").is_none(),
            "active `dialer-proxy` must be stripped from N1.raw_config"
        );
        assert!(
            final_n1.raw_config.get("dialer_proxy").is_none(),
            "active `dialer_proxy` must be stripped from N1.raw_config"
        );
        assert_eq!(
            final_n1.legacy_raw_dialer_proxy(),
            None,
            "chain_legacy must see zero active legacy dialer-proxy on N1"
        );

        let final_nodes = db.list_nodes().unwrap();
        let final_groups = db.list_multi_groups().unwrap();
        let chain_idx = ChainResolutionIndex::new(&final_nodes, &final_groups);
        assert_eq!(
            chain_idx.resolve_effective_target(&final_n1),
            None,
            "effective chain target on N1 must be None"
        );

        let final_graph = UnifiedRoutingGraph::from_db_state(&final_nodes, &final_groups);
        for node in &final_nodes {
            if let Some(target) = final_graph.node_chain.get(&node.id) {
                assert!(
                    !final_graph.target_can_reach_node(target, &node.id),
                    "final effective graph must contain 0 cycles (offending node: {})",
                    node.id
                );
            }
        }
    }

    #[test]
    fn e2e_group_three_state_lookup_blocks_active_fallback_and_ambiguous_legacy_bare_fingerprint() {
        // --- Part 1: Rejected explicit `active_node_sync_key` MUST NOT `.or_else` to
        //     `active_node_fingerprint` and MUST preserve existing group's valid `active_node_id` ---
        let db1 = Storage::open_in_memory().unwrap();
        db1.upsert_subscription(&SubscriptionRecord {
            id: "sub-p1".to_string(),
            name: "Part1".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "p1.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        db1.ensure_local_chain_clones_subscription().unwrap();

        let mut orig_active = sample_node_with_dialer(
            "p1-orig-active",
            "Orig-Active",
            "198.51.100.235",
            "00000000-0000-4000-8000-000000000235",
        );
        orig_active.sub_id = "sub-p1".to_string();
        let mut direct_node = sample_node_with_dialer(
            "p1-direct",
            "Shared-Direct",
            "203.0.113.236",
            "00000000-0000-4000-8000-000000000236",
        );
        direct_node.sub_id = "sub-p1".to_string();
        let mut clone_node = sample_node_with_dialer(
            "p1-clone",
            "Shared-Clone",
            "203.0.113.236",
            "00000000-0000-4000-8000-000000000236",
        );
        clone_node.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        for n in [&orig_active, &direct_node, &clone_node] {
            db1.upsert_node(n).unwrap();
        }

        db1.upsert_multi_group(&MultiGroup {
            id: "grp-p1-existing".to_string(),
            name: "ExistingGrp".to_string(),
            member_node_ids: vec![orig_active.id.clone()],
            active_node_id: Some(orig_active.id.clone()),
            ..MultiGroup::default()
        })
        .unwrap();

        let fp_shared = node_dedup_fingerprint(&direct_node);
        let rejected_clone_sk = format!("{fp_shared}#id-deadbeef1234");
        let mut sk_map_1 = HashMap::new();
        sk_map_1.insert(fp_shared.clone(), direct_node.id.clone());
        let ambig_1: HashSet<String> = HashSet::from([rejected_clone_sk.clone()]);

        let bundle_1 = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![
                ShareGroupRecord {
                    name: "ExistingGrp".to_string(),
                    member_fingerprints: vec![fp_shared.clone()],
                    member_sync_keys: vec![fp_shared.clone(), rejected_clone_sk.clone()],
                    active_node_fingerprint: Some(fp_shared.clone()),
                    active_node_sync_key: Some(rejected_clone_sk.clone()),
                    ..ShareGroupRecord::default()
                },
                ShareGroupRecord {
                    name: "NewGrp".to_string(),
                    member_fingerprints: vec![fp_shared.clone()],
                    member_sync_keys: vec![fp_shared.clone(), rejected_clone_sk.clone()],
                    active_node_fingerprint: Some(fp_shared),
                    active_node_sync_key: Some(rejected_clone_sk),
                    ..ShareGroupRecord::default()
                },
            ],
        };

        let (saved_1, warns_1) = merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
            &db1,
            &bundle_1,
            &sk_map_1,
            &ambig_1,
            Some(&HashSet::new()),
        )
        .unwrap();
        assert_eq!(saved_1, 2);
        assert!(
            warns_1.iter().any(|w| w.contains("活动节点") && w.contains("歧义")),
            "rejected active_node_sync_key must emit Chinese warning: {warns_1:?}"
        );
        let existing_after = db1.get_multi_group("grp-p1-existing").unwrap().unwrap();
        assert_eq!(
            existing_after.active_node_id.as_deref(),
            Some("p1-orig-active"),
            "existing group's valid active_node_id must stay intact"
        );
        let new_grp_after = db1
            .list_multi_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.name == "NewGrp")
            .unwrap();
        assert_eq!(
            new_grp_after.active_node_id, None,
            "rejected explicit active_node_sync_key must NEVER degrade to active_node_fingerprint (`p1-direct`)"
        );

        // --- Part 2: Pure legacy bare-fingerprint `groups.json` when target DB has 2 same-fp nodes ---
        let db2 = Storage::open_in_memory().unwrap();
        db2.upsert_subscription(&SubscriptionRecord {
            id: "sub-p2".to_string(),
            name: "Part2".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "p2.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut dup_1 = sample_node_with_dialer(
            "p2-dup-1",
            "Dup-1",
            "203.0.113.237",
            "00000000-0000-4000-8000-000000000237",
        );
        dup_1.sub_id = "sub-p2".to_string();
        let mut dup_2 = sample_node_with_dialer(
            "p2-dup-2",
            "Dup-2",
            "203.0.113.237",
            "00000000-0000-4000-8000-000000000237",
        );
        dup_2.sub_id = "sub-p2".to_string();
        let mut uniq = sample_node_with_dialer(
            "p2-uniq",
            "Unique-Node",
            "203.0.113.238",
            "00000000-0000-4000-8000-000000000238",
        );
        uniq.sub_id = "sub-p2".to_string();
        for n in [&dup_1, &dup_2, &uniq] {
            db2.upsert_node(n).unwrap();
        }

        let fp_dup = node_dedup_fingerprint(&dup_1);
        let fp_uniq = node_dedup_fingerprint(&uniq);
        let legacy_bundle = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![
                ShareGroupRecord {
                    name: "LegacyDupOnly".to_string(),
                    member_fingerprints: vec![fp_dup.clone()],
                    active_node_fingerprint: Some(fp_dup.clone()),
                    ..ShareGroupRecord::default()
                },
                ShareGroupRecord {
                    name: "LegacyMixed".to_string(),
                    member_fingerprints: vec![fp_uniq, fp_dup.clone()],
                    active_node_fingerprint: Some(fp_dup),
                    ..ShareGroupRecord::default()
                },
            ],
        };

        let (saved_2, warns_2) = merge_imported_groups_into_storage(&db2, &legacy_bundle).unwrap();
        assert_eq!(
            saved_2, 1,
            "pure legacy group with only ambiguous bare fingerprint must be skipped"
        );
        assert!(
            warns_2.iter().any(|w| w.contains("旧裸指纹") && w.contains("歧义")),
            "ambiguous bare fingerprint must emit clear Chinese warning: {warns_2:?}"
        );
        let groups_2 = db2.list_multi_groups().unwrap();
        assert!(
            !groups_2.iter().any(|g| g.name == "LegacyDupOnly"),
            "LegacyDupOnly must never pick an arbitrary first duplicate node"
        );
        let mixed = groups_2
            .iter()
            .find(|g| g.name == "LegacyMixed")
            .expect("LegacyMixed saved with unique member");
        assert_eq!(mixed.member_node_ids, vec!["p2-uniq".to_string()]);
        assert_eq!(
            mixed.active_node_id, None,
            "ambiguous bare active_node_fingerprint must never bind to an arbitrary candidate"
        );
    }

    #[test]
    fn e2e_direct_group_and_chain_clone_group_separated_sync_preserves_both_groups_and_members() {
        // --- Source device: ordinary TW-01 in DirectGroup, same-fingerprint chain clone in ChainGroup ---
        let db_src = Storage::open_in_memory().unwrap();
        db_src
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-src".to_string(),
                name: "SrcSub".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "src.yaml".to_string(),
                ..Default::default()
            })
            .unwrap();
        db_src.ensure_local_chain_clones_subscription().unwrap();

        let mut front_hk = sample_node_with_dialer(
            "src-front-hk",
            "HK-Front",
            "198.51.100.180",
            "00000000-0000-4000-8000-000000000180",
        );
        front_hk.sub_id = "sub-src".to_string();
        strip_raw_dialer_proxy_keys(&mut front_hk.raw_config);

        let mut tw_direct = sample_node_with_dialer(
            "src-tw-direct",
            "TW-01",
            "203.0.113.181",
            "00000000-0000-4000-8000-000000000181",
        );
        tw_direct.sub_id = "sub-src".to_string();
        strip_raw_dialer_proxy_keys(&mut tw_direct.raw_config);

        let mut tw_clone = sample_node_with_dialer(
            "src-tw-clone",
            "TW-01 [链式]",
            "203.0.113.181",
            "00000000-0000-4000-8000-000000000181",
        );
        tw_clone.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        tw_clone.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: front_hk.id.clone(),
        });
        strip_raw_dialer_proxy_keys(&mut tw_clone.raw_config);

        for n in [&front_hk, &tw_direct, &tw_clone] {
            db_src.upsert_node(n).unwrap();
        }
        let fp_tw = node_dedup_fingerprint(&tw_direct);

        let direct_group = MultiGroup {
            id: "src-grp-direct".to_string(),
            name: "台湾直连组".to_string(),
            member_node_ids: vec![tw_direct.id.clone()],
            active_node_id: Some(tw_direct.id.clone()),
            ..MultiGroup::default()
        };
        let chain_group = MultiGroup {
            id: "src-grp-chain".to_string(),
            name: "台湾链式组".to_string(),
            member_node_ids: vec![tw_clone.id.clone()],
            active_node_id: Some(tw_clone.id.clone()),
            ..MultiGroup::default()
        };
        db_src.upsert_multi_group(&direct_group).unwrap();
        db_src.upsert_multi_group(&chain_group).unwrap();

        let src_all_nodes = db_src.list_nodes().unwrap();
        let src_all_groups = db_src.list_multi_groups().unwrap();
        let (closed_nodes, closed_groups) =
            expand_share_export_closure(&[tw_direct.clone(), tw_clone.clone()], &src_all_nodes, &src_all_groups, true);
        let (meta_opt, id_to_sk) =
            build_share_node_meta_bundle_with_storage(&db_src, &closed_nodes, &closed_groups)
                .unwrap();
        let meta = meta_opt.expect("node_meta emitted");
        let sk_direct = id_to_sk.get(&tw_direct.id).unwrap().clone();
        let sk_clone = id_to_sk.get(&tw_clone.id).unwrap().clone();
        assert_eq!(sk_direct, fp_tw);
        assert!(sk_clone.starts_with(&format!("{fp_tw}#id-")));

        let gb = build_share_groups_bundle_with_sync_keys(
            &closed_groups,
            &closed_nodes,
            &id_to_sk,
            Some(&direct_group.id),
            Some("group"),
        );
        let exported_direct = gb.groups.iter().find(|g| g.name == "台湾直连组").unwrap();
        assert_eq!(
            exported_direct.member_sync_keys,
            vec![fp_tw.clone()],
            "direct group must explicitly emit member_sync_keys when a same-fp clone exists"
        );
        assert_eq!(
            exported_direct.active_node_sync_key.as_deref(),
            Some(fp_tw.as_str())
        );
        let exported_chain = gb.groups.iter().find(|g| g.name == "台湾链式组").unwrap();
        assert_eq!(exported_chain.member_sync_keys, vec![sk_clone.clone()]);
        assert_eq!(
            exported_chain.active_node_sync_key.as_deref(),
            Some(sk_clone.as_str())
        );

        let (zip_bytes, _) = export_share_bundle_zip_bytes_full(
            &ShareBundleExportRequest {
                name: "Direct-And-Chain-Separated".to_string(),
                description: None,
                nodes: closed_nodes,
                relays: Vec::new(),
            },
            Some(&gb),
            Some(&meta),
            None,
        )
        .unwrap();

        // --- Fresh target device imports the bundle ---
        let db_dst = Storage::open_in_memory().unwrap();
        db_dst
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-dst".to_string(),
                name: "DstSub".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "dst.yaml".to_string(),
                ..Default::default()
            })
            .unwrap();

        let preview = preview_share_bundle_zip_bytes(&zip_bytes).unwrap();
        let (reg_pairs, cln_pairs) = partition_imported_nodes_with_meta(&preview, None);
        let (saved_groups, group_warns, meta_warns) = db_dst
            .run_atomic_import_transaction(|| -> CatResult<(usize, Vec<String>, Vec<String>)> {
                let preflight = preflight_imported_sync_identities(
                    &db_dst,
                    preview.node_meta.as_ref(),
                    &reg_pairs,
                    &cln_pairs,
                    Some("sub-dst"),
                    Some(SubscriptionUpdateMode::MergeDedup),
                )?;
                let mut ambiguous = preflight.ambiguous_sync_keys;
                let reg_nodes: Vec<ProxyNode> = preflight
                    .allowed_regular_pairs
                    .iter()
                    .map(|(n, _)| n.clone())
                    .collect();
                let upd = db_dst.update_subscription_nodes_with_mode_preserving(
                    "sub-dst",
                    &reg_nodes,
                    SubscriptionUpdateMode::MergeDedup,
                    &preflight.preserved_target_sub_node_ids,
                )?;
                let mut auth_written: HashSet<String> = upd.written_local_ids.into_iter().collect();
                let cln_res = persist_imported_local_clones_with_ambiguity(
                    &db_dst,
                    &preflight.allowed_clone_pairs,
                    &ambiguous,
                )?;
                auth_written.extend(cln_res.written_clone_ids);
                let (sk_map, _) = resolve_imported_sync_key_map_with_ambiguity(
                    &db_dst,
                    &preflight.allowed_regular_pairs,
                    &upd.written_node_ids_by_incoming_id,
                    Some("sub-dst"),
                    &cln_res.sync_key_to_node_id,
                    &mut ambiguous,
                )?;
                let (g_cnt, g_warns) =
                    merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
                        &db_dst,
                        preview.groups_bundle.as_ref().unwrap(),
                        &sk_map,
                        &ambiguous,
                        Some(&HashSet::new()),
                    )?;
                let (_, m_warns) = apply_imported_node_meta_into_storage_with_ambiguity(
                    &db_dst,
                    preview.node_meta.as_ref().unwrap(),
                    &sk_map,
                    &ambiguous,
                )?;
                let _ = backfill_and_audit_imported_chain_cycles(&db_dst, &auth_written)?;
                Ok((g_cnt, g_warns, m_warns))
            })
            .unwrap();

        assert_eq!(saved_groups, 2, "both direct and chain groups must be persisted");
        assert!(group_warns.is_empty(), "unexpected group warnings: {group_warns:?}");
        assert!(meta_warns.is_empty(), "unexpected meta warnings: {meta_warns:?}");

        let dst_nodes = db_dst.list_nodes().unwrap();
        let dst_front = dst_nodes.iter().find(|n| n.name == "HK-Front").unwrap();
        let dst_direct = dst_nodes
            .iter()
            .find(|n| n.sub_id == "sub-dst" && node_dedup_fingerprint(n) == fp_tw)
            .expect("direct TW-01 in sub-dst");
        let dst_clone = dst_nodes
            .iter()
            .find(|n| n.sub_id == LOCAL_CHAIN_CLONES_SUB_ID && node_dedup_fingerprint(n) == fp_tw)
            .expect("chain clone TW-01 in LOCAL_CHAIN_CLONES_SUB_ID");
        assert_ne!(dst_direct.id, dst_clone.id);
        assert_eq!(dst_direct.chain_dialer, None);
        assert_eq!(
            dst_clone.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: dst_front.id.clone(),
            })
        );

        let dst_groups = db_dst.list_multi_groups().unwrap();
        let dst_grp_direct = dst_groups.iter().find(|g| g.name == "台湾直连组").unwrap();
        let dst_grp_chain = dst_groups.iter().find(|g| g.name == "台湾链式组").unwrap();
        assert_eq!(dst_grp_direct.member_node_ids, vec![dst_direct.id.clone()]);
        assert_eq!(dst_grp_direct.active_node_id.as_deref(), Some(dst_direct.id.as_str()));
        assert_eq!(dst_grp_chain.member_node_ids, vec![dst_clone.id.clone()]);
        assert_eq!(dst_grp_chain.active_node_id.as_deref(), Some(dst_clone.id.as_str()));
    }

    #[test]
    fn e2e_replace_latest_mixed_bundle_preserves_claimed_regular_variant_row_and_group_refs() {
        let db = Storage::open_in_memory().unwrap();
        for (sid, sname) in [("sub-target", "TargetSub"), ("sub-other", "OtherSub")] {
            db.upsert_subscription(&SubscriptionRecord {
                id: sid.to_string(),
                name: sname.to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: format!("{sid}.yaml"),
                ..Default::default()
            })
            .unwrap();
        }

        let mut reg_keep = sample_node_with_dialer(
            "orig-reg-keep",
            "JP-Keep",
            "198.51.100.185",
            "00000000-0000-4000-8000-000000000185",
        );
        reg_keep.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut reg_keep.raw_config);

        let mut var_in_target = sample_node_with_dialer(
            "orig-var-target",
            "TW-Var-Target",
            "203.0.113.186",
            "00000000-0000-4000-8000-000000000186",
        );
        var_in_target.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut var_in_target.raw_config);

        let mut var_in_other = sample_node_with_dialer(
            "orig-var-other",
            "TW-Var-Other",
            "203.0.113.186",
            "00000000-0000-4000-8000-000000000186",
        );
        var_in_other.sub_id = "sub-other".to_string();
        strip_raw_dialer_proxy_keys(&mut var_in_other.raw_config);

        let mut stale_node = sample_node_with_dialer(
            "orig-stale-drop",
            "SG-Stale",
            "203.0.113.187",
            "00000000-0000-4000-8000-000000000187",
        );
        stale_node.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut stale_node.raw_config);

        for n in [&reg_keep, &var_in_target, &var_in_other, &stale_node] {
            db.upsert_node(n).unwrap();
        }

        // Local group referencing the ordinary variant row inside `sub-target`.
        db.upsert_multi_group(&MultiGroup {
            id: "grp-local-var".to_string(),
            name: "LocalVarGroup".to_string(),
            member_node_ids: vec![var_in_target.id.clone()],
            active_node_id: Some(var_in_target.id.clone()),
            ..MultiGroup::default()
        })
        .unwrap();

        // Build mixed export bundle containing an updated regular node + a new regular node +
        // the `#var-` ordinary variant claiming `orig-var-target`.
        let fp_var = node_dedup_fingerprint(&var_in_target);
        let sk_var_target = format!("{fp_var}#var-{}", short_sha256_hex(&var_in_target.id, 12));

        let mut incoming_reg_keep = reg_keep.clone();
        incoming_reg_keep.id = "preview-reg-keep".to_string();
        incoming_reg_keep.name = "JP-Keep-Updated".to_string();

        let mut incoming_reg_new = sample_node_with_dialer(
            "preview-reg-new",
            "US-New",
            "203.0.113.188",
            "00000000-0000-4000-8000-000000000188",
        );
        strip_raw_dialer_proxy_keys(&mut incoming_reg_new.raw_config);

        let mut incoming_var_target = var_in_target.clone();
        incoming_var_target.id = "preview-var-target".to_string();
        incoming_var_target.name = "TW-Var-Target-Synced".to_string();

        let meta_bundle = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![
                ShareNodeMetaRecord {
                    index: 0,
                    exported_name: incoming_reg_keep.name.clone(),
                    fingerprint: node_dedup_fingerprint(&incoming_reg_keep),
                    sync_key: node_dedup_fingerprint(&incoming_reg_keep),
                    is_local_clone: false,
                    ..Default::default()
                },
                ShareNodeMetaRecord {
                    index: 1,
                    exported_name: incoming_reg_new.name.clone(),
                    fingerprint: node_dedup_fingerprint(&incoming_reg_new),
                    sync_key: node_dedup_fingerprint(&incoming_reg_new),
                    is_local_clone: false,
                    ..Default::default()
                },
                ShareNodeMetaRecord {
                    index: 2,
                    exported_name: incoming_var_target.name.clone(),
                    fingerprint: fp_var,
                    sync_key: sk_var_target.clone(),
                    is_local_clone: false,
                    preaccel_override: Some(true),
                    ..Default::default()
                },
            ],
        };
        let (zip_bytes, _) = export_share_bundle_zip_bytes_full(
            &ShareBundleExportRequest {
                name: "Mixed-ReplaceLatest".to_string(),
                description: None,
                nodes: vec![incoming_reg_keep, incoming_reg_new, incoming_var_target],
                relays: Vec::new(),
            },
            None,
            Some(&meta_bundle),
            None,
        )
        .unwrap();

        let preview = preview_share_bundle_zip_bytes(&zip_bytes).unwrap();
        let (reg_pairs, cln_pairs) = partition_imported_nodes_with_meta(&preview, None);
        assert_eq!(reg_pairs.len(), 2);
        assert_eq!(cln_pairs.len(), 1);

        db.run_atomic_import_transaction(|| -> CatResult<()> {
            let preflight = preflight_imported_sync_identities(
                &db,
                preview.node_meta.as_ref(),
                &reg_pairs,
                &cln_pairs,
                Some("sub-target"),
                Some(SubscriptionUpdateMode::ReplaceLatest),
            )?;
            assert!(!preflight.skip_regular_subscription_write);
            assert!(
                preflight
                    .preserved_target_sub_node_ids
                    .contains("orig-var-target"),
                "preflight must preserve the target-sub ordinary variant claimed by clone_pairs"
            );
            assert!(
                !preflight
                    .protected_readonly_target_sub_node_ids
                    .contains("orig-var-target"),
                "approved ordinary variant must NOT be marked protected_readonly so clone replay can update it"
            );

            let reg_nodes: Vec<ProxyNode> = preflight
                .allowed_regular_pairs
                .iter()
                .map(|(n, _)| n.clone())
                .collect();
            let upd = db.update_subscription_nodes_with_mode_preserving(
                "sub-target",
                &reg_nodes,
                SubscriptionUpdateMode::ReplaceLatest,
                &preflight.preserved_target_sub_node_ids,
            )?;
            assert_eq!(
                upd.written_local_ids.len(),
                2,
                "authoritative written_local_ids must report all written regular nodes"
            );
            assert!(
                db.get_node("orig-var-target")?.is_some(),
                "ReplaceLatest preserving mode must NOT delete claimed variant row before clone replay"
            );

            let cln_res = persist_imported_local_clones_with_ambiguity(
                &db,
                &preflight.allowed_clone_pairs,
                &preflight.ambiguous_sync_keys,
            )?;
            assert_eq!(cln_res.persisted_count, 1);
            assert_eq!(
                cln_res.sync_key_to_node_id.get(&sk_var_target).map(String::as_str),
                Some("orig-var-target")
            );
            Ok(())
        })
        .unwrap();

        // Stale node removed; claimed ordinary variant preserved in-place with original ID, sub_id, and group refs!
        assert!(db.get_node("orig-stale-drop").unwrap().is_none());
        let var_after = db.get_node("orig-var-target").unwrap().unwrap();
        assert_eq!(var_after.sub_id, "sub-target");
        assert_eq!(var_after.name, "TW-Var-Target-Synced");
        assert_eq!(var_after.preaccel_override, Some(true));

        let grp_after = db.get_multi_group("grp-local-var").unwrap().unwrap();
        assert_eq!(grp_after.member_node_ids, vec!["orig-var-target".to_string()]);
        assert_eq!(grp_after.active_node_id.as_deref(), Some("orig-var-target"));
    }

    #[test]
    fn e2e_legacy_sidecar_column_upgrade_preserves_variant_role_and_locked_sub_blocks_reclaim_writes() {
        let db = Storage::open_in_memory().unwrap();

        // --- Part A: Legacy `share_clone_identities` table without `logical_role` column ---
        db.connection()
            .execute_batch(
                "
                CREATE TABLE share_clone_identities (
                    sync_key TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                );
                INSERT INTO share_clone_identities (sync_key, node_id)
                    VALUES ('fp-hist#var-aabbccddeeff', 'hist-var-node');
                INSERT INTO share_clone_identities (sync_key, node_id)
                    VALUES ('fp-hist#id-112233445566', 'hist-clone-node');
                ",
            )
            .unwrap();
        assert!(!share_clone_identities_has_logical_role_column(&db).unwrap());

        // Trigger first schema upgrade via writing an unrelated identity; untouched historical rows
        // MUST retain `#var-` -> `regular_variant` and `#id-` -> `clone` in the same SAVEPOINT!
        upsert_share_clone_identity(&db, "fp-new#id-998877665544", "new-clone-node", LOGICAL_ROLE_CLONE)
            .unwrap();
        assert!(share_clone_identities_has_logical_role_column(&db).unwrap());

        let raw_var_role: String = db
            .connection()
            .query_row(
                "SELECT logical_role FROM share_clone_identities WHERE sync_key = ?1",
                rusqlite::params!["fp-hist#var-aabbccddeeff"],
                |r| r.get(0),
            )
            .unwrap();
        let raw_clone_role: String = db
            .connection()
            .query_row(
                "SELECT logical_role FROM share_clone_identities WHERE sync_key = ?1",
                rusqlite::params!["fp-hist#id-112233445566"],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(raw_var_role, LOGICAL_ROLE_REGULAR_VARIANT);
        assert_eq!(raw_clone_role, LOGICAL_ROLE_CLONE);

        // --- Part B: Locked ordinary subscription blocks reclaim overwrites, node_meta writes, and sidecar writes ---
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-locked".to_string(),
            name: "LockedSub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "locked.yaml".to_string(),
            nodes_locked: true,
            ..Default::default()
        })
        .unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-open".to_string(),
            name: "OpenSub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "open.yaml".to_string(),
            nodes_locked: false,
            ..Default::default()
        })
        .unwrap();

        let mut locked_front = sample_node_with_dialer(
            "open-front-1",
            "Open-Front",
            "198.51.100.190",
            "00000000-0000-4000-8000-000000000190",
        );
        locked_front.sub_id = "sub-open".to_string();
        strip_raw_dialer_proxy_keys(&mut locked_front.raw_config);

        let mut locked_var = sample_node_with_dialer(
            "locked-orig-var",
            "Locked-Var-Orig",
            "203.0.113.191",
            "00000000-0000-4000-8000-000000000191",
        );
        locked_var.sub_id = "sub-locked".to_string();
        locked_var.preaccel_override = Some(false);
        locked_var.chain_dialer = None;
        strip_raw_dialer_proxy_keys(&mut locked_var.raw_config);

        db.upsert_node(&locked_front).unwrap();
        db.upsert_node(&locked_var).unwrap();

        let fp_locked = node_dedup_fingerprint(&locked_var);
        let sk_locked_var = format!("{fp_locked}#var-{}", short_sha256_hex(&locked_var.id, 12));
        let identities_before = load_share_clone_identity_records(&db).unwrap();

        let mut incoming_locked_var = locked_var.clone();
        incoming_locked_var.id = "preview-hijack-locked".to_string();
        incoming_locked_var.name = "Locked-Var-Overwritten".to_string();
        let incoming_locked_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: "Locked-Var-Overwritten".to_string(),
            fingerprint: fp_locked.clone(),
            sync_key: sk_locked_var.clone(),
            is_local_clone: false,
            chain_dialer: Some(ShareChainDialerRef::Node {
                target_sync_key: node_dedup_fingerprint(&locked_front),
                target_exported_name: "Open-Front".to_string(),
            }),
            preaccel_override: Some(true),
            entry_direct_verified: true,
            ..Default::default()
        };

        // 1. Preflight blocks reclaim into `sub-locked`.
        let preflight = preflight_imported_sync_identities(
            &db,
            None,
            &[],
            &[(incoming_locked_var.clone(), incoming_locked_meta.clone())],
            Some("sub-open"),
            Some(SubscriptionUpdateMode::MergeDedup),
        )
        .unwrap();
        assert!(preflight.allowed_clone_pairs.is_empty());
        assert!(preflight.preserved_target_sub_node_ids.is_empty());
        assert!(
            preflight.warnings.iter().any(|w| w.contains("已锁定")),
            "preflight must emit Chinese locked-subscription warning: {:?}",
            preflight.warnings
        );

        // 2. Direct call to `persist_imported_local_clones_with_ambiguity` (bypassing preflight)
        //    must STILL refuse overwriting the locked row or writing sidecar table.
        let direct_clone_res = persist_imported_local_clones_with_ambiguity(
            &db,
            &[(incoming_locked_var, incoming_locked_meta.clone())],
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(direct_clone_res.persisted_count, 0);
        assert!(direct_clone_res.written_clone_ids.is_empty());
        assert!(direct_clone_res.sync_key_to_node_id.is_empty());
        assert!(
            direct_clone_res.warnings.iter().any(|w| w.contains("已锁定")),
            "persist must emit Chinese locked-subscription warning: {:?}",
            direct_clone_res.warnings
        );

        // 3. Direct call to `apply_imported_node_meta_into_storage_with_ambiguity` with forced
        //    `sk_locked_var -> locked-orig-var` must STILL refuse mutating attributes/chain_dialer.
        let mut forced_sk_map = HashMap::new();
        forced_sk_map.insert(sk_locked_var.clone(), locked_var.id.clone());
        let forced_meta = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![incoming_locked_meta],
        };
        let (applied_meta, meta_warns) = apply_imported_node_meta_into_storage_with_ambiguity(
            &db,
            &forced_meta,
            &forced_sk_map,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(applied_meta, 0);
        assert!(
            meta_warns.iter().any(|w| w.contains("已锁定")),
            "node_meta replay must emit Chinese locked-subscription warning: {meta_warns:?}"
        );

        let locked_after = db.get_node("locked-orig-var").unwrap().unwrap();
        assert_eq!(locked_after.sub_id, "sub-locked");
        assert_eq!(locked_after.name, "Locked-Var-Orig");
        assert_eq!(locked_after.preaccel_override, Some(false));
        assert!(!locked_after.entry_direct_verified);
        assert_eq!(locked_after.chain_dialer, None);
        assert_eq!(
            load_share_clone_identity_records(&db).unwrap(),
            identities_before,
            "sidecar table must remain completely unmodified when target ordinary sub is locked"
        );
    }

    #[test]
    fn e2e_new_imported_group_name_hypothetical_namespace_blocks_unwritten_legacy_node_cycle() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-legacy-ns".to_string(),
            name: "LegacyNS".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "ns.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        // Pre-existing unwritten legacy node pointing to a group name `"NewFrontGrp"` that does
        // NOT exist yet prior to import.
        let mut n_old = sample_node_with_dialer(
            "n-old-legacy",
            "Old-Legacy-Landing",
            "203.0.113.195",
            "00000000-0000-4000-8000-000000000195",
        );
        n_old.sub_id = "sub-legacy-ns".to_string();
        strip_raw_dialer_proxy_keys(&mut n_old.raw_config);
        n_old.raw_config["dialer-proxy"] = serde_json::json!("NewFrontGrp");

        // Intermediate node whose structured chain_dialer reaches `n_old`.
        let mut n_mid = sample_node_with_dialer(
            "n-mid-chain",
            "Mid-Chain",
            "203.0.113.196",
            "00000000-0000-4000-8000-000000000196",
        );
        n_mid.sub_id = "sub-legacy-ns".to_string();
        strip_raw_dialer_proxy_keys(&mut n_mid.raw_config);
        n_mid.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: n_old.id.clone(),
        });

        // Clean safe node with zero cycle risk.
        let mut n_safe = sample_node_with_dialer(
            "n-safe-front",
            "Safe-Front",
            "198.51.100.197",
            "00000000-0000-4000-8000-000000000197",
        );
        n_safe.sub_id = "sub-legacy-ns".to_string();
        strip_raw_dialer_proxy_keys(&mut n_safe.raw_config);

        for n in [&n_old, &n_mid, &n_safe] {
            db.upsert_node(n).unwrap();
        }

        // Pre-existing group containing `n_mid` (would close a cross-layer fallback cycle if
        // `"NewFrontGrp"` escalated to it).
        db.upsert_multi_group(&MultiGroup {
            id: "grp-existing-mid".to_string(),
            name: "ExistingMidGrp".to_string(),
            member_node_ids: vec![n_mid.id.clone()],
            active_node_id: Some(n_mid.id.clone()),
            ..MultiGroup::default()
        })
        .unwrap();

        // Before import, `"NewFrontGrp"` does not exist so `n_old` resolves to None.
        let pre_nodes = db.list_nodes().unwrap();
        let pre_groups = db.list_multi_groups().unwrap();
        assert_eq!(
            ChainResolutionIndex::new(&pre_nodes, &pre_groups).resolve_effective_target(&n_old),
            None
        );

        let bundle = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![ShareGroupRecord {
                name: "NewFrontGrp".to_string(),
                member_fingerprints: vec![
                    node_dedup_fingerprint(&n_mid),
                    node_dedup_fingerprint(&n_old),
                    node_dedup_fingerprint(&n_safe),
                ],
                active_node_fingerprint: Some(node_dedup_fingerprint(&n_mid)),
                fallback_policy: FallbackPolicy::CrossPoolEscalate,
                fallback_pool_name: Some("ExistingMidGrp".to_string()),
                ..ShareGroupRecord::default()
            }],
        };

        let (saved, warns) = merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
            &db,
            &bundle,
            &HashMap::new(),
            &HashSet::new(),
            Some(&HashSet::new()),
        )
        .unwrap();
        assert_eq!(saved, 1);
        assert!(
            warns.iter().any(|w| w.contains("循环依赖")),
            "hypothetical namespace must reject cyclic members with Chinese warning: {warns:?}"
        );
        assert!(
            warns.iter().any(|w| w.contains("兜底循环")),
            "hypothetical namespace must reject cyclic fallback with Chinese warning: {warns:?}"
        );

        let new_grp = db
            .list_multi_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.name == "NewFrontGrp")
            .expect("NewFrontGrp persisted with safe member");
        assert_eq!(new_grp.member_node_ids, vec!["n-safe-front".to_string()]);
        assert_eq!(new_grp.active_node_id, None);
        assert_eq!(new_grp.fallback_pool_id, None);

        // Unwritten legacy node MUST stay completely untouched.
        let n_old_after = db.get_node("n-old-legacy").unwrap().unwrap();
        assert_eq!(n_old_after.chain_dialer, None);
        assert_eq!(n_old_after.legacy_raw_dialer_proxy(), Some("NewFrontGrp"));

        // Final effective UnifiedRoutingGraph across the entire DB must contain 0 cycles!
        let final_nodes = db.list_nodes().unwrap();
        let final_groups = db.list_multi_groups().unwrap();
        let final_graph = UnifiedRoutingGraph::from_db_state(&final_nodes, &final_groups);
        assert_eq!(
            final_graph.node_chain.get("n-old-legacy"),
            Some(&ChainDialerTarget::Group {
                group_id: new_grp.id.clone(),
            }),
            "creating NewFrontGrp legitimately activates n_old -> NewFrontGrp"
        );
        for node in &final_nodes {
            if let Some(target) = final_graph.node_chain.get(&node.id) {
                assert!(
                    !final_graph.target_can_reach_node(target, &node.id),
                    "final effective graph must contain 0 cycles (node {})",
                    node.id
                );
            }
        }
    }

    #[test]
    fn e2e_mismatched_bare_sync_key_rejected_and_legacy_upstream_requires_global_uniqueness() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-check".to_string(),
            name: "CheckSub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "check.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        db.ensure_local_chain_clones_subscription().unwrap();

        let mut node_a = sample_node_with_dialer(
            "local-node-a",
            "Node-A",
            "198.51.100.201",
            "00000000-0000-4000-8000-000000000201",
        );
        node_a.sub_id = "sub-check".to_string();
        strip_raw_dialer_proxy_keys(&mut node_a.raw_config);

        let mut node_b = sample_node_with_dialer(
            "local-node-b",
            "Node-B",
            "203.0.113.202",
            "00000000-0000-4000-8000-000000000202",
        );
        node_b.sub_id = "sub-check".to_string();
        strip_raw_dialer_proxy_keys(&mut node_b.raw_config);

        db.upsert_node(&node_a).unwrap();
        db.upsert_node(&node_b).unwrap();

        let fp_a = node_dedup_fingerprint(&node_a);
        let fp_b = node_dedup_fingerprint(&node_b);
        assert_ne!(fp_a, fp_b);

        // --- Part A1: Tampered bare `sync_key` (node B claiming bare sync_key = FP_A) rejected at preflight ---
        let mut evil_b = node_b.clone();
        evil_b.id = "preview-evil-b".to_string();
        let evil_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: "Evil-B".to_string(),
            fingerprint: fp_b.clone(),
            sync_key: fp_a.clone(),
            is_local_clone: false,
            ..Default::default()
        };
        let preflight_tampered = preflight_imported_sync_identities(
            &db,
            None,
            &[(evil_b, Some(evil_meta))],
            &[],
            Some("sub-check"),
            Some(SubscriptionUpdateMode::MergeDedup),
        )
        .unwrap();
        assert!(preflight_tampered.ambiguous_sync_keys.contains(&fp_a));
        assert!(preflight_tampered.allowed_regular_pairs.is_empty());
        assert!(
            preflight_tampered
                .warnings
                .iter()
                .any(|w| w.contains("物理指纹不一致")),
            "mismatched bare sync_key must emit clear Chinese warning: {:?}",
            preflight_tampered.warnings
        );

        // --- Part A2: Implicit `meta = None` bare key colliding with explicit bare key in same batch ---
        let mut node_c1 = sample_node_with_dialer(
            "preview-c1",
            "Node-C1",
            "203.0.113.203",
            "00000000-0000-4000-8000-000000000203",
        );
        strip_raw_dialer_proxy_keys(&mut node_c1.raw_config);
        let fp_c = node_dedup_fingerprint(&node_c1);
        let mut node_c2 = node_c1.clone();
        node_c2.id = "preview-c2".to_string();
        let meta_c2 = ShareNodeMetaRecord {
            index: 1,
            exported_name: "Node-C2".to_string(),
            fingerprint: fp_c.clone(),
            sync_key: fp_c.clone(),
            is_local_clone: false,
            ..Default::default()
        };
        let preflight_implicit_dup = preflight_imported_sync_identities(
            &db,
            None,
            &[(node_c1, None), (node_c2, Some(meta_c2))],
            &[],
            Some("sub-check"),
            Some(SubscriptionUpdateMode::MergeDedup),
        )
        .unwrap();
        assert!(preflight_implicit_dup.ambiguous_sync_keys.contains(&fp_c));
        assert!(preflight_implicit_dup.allowed_regular_pairs.is_empty());

        // --- Part A3: Poisoned `sync_key_to_node_id` (FP_A -> local-node-b) cannot hijack legacy OR explicit group ---
        let mut poisoned_map = HashMap::new();
        poisoned_map.insert(fp_a.clone(), node_b.id.clone());
        let group_check_bundle = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![
                ShareGroupRecord {
                    name: "LegacyRealRowGrp".to_string(),
                    member_fingerprints: vec![fp_a.clone()],
                    active_node_fingerprint: Some(fp_a.clone()),
                    ..ShareGroupRecord::default()
                },
                ShareGroupRecord {
                    name: "ExplicitPoisonedGrp".to_string(),
                    member_fingerprints: vec![fp_a.clone()],
                    member_sync_keys: vec![fp_a.clone()],
                    active_node_fingerprint: Some(fp_a.clone()),
                    active_node_sync_key: Some(fp_a.clone()),
                    ..ShareGroupRecord::default()
                },
            ],
        };
        let (saved_g, g_warns) = merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
            &db,
            &group_check_bundle,
            &poisoned_map,
            &HashSet::new(),
            Some(&HashSet::new()),
        )
        .unwrap();
        assert_eq!(saved_g, 1, "poisoned explicit group must be skipped, legacy real-row group saved");
        assert!(
            g_warns.iter().any(|w| w.contains("物理指纹不一致")),
            "poisoned explicit sync_key mapping must emit Chinese warning: {g_warns:?}"
        );
        let legacy_grp = db
            .list_multi_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.name == "LegacyRealRowGrp")
            .unwrap();
        assert_eq!(
            legacy_grp.member_node_ids,
            vec!["local-node-a".to_string()],
            "legacy group branch must return the counted unique real row, never poisoned mapping"
        );
        assert_eq!(legacy_grp.active_node_id.as_deref(), Some("local-node-a"));

        // --- Part B: Legacy bare upstream in `node_meta` requires global `total_cnt == 1` ---
        let mut front_ord = sample_node_with_dialer(
            "local-front-ord",
            "Front-Shared",
            "198.51.100.204",
            "00000000-0000-4000-8000-000000000204",
        );
        front_ord.sub_id = "sub-check".to_string();
        strip_raw_dialer_proxy_keys(&mut front_ord.raw_config);

        let mut front_clone = sample_node_with_dialer(
            "local-front-clone",
            "Front-Shared [链式]",
            "198.51.100.204",
            "00000000-0000-4000-8000-000000000204",
        );
        front_clone.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        strip_raw_dialer_proxy_keys(&mut front_clone.raw_config);

        let mut landing_rx = sample_node_with_dialer(
            "local-landing-rx",
            "Landing-RX",
            "203.0.113.205",
            "00000000-0000-4000-8000-000000000205",
        );
        landing_rx.sub_id = "sub-check".to_string();
        strip_raw_dialer_proxy_keys(&mut landing_rx.raw_config);

        for n in [&front_ord, &front_clone, &landing_rx] {
            db.upsert_node(n).unwrap();
        }
        let fp_front = node_dedup_fingerprint(&front_ord);
        let fp_landing = node_dedup_fingerprint(&landing_rx);

        let mut landing_sk_map = HashMap::new();
        landing_sk_map.insert(fp_landing.clone(), landing_rx.id.clone());
        let legacy_upstream_meta = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![ShareNodeMetaRecord {
                index: 0,
                exported_name: "Landing-RX".to_string(),
                fingerprint: fp_landing.clone(),
                sync_key: fp_landing,
                is_local_clone: false,
                chain_dialer: Some(ShareChainDialerRef::Node {
                    target_sync_key: fp_front,
                    target_exported_name: "Front-Shared".to_string(),
                }),
                ..Default::default()
            }],
        };
        let (applied, upstream_warns) = apply_imported_node_meta_into_storage_with_ambiguity(
            &db,
            &legacy_upstream_meta,
            &landing_sk_map,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(
            applied, 0,
            "legacy bare upstream with total_cnt == 2 (ordinary + clone) must NOT silently pick ordinary row"
        );
        assert!(
            upstream_warns
                .iter()
                .any(|w| w.contains("旧裸指纹") && w.contains("多个同指纹候选")),
            "ambiguous legacy bare upstream must emit clear Chinese warning: {upstream_warns:?}"
        );
        assert_eq!(
            db.get_node("local-landing-rx").unwrap().unwrap().chain_dialer,
            None
        );
    }

    #[test]
    fn e2e_rejected_variant_row_preserved_on_replace_latest_and_group_refs_intact() {
        let db = Storage::open_in_memory().unwrap();
        for (sid, sname) in [("sub-target", "TargetSub"), ("sub-other", "OtherSub")] {
            db.upsert_subscription(&SubscriptionRecord {
                id: sid.to_string(),
                name: sname.to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: format!("{sid}.yaml"),
                ..Default::default()
            })
            .unwrap();
        }

        let mut reg_keep = sample_node_with_dialer(
            "orig-reg-keep",
            "JP-Keep",
            "198.51.100.210",
            "00000000-0000-4000-8000-000000000210",
        );
        reg_keep.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut reg_keep.raw_config);

        let mut var_in_target = sample_node_with_dialer(
            "orig-var-target",
            "TW-Var-Target",
            "203.0.113.211",
            "00000000-0000-4000-8000-000000000211",
        );
        var_in_target.sub_id = "sub-target".to_string();
        var_in_target.preaccel_override = Some(false);
        strip_raw_dialer_proxy_keys(&mut var_in_target.raw_config);

        let mut var_in_other = sample_node_with_dialer(
            "orig-var-other",
            "TW-Var-Other",
            "203.0.113.211",
            "00000000-0000-4000-8000-000000000211",
        );
        var_in_other.sub_id = "sub-other".to_string();
        strip_raw_dialer_proxy_keys(&mut var_in_other.raw_config);

        let mut stale_node = sample_node_with_dialer(
            "orig-stale-drop",
            "SG-Stale",
            "203.0.113.212",
            "00000000-0000-4000-8000-000000000212",
        );
        stale_node.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut stale_node.raw_config);

        for n in [&reg_keep, &var_in_target, &var_in_other, &stale_node] {
            db.upsert_node(n).unwrap();
        }

        let fp_var = node_dedup_fingerprint(&var_in_target);
        let sk_var_target = format!("{fp_var}#var-{}", short_sha256_hex(&var_in_target.id, 12));
        upsert_share_clone_identity(
            &db,
            &sk_var_target,
            &var_in_target.id,
            LOGICAL_ROLE_REGULAR_VARIANT,
        )
        .unwrap();
        let identities_before = load_share_clone_identity_records(&db).unwrap();

        db.upsert_multi_group(&MultiGroup {
            id: "grp-local-var".to_string(),
            name: "LocalVarGroup".to_string(),
            member_node_ids: vec![var_in_target.id.clone()],
            active_node_id: Some(var_in_target.id.clone()),
            ..MultiGroup::default()
        })
        .unwrap();

        // --- Part A: Duplicate `sk_var_target` rejects updating the variant, yet MUST preserve
        //     `orig-var-target` (and its local group/sidecar bindings) during `ReplaceLatest`
        //     while still allowing genuinely stale `orig-stale-drop` to be cleaned up. ---
        let mut incoming_reg_keep = reg_keep.clone();
        incoming_reg_keep.id = "preview-reg-keep".to_string();
        incoming_reg_keep.name = "JP-Keep-Updated".to_string();
        let reg_keep_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: incoming_reg_keep.name.clone(),
            fingerprint: node_dedup_fingerprint(&incoming_reg_keep),
            sync_key: node_dedup_fingerprint(&incoming_reg_keep),
            is_local_clone: false,
            ..Default::default()
        };

        let mut dup_var_1 = var_in_target.clone();
        dup_var_1.id = "preview-dup-1".to_string();
        dup_var_1.name = "TW-Var-Poison-1".to_string();
        let dup_meta_1 = ShareNodeMetaRecord {
            index: 1,
            exported_name: dup_var_1.name.clone(),
            fingerprint: fp_var.clone(),
            sync_key: sk_var_target.clone(),
            is_local_clone: false,
            preaccel_override: Some(true),
            ..Default::default()
        };

        let mut dup_var_2 = var_in_target.clone();
        dup_var_2.id = "preview-dup-2".to_string();
        dup_var_2.name = "TW-Var-Poison-2".to_string();
        let dup_meta_2 = ShareNodeMetaRecord {
            index: 2,
            exported_name: dup_var_2.name.clone(),
            fingerprint: fp_var.clone(),
            sync_key: sk_var_target.clone(),
            is_local_clone: false,
            preaccel_override: Some(true),
            ..Default::default()
        };

        let meta_bundle = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![reg_keep_meta.clone(), dup_meta_1.clone(), dup_meta_2.clone()],
        };
        let reg_pairs = vec![(incoming_reg_keep.clone(), Some(reg_keep_meta))];
        let cln_pairs = vec![(dup_var_1, dup_meta_1), (dup_var_2, dup_meta_2)];

        db.run_atomic_import_transaction(|| -> CatResult<()> {
            let preflight = preflight_imported_sync_identities(
                &db,
                Some(&meta_bundle),
                &reg_pairs,
                &cln_pairs,
                Some("sub-target"),
                Some(SubscriptionUpdateMode::ReplaceLatest),
            )?;
            assert!(preflight.ambiguous_sync_keys.contains(&sk_var_target));
            assert!(
                preflight.allowed_clone_pairs.is_empty(),
                "rejected duplicate variant must be forbidden to update"
            );
            assert!(
                !preflight.skip_regular_subscription_write,
                "uniquely resolved rejected variant in target_sub should be preserved without blocking stale cleanup"
            );
            assert!(
                preflight
                    .preserved_target_sub_node_ids
                    .contains("orig-var-target"),
                "rejected variant's surviving original row in target_sub MUST be preserved"
            );
            assert!(
                preflight
                    .protected_readonly_target_sub_node_ids
                    .contains("orig-var-target"),
                "rejected variant's surviving original row in target_sub MUST be protected_readonly"
            );

            let reg_nodes: Vec<ProxyNode> = preflight
                .allowed_regular_pairs
                .iter()
                .map(|(n, _)| n.clone())
                .collect();
            db.update_subscription_nodes_with_mode_preserving(
                "sub-target",
                &reg_nodes,
                SubscriptionUpdateMode::ReplaceLatest,
                &preflight.preserved_target_sub_node_ids,
            )?;
            let cln_res = persist_imported_local_clones_with_ambiguity(
                &db,
                &preflight.allowed_clone_pairs,
                &preflight.ambiguous_sync_keys,
            )?;
            assert_eq!(cln_res.persisted_count, 0);
            Ok(())
        })
        .unwrap();

        // Stale row removed, regular row updated, rejected variant row untouched & group refs intact!
        assert!(
            db.get_node("orig-stale-drop").unwrap().is_none(),
            "genuinely stale unreferenced row must still be cleaned up under ReplaceLatest"
        );
        let reg_after = db.get_node("orig-reg-keep").unwrap().unwrap();
        assert_eq!(reg_after.name, "JP-Keep-Updated");

        let var_after = db.get_node("orig-var-target").unwrap().unwrap();
        assert_eq!(var_after.sub_id, "sub-target");
        assert_eq!(
            var_after.name, "TW-Var-Target",
            "rejected variant row must NOT be overwritten"
        );
        assert_eq!(var_after.preaccel_override, Some(false));

        let grp_after = db.get_multi_group("grp-local-var").unwrap().unwrap();
        assert_eq!(grp_after.member_node_ids, vec!["orig-var-target".to_string()]);
        assert_eq!(grp_after.active_node_id.as_deref(), Some("orig-var-target"));
        assert_eq!(
            load_share_clone_identity_records(&db).unwrap(),
            identities_before,
            "sidecar mapping for rejected variant must stay intact"
        );

        // --- Part B: Unresolvable rejected logical regular variant aborts entire `ReplaceLatest` ---
        let mut unresolvable_var = var_in_target.clone();
        unresolvable_var.id = "preview-unresolvable".to_string();
        let unresolvable_meta = ShareNodeMetaRecord {
            index: 1,
            exported_name: "Unresolvable-Var".to_string(),
            fingerprint: "tampered-fp-mismatch".to_string(),
            sync_key: "tampered-fp-mismatch#var-deadbeef1234".to_string(),
            is_local_clone: false,
            ..Default::default()
        };
        let preflight_abort = preflight_imported_sync_identities(
            &db,
            None,
            &[(incoming_reg_keep, None)],
            &[(unresolvable_var, unresolvable_meta)],
            Some("sub-target"),
            Some(SubscriptionUpdateMode::ReplaceLatest),
        )
        .unwrap();
        assert!(
            preflight_abort.skip_regular_subscription_write,
            "unresolvable rejected logical regular variant must atomically reject ReplaceLatest"
        );
        assert!(preflight_abort.allowed_regular_pairs.is_empty());
    }

    #[test]
    fn e2e_name_uniqueness_change_introducing_external_cycle_rolls_back_atomically() {
        // --- Part A: Deleting a same-named sibling outside `sub-keep` turns an unwritten legacy
        //     node's `raw_config["dialer-proxy"]` from ambiguous into unique, closing a cycle
        //     outside the written set -> baseline vs final cycle diff MUST roll back atomically! ---
        let db = Storage::open_in_memory().unwrap();
        for (sid, sname) in [
            ("sub-keep", "KeepSub"),
            ("sub-legacy", "LegacySub"),
            ("sub-replace", "ReplaceSub"),
        ] {
            db.upsert_subscription(&SubscriptionRecord {
                id: sid.to_string(),
                name: sname.to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: format!("{sid}.yaml"),
                ..Default::default()
            })
            .unwrap();
        }

        let mut n_front_1 = sample_node_with_dialer(
            "n-front-1",
            "SharedFront",
            "198.51.100.220",
            "00000000-0000-4000-8000-000000000220",
        );
        n_front_1.sub_id = "sub-keep".to_string();
        strip_raw_dialer_proxy_keys(&mut n_front_1.raw_config);
        n_front_1.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "n-legacy-old".to_string(),
        });

        let mut n_legacy_old = sample_node_with_dialer(
            "n-legacy-old",
            "OldLegacy",
            "203.0.113.221",
            "00000000-0000-4000-8000-000000000221",
        );
        // Place `n_legacy_old` in its own subscription so neither `"SharedFront"` sibling sits in
        // the same subscription; cross-subscription name lookup is genuinely ambiguous (2 hits)
        // before import and becomes unique only once `n-front-dup` is removed from `sub-replace`.
        n_legacy_old.sub_id = "sub-legacy".to_string();
        strip_raw_dialer_proxy_keys(&mut n_legacy_old.raw_config);
        n_legacy_old.raw_config["dialer-proxy"] = serde_json::json!("SharedFront");

        // Same-named sibling in `sub-replace` keeps `"SharedFront"` ambiguous before import.
        let mut n_front_dup = sample_node_with_dialer(
            "n-front-dup",
            "SharedFront",
            "198.51.100.222",
            "00000000-0000-4000-8000-000000000222",
        );
        n_front_dup.sub_id = "sub-replace".to_string();
        strip_raw_dialer_proxy_keys(&mut n_front_dup.raw_config);

        for n in [&n_front_1, &n_legacy_old, &n_front_dup] {
            db.upsert_node(n).unwrap();
        }

        assert!(
            snapshot_effective_cycle_vertices(&db).unwrap().is_empty(),
            "before import, ambiguous SharedFront name keeps graph cycle-free"
        );

        let mut n_unrelated = sample_node_with_dialer(
            "n-unrelated-new",
            "Fresh-US",
            "203.0.113.223",
            "00000000-0000-4000-8000-000000000223",
        );
        strip_raw_dialer_proxy_keys(&mut n_unrelated.raw_config);

        let tx_res = db.run_atomic_import_transaction(|| -> CatResult<()> {
            let initial_cycles = snapshot_effective_cycle_vertices(&db)?;
            let upd = db.update_subscription_nodes_with_mode(
                "sub-replace",
                std::slice::from_ref(&n_unrelated),
                SubscriptionUpdateMode::ReplaceLatest,
            )?;
            let written_ids: HashSet<String> = upd.written_local_ids.into_iter().collect();
            let _ = backfill_and_audit_imported_chain_cycles(&db, &written_ids)?;

            let final_cycles = snapshot_effective_cycle_vertices(&db)?;
            assert!(
                final_cycles.contains("node:n-front-1")
                    && final_cycles.contains("node:n-legacy-old"),
                "removing sibling must expose newly closed external cycle: {final_cycles:?}"
            );
            if final_cycles.difference(&initial_cycles).next().is_some() {
                return Err(CatError::Validation(
                    "检测到本次导入引发路由名称解析变化并新增循环依赖，已自动回滚本次导入以保护既有路由拓扑"
                        .into(),
                ));
            }
            Ok(())
        });

        assert!(
            matches!(tx_res, Err(CatError::Validation(ref msg)) if msg.contains("新增循环依赖")),
            "transaction must fail and roll back when external cycle is introduced: {tx_res:?}"
        );
        // Verify complete SAVEPOINT rollback: sibling preserved, new node absent, unwritten nodes untouched.
        assert!(
            db.get_node("n-front-dup").unwrap().is_some(),
            "rolled-back sibling must remain intact"
        );
        assert!(
            db.get_node("n-unrelated-new").unwrap().is_none(),
            "rolled-back new node must not be committed"
        );
        let legacy_after = db.get_node("n-legacy-old").unwrap().unwrap();
        assert_eq!(legacy_after.chain_dialer, None);
        assert_eq!(legacy_after.legacy_raw_dialer_proxy(), Some("SharedFront"));
        assert!(snapshot_effective_cycle_vertices(&db).unwrap().is_empty());

        // --- Part B: Unrelated pre-existing historical cycle must NOT block normal clean imports ---
        let db_hist = Storage::open_in_memory().unwrap();
        for (sid, sname) in [("sub-hist", "HistSub"), ("sub-clean", "CleanSub")] {
            db_hist
                .upsert_subscription(&SubscriptionRecord {
                    id: sid.to_string(),
                    name: sname.to_string(),
                    kind: SubscriptionKind::File,
                    url_or_cmd: format!("{sid}.yaml"),
                    ..Default::default()
                })
                .unwrap();
        }
        let mut hist_a = sample_node_with_dialer(
            "hist-a",
            "Hist-A",
            "198.51.100.224",
            "00000000-0000-4000-8000-000000000224",
        );
        hist_a.sub_id = "sub-hist".to_string();
        strip_raw_dialer_proxy_keys(&mut hist_a.raw_config);
        hist_a.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "hist-b".to_string(),
        });
        let mut hist_b = sample_node_with_dialer(
            "hist-b",
            "Hist-B",
            "198.51.100.225",
            "00000000-0000-4000-8000-000000000225",
        );
        hist_b.sub_id = "sub-hist".to_string();
        strip_raw_dialer_proxy_keys(&mut hist_b.raw_config);
        hist_b.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "hist-a".to_string(),
        });
        db_hist.upsert_node(&hist_a).unwrap();
        db_hist.upsert_node(&hist_b).unwrap();

        let mut clean_new = sample_node_with_dialer(
            "clean-new",
            "Clean-JP",
            "203.0.113.226",
            "00000000-0000-4000-8000-000000000226",
        );
        strip_raw_dialer_proxy_keys(&mut clean_new.raw_config);

        db_hist
            .run_atomic_import_transaction(|| -> CatResult<()> {
                let initial_cycles = snapshot_effective_cycle_vertices(&db_hist)?;
                assert_eq!(
                    initial_cycles,
                    HashSet::from(["node:hist-a".to_string(), "node:hist-b".to_string()])
                );
                db_hist.update_subscription_nodes_with_mode(
                    "sub-clean",
                    std::slice::from_ref(&clean_new),
                    SubscriptionUpdateMode::MergeDedup,
                )?;
                let final_cycles = snapshot_effective_cycle_vertices(&db_hist)?;
                assert!(
                    final_cycles.difference(&initial_cycles).next().is_none(),
                    "pre-existing unrelated historical cycle must not produce any diff"
                );
                Ok(())
            })
            .unwrap();
        assert!(db_hist.get_node("clean-new").unwrap().is_some());
    }

    #[test]
    fn e2e_historical_bare_sidecar_never_overrides_global_uniqueness_on_bare_refs() {
        let db = Storage::open_in_memory().unwrap();
        for (sid, sname) in [("sub-a", "SubA"), ("sub-b", "SubB")] {
            db.upsert_subscription(&SubscriptionRecord {
                id: sid.to_string(),
                name: sname.to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: format!("{sid}.yaml"),
                ..Default::default()
            })
            .unwrap();
        }

        let mut node_a = sample_node_with_dialer(
            "node-a",
            "Dup-Node-A",
            "198.51.100.230",
            "00000000-0000-4000-8000-000000000230",
        );
        node_a.sub_id = "sub-a".to_string();
        strip_raw_dialer_proxy_keys(&mut node_a.raw_config);

        let mut node_b = sample_node_with_dialer(
            "node-b",
            "Dup-Node-B",
            "198.51.100.230",
            "00000000-0000-4000-8000-000000000230",
        );
        node_b.sub_id = "sub-b".to_string();
        strip_raw_dialer_proxy_keys(&mut node_b.raw_config);

        let mut landing = sample_node_with_dialer(
            "node-landing",
            "Landing-Node",
            "203.0.113.231",
            "00000000-0000-4000-8000-000000000231",
        );
        landing.sub_id = "sub-a".to_string();
        strip_raw_dialer_proxy_keys(&mut landing.raw_config);

        for n in [&node_a, &node_b, &landing] {
            db.upsert_node(n).unwrap();
        }

        let fp_dup = node_dedup_fingerprint(&node_a);
        assert_eq!(fp_dup, node_dedup_fingerprint(&node_b));
        let fp_landing = node_dedup_fingerprint(&landing);

        // 1. `upsert_share_clone_identity` MUST refuse writing bare keys (neither creates table nor writes rows).
        upsert_share_clone_identity(&db, &fp_dup, "node-a", LOGICAL_ROLE_CLONE).unwrap();
        assert!(
            !share_clone_identities_table_exists(&db).unwrap(),
            "upsert_share_clone_identity must reject bare keys without touching DB"
        );

        // 2. Manually seed a legacy/corrupted bare sidecar row `FP_DUP -> node-a` via raw SQL.
        ensure_share_clone_identities_table(&db).unwrap();
        db.connection()
            .execute(
                "INSERT INTO share_clone_identities (sync_key, node_id, logical_role) VALUES (?1, ?2, ?3)",
                rusqlite::params![&fp_dup, "node-a", LOGICAL_ROLE_CLONE],
            )
            .unwrap();
        assert_eq!(
            load_share_clone_identity_records(&db)
                .unwrap()
                .get(&fp_dup)
                .map(|r| r.node_id.as_str()),
            Some("node-a")
        );

        // 3. Bare group reference without current-batch authoritative source MUST reject as ambiguous
        //    instead of consulting the historical bare sidecar row!
        let bare_group_bundle = ShareGroupsBundle {
            schema: SHARE_GROUPS_SCHEMA.to_string(),
            active_group_name: None,
            route_mode: None,
            groups: vec![ShareGroupRecord {
                name: "BareGroup".to_string(),
                member_fingerprints: vec![fp_dup.clone()],
                member_sync_keys: vec![fp_dup.clone()],
                active_node_fingerprint: Some(fp_dup.clone()),
                active_node_sync_key: Some(fp_dup.clone()),
                ..ShareGroupRecord::default()
            }],
        };
        let (saved_groups, group_warns) =
            merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
                &db,
                &bare_group_bundle,
                &HashMap::new(),
                &HashSet::new(),
                Some(&HashSet::new()),
            )
            .unwrap();
        assert_eq!(
            saved_groups, 0,
            "bare group reference must NOT bind via historical bare sidecar when 2 same-fp nodes exist"
        );
        assert!(
            group_warns
                .iter()
                .any(|w| w.contains("同指纹候选") && w.contains("歧义")),
            "bare group ambiguity must emit clear Chinese warning: {group_warns:?}"
        );

        // 4. Bare upstream reference in `node_meta` without current-batch source MUST also reject
        //    as ambiguous instead of borrowing the historical bare sidecar row!
        let mut landing_map = HashMap::new();
        landing_map.insert(fp_landing.clone(), landing.id.clone());
        let bare_meta = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![ShareNodeMetaRecord {
                index: 0,
                exported_name: "Landing-Node".to_string(),
                fingerprint: fp_landing.clone(),
                sync_key: fp_landing,
                is_local_clone: false,
                chain_dialer: Some(ShareChainDialerRef::Node {
                    target_sync_key: fp_dup.clone(),
                    target_exported_name: "Dup-Node-A".to_string(),
                }),
                ..Default::default()
            }],
        };
        let (applied_meta, meta_warns) = apply_imported_node_meta_into_storage_with_ambiguity(
            &db,
            &bare_meta,
            &landing_map,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(applied_meta, 0);
        assert!(
            meta_warns
                .iter()
                .any(|w| w.contains("旧裸指纹") && w.contains("多个同指纹候选")),
            "bare upstream ambiguity must emit clear Chinese warning: {meta_warns:?}"
        );
        assert_eq!(db.get_node("node-landing").unwrap().unwrap().chain_dialer, None);

        // 5. `resolve_imported_sync_key_map_with_ambiguity` self-verifies real DB fingerprints and
        //    never lets malformed `#id-` regular entries pollute bare keys when target sub has dup fps.
        let mut dup_in_sub_a = node_a.clone();
        dup_in_sub_a.id = "node-a-dup2".to_string();
        dup_in_sub_a.name = "Dup-Node-A2".to_string();
        db.upsert_node(&dup_in_sub_a).unwrap();

        let mut poisoned_clone_map = HashMap::new();
        let bad_fp_sk = format!("{fp_dup}#id-111122223333");
        let missing_node_sk = format!("{fp_dup}#id-444455556666");
        poisoned_clone_map.insert(bad_fp_sk.clone(), landing.id.clone());
        poisoned_clone_map.insert(missing_node_sk.clone(), "nonexistent-node-id".to_string());

        let malformed_regular_sk = format!("{fp_dup}#id-777788889999");
        let malformed_regular_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: "Dup-Node-A".to_string(),
            fingerprint: fp_dup.clone(),
            sync_key: malformed_regular_sk.clone(),
            is_local_clone: false,
            ..Default::default()
        };
        let mut written_ids = HashMap::new();
        written_ids.insert(node_a.id.clone(), node_a.id.clone());
        let mut ambig = HashSet::new();
        let (resolved_map, _) = resolve_imported_sync_key_map_with_ambiguity(
            &db,
            &[(node_a.clone(), Some(malformed_regular_meta))],
            &written_ids,
            Some("sub-a"),
            &poisoned_clone_map,
            &mut ambig,
        )
        .unwrap();
        assert!(!resolved_map.contains_key(&bad_fp_sk));
        assert!(!resolved_map.contains_key(&missing_node_sk));
        assert_eq!(
            resolved_map.get(&malformed_regular_sk).map(String::as_str),
            Some("node-a")
        );
        assert!(
            !resolved_map.contains_key(&fp_dup),
            "malformed disambiguated regular item must NEVER pollute bare fp when scoped_fp_counts > 1"
        );
    }

    #[test]
    fn e2e_legacy_raw_dialer_proxy_export_closure_and_portable_meta_equivalent_to_structured() {
        let src_db = Storage::open_in_memory().unwrap();
        src_db
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-src".to_string(),
                name: "SrcSub".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "src.yaml".to_string(),
                ..Default::default()
            })
            .unwrap();

        let mut hk_front = sample_node_with_dialer(
            "src-hk-front",
            "HK-Front",
            "198.51.100.240",
            "00000000-0000-4000-8000-000000000240",
        );
        hk_front.sub_id = "sub-src".to_string();
        strip_raw_dialer_proxy_keys(&mut hk_front.raw_config);

        // Legacy unmigrated node: `chain_dialer == None`, only `raw_config["dialer-proxy"] = "HK-Front"`.
        let mut tw_legacy = sample_node_with_dialer(
            "src-tw-legacy",
            "TW-Legacy-Landing",
            "203.0.113.241",
            "00000000-0000-4000-8000-000000000241",
        );
        tw_legacy.sub_id = "sub-src".to_string();
        tw_legacy.chain_dialer = None;
        strip_raw_dialer_proxy_keys(&mut tw_legacy.raw_config);
        tw_legacy.raw_config["dialer-proxy"] = serde_json::json!("HK-Front");

        // Structured reference node with identical upstream to verify 100% portable metadata equivalence.
        let mut tw_structured = sample_node_with_dialer(
            "src-tw-structured",
            "TW-Structured-Landing",
            "203.0.113.242",
            "00000000-0000-4000-8000-000000000242",
        );
        tw_structured.sub_id = "sub-src".to_string();
        strip_raw_dialer_proxy_keys(&mut tw_structured.raw_config);
        tw_structured.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: hk_front.id.clone(),
        });

        // Broken unmigrated legacy node pointing to a missing private relay name.
        let mut tw_broken_legacy = sample_node_with_dialer(
            "src-tw-broken",
            "TW-Broken-Legacy",
            "203.0.113.243",
            "00000000-0000-4000-8000-000000000243",
        );
        tw_broken_legacy.sub_id = "sub-src".to_string();
        tw_broken_legacy.chain_dialer = None;
        strip_raw_dialer_proxy_keys(&mut tw_broken_legacy.raw_config);
        tw_broken_legacy.raw_config["dialer-proxy"] = serde_json::json!("Private-Ghost-Relay");

        for n in [&hk_front, &tw_legacy, &tw_structured, &tw_broken_legacy] {
            src_db.upsert_node(n).unwrap();
        }
        let all_src_nodes = src_db.list_nodes().unwrap();
        let all_src_groups = src_db.list_multi_groups().unwrap();

        // 1. Seed ONLY `tw_legacy`; closure MUST pull in `hk_front` automatically.
        let (closed_legacy_nodes, closed_legacy_groups) = expand_share_export_closure(
            std::slice::from_ref(&tw_legacy),
            &all_src_nodes,
            &all_src_groups,
            false,
        );
        assert_eq!(closed_legacy_nodes.len(), 2);
        assert!(closed_legacy_nodes.iter().any(|n| n.id == "src-hk-front"));
        assert!(closed_legacy_groups.is_empty());

        let (legacy_meta_opt, _, legacy_warns) =
            build_share_node_meta_bundle_with_storage_and_warnings(
                &src_db,
                &closed_legacy_nodes,
                &closed_legacy_groups,
            )
            .unwrap();
        assert!(
            legacy_warns.is_empty(),
            "valid legacy dialer-proxy export must emit 0 warnings: {legacy_warns:?}"
        );
        let legacy_meta = legacy_meta_opt.expect("node_meta.json emitted for legacy chain");

        // Compare against structured chain export to prove portable `ShareChainDialerRef` equivalence.
        let (closed_struct_nodes, closed_struct_groups) = expand_share_export_closure(
            std::slice::from_ref(&tw_structured),
            &all_src_nodes,
            &all_src_groups,
            false,
        );
        let (struct_meta_opt, _, struct_warns) =
            build_share_node_meta_bundle_with_storage_and_warnings(
                &src_db,
                &closed_struct_nodes,
                &closed_struct_groups,
            )
            .unwrap();
        assert!(struct_warns.is_empty());
        let struct_meta = struct_meta_opt.expect("node_meta.json emitted for structured chain");

        let legacy_entry = legacy_meta
            .entries
            .iter()
            .find(|e| e.exported_name == "TW-Legacy-Landing")
            .unwrap();
        let struct_entry = struct_meta
            .entries
            .iter()
            .find(|e| e.exported_name == "TW-Structured-Landing")
            .unwrap();
        assert_eq!(
            legacy_entry.chain_dialer, struct_entry.chain_dialer,
            "legacy raw dialer-proxy must produce identical portable ShareChainDialerRef as structured chain_dialer"
        );
        assert_eq!(
            legacy_entry.chain_dialer,
            Some(ShareChainDialerRef::Node {
                target_sync_key: node_dedup_fingerprint(&hk_front),
                target_exported_name: "HK-Front".to_string(),
            })
        );

        // 2. Export ZIP and verify `nodes.yaml` strictly strips `dialer-proxy` / `dialer_proxy`.
        let (zip_bytes, _) = export_share_bundle_zip_bytes_full(
            &ShareBundleExportRequest {
                name: "Legacy-Chain-Export".to_string(),
                description: None,
                nodes: closed_legacy_nodes,
                relays: Vec::new(),
            },
            None,
            Some(&legacy_meta),
            None,
        )
        .unwrap();
        {
            let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
            let mut yaml_entry = archive.by_name("nodes.yaml").unwrap();
            let mut yaml_text = String::new();
            yaml_entry.read_to_string(&mut yaml_text).unwrap();
            assert!(!yaml_text.contains("dialer-proxy"));
            assert!(!yaml_text.contains("dialer_proxy"));
        }

        // 3. Import into a fresh receiver DB -> must 100% restore structured `chain_dialer`!
        let dst_db = Storage::open_in_memory().unwrap();
        dst_db
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-dst".to_string(),
                name: "DstSub".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "dst.yaml".to_string(),
                ..Default::default()
            })
            .unwrap();
        let preview = preview_share_bundle_zip_bytes(&zip_bytes).unwrap();
        let (reg_pairs, cln_pairs) = partition_imported_nodes_with_meta(&preview, None);
        assert_eq!(reg_pairs.len(), 2);
        assert!(cln_pairs.is_empty());

        let preflight = preflight_imported_sync_identities(
            &dst_db,
            preview.node_meta.as_ref(),
            &reg_pairs,
            &cln_pairs,
            Some("sub-dst"),
            Some(SubscriptionUpdateMode::MergeDedup),
        )
        .unwrap();
        let mut ambig = preflight.ambiguous_sync_keys;
        let reg_nodes: Vec<ProxyNode> = preflight
            .allowed_regular_pairs
            .iter()
            .map(|(n, _)| n.clone())
            .collect();
        let upd = dst_db
            .update_subscription_nodes_with_mode(
                "sub-dst",
                &reg_nodes,
                SubscriptionUpdateMode::MergeDedup,
            )
            .unwrap();
        let (sk_map, _) = resolve_imported_sync_key_map_with_ambiguity(
            &dst_db,
            &preflight.allowed_regular_pairs,
            &upd.written_node_ids_by_incoming_id,
            Some("sub-dst"),
            &HashMap::new(),
            &mut ambig,
        )
        .unwrap();
        let (applied, apply_warns) = apply_imported_node_meta_into_storage_with_ambiguity(
            &dst_db,
            preview.node_meta.as_ref().unwrap(),
            &sk_map,
            &ambig,
        )
        .unwrap();
        assert_eq!(applied, 1);
        assert!(apply_warns.is_empty(), "clean import warns: {apply_warns:?}");

        let dst_nodes = dst_db.list_nodes().unwrap();
        let dst_hk = dst_nodes.iter().find(|n| n.name == "HK-Front").unwrap();
        let dst_tw = dst_nodes
            .iter()
            .find(|n| n.name == "TW-Legacy-Landing")
            .unwrap();
        assert_eq!(
            dst_tw.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: dst_hk.id.clone(),
            }),
            "imported legacy chain must be 100% restored as structured chain_dialer"
        );
        assert_eq!(dst_tw.legacy_raw_dialer_proxy(), None);

        // 4. Unresolvable legacy `dialer-proxy` must emit clear sanitized warning (no raw private name leak).
        let (_, _, broken_warns) = build_share_node_meta_bundle_with_storage_and_warnings(
            &src_db,
            std::slice::from_ref(&tw_broken_legacy),
            &[],
        )
        .unwrap();
        assert!(
            broken_warns
                .iter()
                .any(|w| w.contains("未迁移的旧式 dialer-proxy") && w.contains("未找到")),
            "unresolved legacy dialer-proxy must emit explicit Chinese warning: {broken_warns:?}"
        );
        assert!(
            broken_warns
                .iter()
                .all(|w| !w.contains("Private-Ghost-Relay")),
            "export warning must NOT leak private raw dialer-proxy target name: {broken_warns:?}"
        );
    }

    #[test]
    fn e2e_rejected_variant_own_chain_dialer_untouched_when_replace_latest_removes_upstream() {
        let db = Storage::open_in_memory().unwrap();
        for (sid, sname) in [("sub-target", "TargetSub"), ("sub-other", "OtherSub")] {
            db.upsert_subscription(&SubscriptionRecord {
                id: sid.to_string(),
                name: sname.to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: format!("{sid}.yaml"),
                ..Default::default()
            })
            .unwrap();
        }

        let mut reg_keep = sample_node_with_dialer(
            "orig-reg-keep",
            "JP-Keep",
            "198.51.100.244",
            "00000000-0000-4000-8000-000000000244",
        );
        reg_keep.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut reg_keep.raw_config);

        // Upstream relay inside `sub-target` that will be removed by `ReplaceLatest`.
        let mut upstream_drop = sample_node_with_dialer(
            "orig-upstream-drop",
            "SG-Upstream-Drop",
            "198.51.100.245",
            "00000000-0000-4000-8000-000000000245",
        );
        upstream_drop.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut upstream_drop.raw_config);

        // Surviving multi-variant ordinary node inside `sub-target` whose own `chain_dialer`
        // points to `orig-upstream-drop`.
        let mut var_in_target = sample_node_with_dialer(
            "orig-var-target",
            "TW-Var-Target",
            "203.0.113.246",
            "00000000-0000-4000-8000-000000000246",
        );
        var_in_target.sub_id = "sub-target".to_string();
        var_in_target.preaccel_override = Some(false);
        strip_raw_dialer_proxy_keys(&mut var_in_target.raw_config);
        var_in_target.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: upstream_drop.id.clone(),
        });

        // Same-fingerprint sibling in another subscription makes `orig-var-target` a `#var-` row.
        let mut var_in_other = sample_node_with_dialer(
            "orig-var-other",
            "TW-Var-Other",
            "203.0.113.246",
            "00000000-0000-4000-8000-000000000246",
        );
        var_in_other.sub_id = "sub-other".to_string();
        strip_raw_dialer_proxy_keys(&mut var_in_other.raw_config);

        for n in [&reg_keep, &upstream_drop, &var_in_target, &var_in_other] {
            db.upsert_node(n).unwrap();
        }

        let fp_var = node_dedup_fingerprint(&var_in_target);
        let sk_var_target = format!("{fp_var}#var-{}", short_sha256_hex(&var_in_target.id, 12));
        upsert_share_clone_identity(
            &db,
            &sk_var_target,
            &var_in_target.id,
            LOGICAL_ROLE_REGULAR_VARIANT,
        )
        .unwrap();
        let identities_before = load_share_clone_identity_records(&db).unwrap();

        db.upsert_multi_group_with_backfill_scope(
            &MultiGroup {
                id: "grp-local-var-readonly".to_string(),
                name: "LocalVarReadonlyGroup".to_string(),
                member_node_ids: vec![var_in_target.id.clone()],
                active_node_id: Some(var_in_target.id.clone()),
                ..MultiGroup::default()
            },
            Some(&HashSet::new()),
        )
        .unwrap();

        // Pin sentinel `updated_at` after all setup so any SQL UPDATE on `orig-var-target` during
        // the import transaction is guaranteed to be caught.
        const SENTINEL_UPDATED_AT: &str = "2020-01-01T00:00:00.000Z";
        db.connection()
            .execute(
                "UPDATE nodes SET updated_at = ?1 WHERE id = ?2",
                rusqlite::params![SENTINEL_UPDATED_AT, "orig-var-target"],
            )
            .unwrap();

        let (raw_json_before, chain_target_before, updated_at_before): (
            String,
            Option<String>,
            String,
        ) = db
            .connection()
            .query_row(
                "SELECT raw_json, chain_dialer_target, updated_at FROM nodes WHERE id = ?1",
                rusqlite::params!["orig-var-target"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(updated_at_before, SENTINEL_UPDATED_AT);
        assert_eq!(chain_target_before.as_deref(), Some("node:orig-upstream-drop"));
        let var_before = db.get_node("orig-var-target").unwrap().unwrap();

        // Incoming ReplaceLatest batch keeps `JP-Keep`, drops `orig-upstream-drop`, and submits
        // duplicate conflicting entries for `sk_var_target` so `orig-var-target` is REJECTED.
        let mut incoming_reg_keep = reg_keep.clone();
        incoming_reg_keep.id = "preview-reg-keep".to_string();
        incoming_reg_keep.name = "JP-Keep-Updated".to_string();
        let reg_keep_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: incoming_reg_keep.name.clone(),
            fingerprint: node_dedup_fingerprint(&incoming_reg_keep),
            sync_key: node_dedup_fingerprint(&incoming_reg_keep),
            is_local_clone: false,
            ..Default::default()
        };

        let mut dup_var_1 = var_in_target.clone();
        dup_var_1.id = "preview-dup-1".to_string();
        dup_var_1.name = "TW-Var-Poison-1".to_string();
        dup_var_1.chain_dialer = None;
        let dup_meta_1 = ShareNodeMetaRecord {
            index: 1,
            exported_name: dup_var_1.name.clone(),
            fingerprint: fp_var.clone(),
            sync_key: sk_var_target.clone(),
            is_local_clone: false,
            preaccel_override: Some(true),
            ..Default::default()
        };

        let mut dup_var_2 = var_in_target.clone();
        dup_var_2.id = "preview-dup-2".to_string();
        dup_var_2.name = "TW-Var-Poison-2".to_string();
        dup_var_2.chain_dialer = None;
        let dup_meta_2 = ShareNodeMetaRecord {
            index: 2,
            exported_name: dup_var_2.name.clone(),
            fingerprint: fp_var,
            sync_key: sk_var_target.clone(),
            is_local_clone: false,
            preaccel_override: Some(true),
            ..Default::default()
        };

        let meta_bundle = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![reg_keep_meta.clone(), dup_meta_1.clone(), dup_meta_2.clone()],
        };
        let reg_pairs = vec![(incoming_reg_keep, Some(reg_keep_meta))];
        let cln_pairs = vec![(dup_var_1, dup_meta_1), (dup_var_2, dup_meta_2)];

        let backfill_warnings = db
            .run_atomic_import_transaction(|| -> CatResult<Vec<String>> {
                let preflight = preflight_imported_sync_identities(
                    &db,
                    Some(&meta_bundle),
                    &reg_pairs,
                    &cln_pairs,
                    Some("sub-target"),
                    Some(SubscriptionUpdateMode::ReplaceLatest),
                )?;
                assert!(preflight.ambiguous_sync_keys.contains(&sk_var_target));
                assert!(preflight.allowed_clone_pairs.is_empty());
                assert!(!preflight.skip_regular_subscription_write);
                assert!(
                    preflight
                        .preserved_target_sub_node_ids
                        .contains("orig-var-target")
                );
                assert!(
                    preflight
                        .protected_readonly_target_sub_node_ids
                        .contains("orig-var-target"),
                    "rejected variant uniquely resolved inside target_sub must be placed in protected_readonly_target_sub_node_ids"
                );

                let reg_nodes: Vec<ProxyNode> = preflight
                    .allowed_regular_pairs
                    .iter()
                    .map(|(n, _)| n.clone())
                    .collect();
                let upd = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                    "sub-target",
                    &reg_nodes,
                    SubscriptionUpdateMode::ReplaceLatest,
                    &preflight.preserved_target_sub_node_ids,
                    &preflight.protected_readonly_target_sub_node_ids,
                )?;
                let mut auth_written: HashSet<String> =
                    upd.written_local_ids.into_iter().collect();
                let cln_res = persist_imported_local_clones_with_ambiguity(
                    &db,
                    &preflight.allowed_clone_pairs,
                    &preflight.ambiguous_sync_keys,
                )?;
                assert_eq!(cln_res.persisted_count, 0);
                auth_written.extend(cln_res.written_clone_ids);
                assert!(
                    !auth_written.contains("orig-var-target"),
                    "rejected variant must NOT appear in authoritative written IDs"
                );
                let _ = backfill_and_audit_imported_chain_cycles(&db, &auth_written)?;
                Ok(upd.backfill_warnings)
            })
            .unwrap();

        // Upstream was genuinely removed while regular kept row updated.
        assert!(
            db.get_node("orig-upstream-drop").unwrap().is_none(),
            "unreferenced upstream row must be removed by ReplaceLatest"
        );
        assert_eq!(
            db.get_node("orig-reg-keep").unwrap().unwrap().name,
            "JP-Keep-Updated"
        );

        // Rejected variant MUST be 100% byte-identical: id, name, chain_dialer, raw_json, updated_at.
        let var_after = db.get_node("orig-var-target").unwrap().unwrap();
        assert_eq!(var_after.id, "orig-var-target");
        assert_eq!(var_after.sub_id, "sub-target");
        assert_eq!(var_after.name, "TW-Var-Target");
        assert_eq!(
            var_after.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "orig-upstream-drop".to_string(),
            }),
            "protected readonly rejected variant's own chain_dialer must stay verbatim"
        );
        assert_eq!(var_after.raw_config, var_before.raw_config);
        assert_eq!(var_after.preaccel_override, Some(false));

        let (raw_json_after, chain_target_after, updated_at_after): (
            String,
            Option<String>,
            String,
        ) = db
            .connection()
            .query_row(
                "SELECT raw_json, chain_dialer_target, updated_at FROM nodes WHERE id = ?1",
                rusqlite::params!["orig-var-target"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(raw_json_after, raw_json_before, "raw_json must be byte-identical");
        assert_eq!(
            chain_target_after, chain_target_before,
            "chain_dialer_target column must be byte-identical"
        );
        assert_eq!(
            updated_at_after, updated_at_before,
            "updated_at must remain untouched (0 SQL UPDATE on protected readonly variant)"
        );

        // Local group refs and sidecar mappings must remain 100% intact.
        let grp_after = db.get_multi_group("grp-local-var-readonly").unwrap().unwrap();
        assert_eq!(grp_after.member_node_ids, vec!["orig-var-target".to_string()]);
        assert_eq!(grp_after.active_node_id.as_deref(), Some("orig-var-target"));
        assert_eq!(
            load_share_clone_identity_records(&db).unwrap(),
            identities_before,
            "sidecar identity table must remain untouched"
        );

        assert!(
            !backfill_warnings.is_empty()
                && backfill_warnings
                    .iter()
                    .any(|w| w.contains("TW-Var-Target") || w.contains("orig-var-target")),
            "backfill_warnings must emit an explicit notice for the protected readonly variant: {backfill_warnings:?}"
        );
    }

    #[test]
    fn e2e_contradictory_variant_role_flag_rejects_replace_latest_without_deleting_target() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-target".to_string(),
            name: "TargetSub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "target.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut reg_keep = sample_node_with_dialer(
            "orig-reg-keep",
            "JP-Keep",
            "198.51.100.247",
            "00000000-0000-4000-8000-000000000247",
        );
        reg_keep.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut reg_keep.raw_config);

        let mut target_orig = sample_node_with_dialer(
            "orig-var-target",
            "TW-Target-Orig",
            "203.0.113.248",
            "00000000-0000-4000-8000-000000000248",
        );
        target_orig.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut target_orig.raw_config);

        db.upsert_node(&reg_keep).unwrap();
        db.upsert_node(&target_orig).unwrap();

        db.upsert_multi_group(&MultiGroup {
            id: "grp-contradict-ref".to_string(),
            name: "ContradictRefGroup".to_string(),
            member_node_ids: vec![target_orig.id.clone()],
            active_node_id: Some(target_orig.id.clone()),
            ..MultiGroup::default()
        })
        .unwrap();

        // Part A: `is_local_clone = true` paired with `#var-` suffix (unresolvable ownership).
        let fp_target = node_dedup_fingerprint(&target_orig);
        let unresolvable_hex = "000000000000";
        assert_ne!(short_sha256_hex(&target_orig.id, 12), unresolvable_hex);
        let contradictory_var_sk = format!("{fp_target}#var-{unresolvable_hex}");

        let mut incoming_reg_keep = reg_keep.clone();
        incoming_reg_keep.id = "preview-reg-keep".to_string();
        incoming_reg_keep.name = "JP-Keep-Updated".to_string();
        let reg_keep_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: incoming_reg_keep.name.clone(),
            fingerprint: node_dedup_fingerprint(&incoming_reg_keep),
            sync_key: node_dedup_fingerprint(&incoming_reg_keep),
            is_local_clone: false,
            ..Default::default()
        };

        let mut contradictory_var = target_orig.clone();
        contradictory_var.id = "preview-contradict-var".to_string();
        contradictory_var.name = "TW-Contradict-CloneFlag".to_string();
        let contradictory_var_meta = ShareNodeMetaRecord {
            index: 1,
            exported_name: contradictory_var.name.clone(),
            fingerprint: fp_target.clone(),
            sync_key: contradictory_var_sk.clone(),
            is_local_clone: true, // contradicts `#var-`!
            ..Default::default()
        };

        let meta_bundle = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![reg_keep_meta.clone(), contradictory_var_meta.clone()],
        };
        let reg_pairs = vec![(incoming_reg_keep.clone(), Some(reg_keep_meta.clone()))];
        let cln_pairs = vec![(contradictory_var, contradictory_var_meta)];

        db.run_atomic_import_transaction(|| -> CatResult<()> {
            let preflight = preflight_imported_sync_identities(
                &db,
                Some(&meta_bundle),
                &reg_pairs,
                &cln_pairs,
                Some("sub-target"),
                Some(SubscriptionUpdateMode::ReplaceLatest),
            )?;
            assert!(
                preflight.ambiguous_sync_keys.contains(&contradictory_var_sk),
                "contradictory role key must be added to ambiguous_sync_keys"
            );
            assert!(
                preflight.allowed_clone_pairs.is_empty(),
                "contradictory variant must be rejected from allowed_clone_pairs"
            );
            assert!(
                preflight.skip_regular_subscription_write,
                "normalized role check must set had_rejected_regular=true and abort ReplaceLatest"
            );
            assert!(preflight.allowed_regular_pairs.is_empty());
            assert!(
                preflight.warnings.iter().any(|w| w.contains("矛盾")),
                "contradictory role must emit clear Chinese warning: {:?}",
                preflight.warnings
            );

            // Guarded write path matching desktop & CLI import entrypoints.
            if !preflight.skip_regular_subscription_write
                && !preflight.allowed_regular_pairs.is_empty()
            {
                let reg_nodes: Vec<ProxyNode> = preflight
                    .allowed_regular_pairs
                    .iter()
                    .map(|(n, _)| n.clone())
                    .collect();
                db.update_subscription_nodes_with_mode_preserving_and_readonly(
                    "sub-target",
                    &reg_nodes,
                    SubscriptionUpdateMode::ReplaceLatest,
                    &preflight.preserved_target_sub_node_ids,
                    &preflight.protected_readonly_target_sub_node_ids,
                )?;
            }
            let cln_res = persist_imported_local_clones_with_ambiguity(
                &db,
                &preflight.allowed_clone_pairs,
                &preflight.ambiguous_sync_keys,
            )?;
            assert_eq!(cln_res.persisted_count, 0);
            Ok(())
        })
        .unwrap();

        // Target subscription rows and local group references must remain 100% intact.
        assert_eq!(db.get_node("orig-reg-keep").unwrap().unwrap().name, "JP-Keep");
        let orig_after = db.get_node("orig-var-target").unwrap().unwrap();
        assert_eq!(orig_after.sub_id, "sub-target");
        assert_eq!(orig_after.name, "TW-Target-Orig");
        let grp_after = db.get_multi_group("grp-contradict-ref").unwrap().unwrap();
        assert_eq!(grp_after.member_node_ids, vec!["orig-var-target".to_string()]);
        assert_eq!(grp_after.active_node_id.as_deref(), Some("orig-var-target"));

        // Part B: Reverse contradiction (`is_local_clone = false` with `#id-` suffix) must also be
        // rejected atomically with `skip_regular_subscription_write = true`.
        let contradictory_id_sk = format!("{fp_target}#id-{unresolvable_hex}");
        let mut contradictory_id_node = target_orig.clone();
        contradictory_id_node.id = "preview-contradict-id".to_string();
        let contradictory_id_meta = ShareNodeMetaRecord {
            index: 1,
            exported_name: "TW-Contradict-IdKey".to_string(),
            fingerprint: fp_target,
            sync_key: contradictory_id_sk.clone(),
            is_local_clone: false, // contradicts `#id-`!
            ..Default::default()
        };
        let preflight_rev = preflight_imported_sync_identities(
            &db,
            None,
            &[(incoming_reg_keep, Some(reg_keep_meta))],
            &[(contradictory_id_node, contradictory_id_meta)],
            Some("sub-target"),
            Some(SubscriptionUpdateMode::ReplaceLatest),
        )
        .unwrap();
        assert!(preflight_rev.ambiguous_sync_keys.contains(&contradictory_id_sk));
        assert!(preflight_rev.allowed_clone_pairs.is_empty());
        assert!(preflight_rev.skip_regular_subscription_write);
        assert!(preflight_rev.warnings.iter().any(|w| w.contains("矛盾")));
    }

    #[test]
    fn e2e_cycle_edge_diff_catches_rewired_edge_among_existing_cycle_vertices() {
        let db = Storage::open_in_memory().unwrap();
        for (sid, sname) in [
            ("sub-keep", "KeepSub"),
            ("sub-target", "TargetSub"),
            ("sub-clean", "CleanSub"),
        ] {
            db.upsert_subscription(&SubscriptionRecord {
                id: sid.to_string(),
                name: sname.to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: format!("{sid}.yaml"),
                ..Default::default()
            })
            .unwrap();
        }

        // Pre-existing cycle over `{node:cyc-a, group:grp-ab, node:cyc-b, node:cyc-mid}`:
        // - `cyc-a` (sub-keep, name="TargetName") -> `grp-ab`
        // - `grp-ab` -> `cyc-b`, `cyc-mid`
        // - `cyc-mid` (sub-target, name="Cyc-Mid") -> `cyc-a`
        // - `cyc-b` (sub-target, legacy dialer-proxy="TargetName") -> resolves cross-sub to `cyc-a`
        let mut cyc_a = sample_node_with_dialer(
            "cyc-a",
            "TargetName",
            "198.51.100.250",
            "00000000-0000-4000-8000-000000000250",
        );
        cyc_a.sub_id = "sub-keep".to_string();
        strip_raw_dialer_proxy_keys(&mut cyc_a.raw_config);
        cyc_a.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "grp-ab".to_string(),
        });

        let mut cyc_mid = sample_node_with_dialer(
            "cyc-mid",
            "Cyc-Mid",
            "198.51.100.251",
            "00000000-0000-4000-8000-000000000251",
        );
        cyc_mid.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut cyc_mid.raw_config);
        cyc_mid.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "cyc-a".to_string(),
        });

        let mut cyc_b = sample_node_with_dialer(
            "cyc-b",
            "Cyc-B",
            "198.51.100.252",
            "00000000-0000-4000-8000-000000000252",
        );
        cyc_b.sub_id = "sub-target".to_string();
        cyc_b.chain_dialer = None;
        strip_raw_dialer_proxy_keys(&mut cyc_b.raw_config);
        cyc_b.raw_config["dialer-proxy"] = serde_json::json!("TargetName");

        // Disabled cycle pair must NOT appear in active `snapshot_effective_cycle_edges`.
        let mut dis_a = sample_node_with_dialer(
            "dis-a",
            "Disabled-A",
            "198.51.100.253",
            "00000000-0000-4000-8000-000000000253",
        );
        dis_a.sub_id = "sub-keep".to_string();
        dis_a.enabled = false;
        strip_raw_dialer_proxy_keys(&mut dis_a.raw_config);
        dis_a.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "dis-b".to_string(),
        });
        let mut dis_b = sample_node_with_dialer(
            "dis-b",
            "Disabled-B",
            "198.51.100.254",
            "00000000-0000-4000-8000-000000000254",
        );
        dis_b.sub_id = "sub-keep".to_string();
        dis_b.enabled = false;
        strip_raw_dialer_proxy_keys(&mut dis_b.raw_config);
        dis_b.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "dis-a".to_string(),
        });

        for n in [&cyc_a, &cyc_mid, &cyc_b, &dis_a, &dis_b] {
            db.upsert_node(n).unwrap();
        }
        db.upsert_multi_group_with_backfill_scope(
            &MultiGroup {
                id: "grp-ab".to_string(),
                name: "Grp-AB".to_string(),
                member_node_ids: vec!["cyc-b".to_string(), "cyc-mid".to_string()],
                active_node_id: Some("cyc-b".to_string()),
                ..MultiGroup::default()
            },
            Some(&HashSet::new()),
        )
        .unwrap();

        let expected_vertices: HashSet<String> = HashSet::from([
            "node:cyc-a".to_string(),
            "group:grp-ab".to_string(),
            "node:cyc-b".to_string(),
            "node:cyc-mid".to_string(),
        ]);
        let initial_vertices_outer = snapshot_effective_cycle_vertices(&db).unwrap();
        assert_eq!(initial_vertices_outer, expected_vertices);

        let initial_edges_outer = snapshot_effective_cycle_edges(&db).unwrap();
        assert!(
            initial_edges_outer.contains(&("node:cyc-b".to_string(), "node:cyc-a".to_string()))
        );
        assert!(
            !initial_edges_outer.contains(&("node:cyc-b".to_string(), "node:cyc-mid".to_string()))
        );
        assert!(
            !initial_edges_outer.contains(&("node:dis-a".to_string(), "node:dis-b".to_string())),
            "disabled nodes must not participate in active UnifiedRoutingGraph cycle edges"
        );

        // --- Part A: Renaming `cyc-mid` to `"TargetName"` inside `sub-target` rewires `cyc-b`'s
        //     same-subscription legacy `dialer-proxy` from `cyc-a` to `cyc-mid` with ZERO new
        //     cycle vertices (`final_vertices == initial_vertices`) -> edge diff MUST catch and
        //     roll back the transaction atomically! ---
        let mut renamed_mid = cyc_mid.clone();
        renamed_mid.name = "TargetName".to_string();
        renamed_mid.raw_config["name"] = serde_json::json!("TargetName");
        renamed_mid.chain_dialer = None;

        let tx_rename_res = db.run_atomic_import_transaction(|| -> CatResult<()> {
            let initial_vertices = snapshot_effective_cycle_vertices(&db)?;
            let initial_edges = snapshot_effective_cycle_edges(&db)?;

            let empty_set: HashSet<String> = HashSet::new();
            db.update_subscription_nodes_with_mode_preserving_and_readonly(
                "sub-target",
                std::slice::from_ref(&renamed_mid),
                SubscriptionUpdateMode::MergeDedup,
                &empty_set,
                &empty_set,
            )?;

            let final_vertices = snapshot_effective_cycle_vertices(&db)?;
            assert_eq!(
                final_vertices, initial_vertices,
                "rewiring among existing cycle vertices adds 0 new vertices (vertex-only diff would miss it)"
            );
            let final_edges = snapshot_effective_cycle_edges(&db)?;
            let added_edges: HashSet<(String, String)> =
                final_edges.difference(&initial_edges).cloned().collect();
            assert_eq!(
                added_edges,
                HashSet::from([("node:cyc-b".to_string(), "node:cyc-mid".to_string())]),
                "cycle edge diff must catch the rewired intra-SCC directed edge"
            );
            if final_edges.difference(&initial_edges).next().is_some() {
                return Err(CatError::Validation(
                    "检测到本次导入引发路由依赖变化并新增有效循环边，已自动回滚本次导入以保护既有路由拓扑"
                        .into(),
                ));
            }
            Ok(())
        });

        assert!(
            matches!(tx_rename_res, Err(CatError::Validation(ref msg)) if msg.contains("新增有效循环边")),
            "rewired cycle edge must trigger atomic rollback: {tx_rename_res:?}"
        );
        assert_eq!(
            db.get_node("cyc-mid").unwrap().unwrap().name,
            "Cyc-Mid",
            "SAVEPOINT rollback must restore cyc-mid's original name"
        );
        assert_eq!(snapshot_effective_cycle_edges(&db).unwrap(), initial_edges_outer);

        // --- Part B: Adding a new group edge (`grp-ab -> cyc-a`) inside the SAME cycle vertex set
        //     (`final_vertices == initial_vertices`) must ALSO be caught and rolled back! ---
        let tx_group_edge_res = db.run_atomic_import_transaction(|| -> CatResult<()> {
            let initial_vertices = snapshot_effective_cycle_vertices(&db)?;
            let initial_edges = snapshot_effective_cycle_edges(&db)?;

            let mut grp_mut = db.get_multi_group("grp-ab")?.unwrap();
            grp_mut.member_node_ids.push("cyc-a".to_string());
            db.upsert_multi_group_with_backfill_scope(&grp_mut, Some(&HashSet::new()))?;

            let final_vertices = snapshot_effective_cycle_vertices(&db)?;
            assert_eq!(final_vertices, initial_vertices);
            let final_edges = snapshot_effective_cycle_edges(&db)?;
            let added_edges: HashSet<(String, String)> =
                final_edges.difference(&initial_edges).cloned().collect();
            assert_eq!(
                added_edges,
                HashSet::from([("group:grp-ab".to_string(), "node:cyc-a".to_string())])
            );
            if final_edges.difference(&initial_edges).next().is_some() {
                return Err(CatError::Validation(
                    "检测到本次导入引发路由依赖变化并新增有效循环边，已自动回滚本次导入以保护既有路由拓扑"
                        .into(),
                ));
            }
            Ok(())
        });

        assert!(
            matches!(tx_group_edge_res, Err(CatError::Validation(ref msg)) if msg.contains("新增有效循环边")),
            "new intra-cycle group edge must trigger atomic rollback: {tx_group_edge_res:?}"
        );
        assert_eq!(
            db.get_multi_group("grp-ab").unwrap().unwrap().member_node_ids,
            vec!["cyc-b".to_string(), "cyc-mid".to_string()],
            "SAVEPOINT rollback must restore grp-ab members"
        );
        assert_eq!(snapshot_effective_cycle_edges(&db).unwrap(), initial_edges_outer);

        // --- Part C: Unrelated clean import leaves pre-existing historical cycle edges unchanged
        //     and MUST commit cleanly without false positives! ---
        let mut clean_node = sample_node_with_dialer(
            "clean-fresh-node",
            "Clean-SG",
            "203.0.113.255",
            "00000000-0000-4000-8000-000000000255",
        );
        strip_raw_dialer_proxy_keys(&mut clean_node.raw_config);

        db.run_atomic_import_transaction(|| -> CatResult<()> {
            let initial_edges = snapshot_effective_cycle_edges(&db)?;
            let empty_set: HashSet<String> = HashSet::new();
            db.update_subscription_nodes_with_mode_preserving_and_readonly(
                "sub-clean",
                std::slice::from_ref(&clean_node),
                SubscriptionUpdateMode::MergeDedup,
                &empty_set,
                &empty_set,
            )?;
            let final_edges = snapshot_effective_cycle_edges(&db)?;
            assert!(
                final_edges.difference(&initial_edges).next().is_none(),
                "unchanged historical cycle edges must not block clean imports"
            );
            Ok(())
        })
        .unwrap();
        assert!(db.get_node("clean-fresh-node").unwrap().is_some());
    }

    #[test]
    fn e2e_cross_sub_and_new_sub_rejected_clone_readonly_preserved_across_clone_and_meta_stages() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-other".to_string(),
            name: "OtherSub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "other.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();
        db.ensure_local_chain_clones_subscription().unwrap();

        let mut reg_keep = sample_node_with_dialer(
            "orig-reg-keep",
            "JP-Keep",
            "198.51.100.240",
            "00000000-0000-4000-8000-000000000240",
        );
        reg_keep.sub_id = "sub-other".to_string();
        strip_raw_dialer_proxy_keys(&mut reg_keep.raw_config);

        let mut upstream_drop = sample_node_with_dialer(
            "orig-upstream-drop",
            "US-Drop",
            "198.51.100.241",
            "00000000-0000-4000-8000-000000000241",
        );
        upstream_drop.sub_id = "sub-other".to_string();
        strip_raw_dialer_proxy_keys(&mut upstream_drop.raw_config);

        let mut clone_orig = sample_node_with_dialer(
            "orig-clone-row",
            "SG-Clone-Orig",
            "203.0.113.242",
            "00000000-0000-4000-8000-000000000242",
        );
        clone_orig.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        strip_raw_dialer_proxy_keys(&mut clone_orig.raw_config);
        clone_orig.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "orig-upstream-drop".to_string(),
        });
        clone_orig.preaccel_override = Some(false);
        clone_orig.entry_direct_verified = false;

        db.upsert_node(&reg_keep).unwrap();
        db.upsert_node(&upstream_drop).unwrap();
        db.upsert_node(&clone_orig).unwrap();

        let (raw_json_before, chain_target_before, updated_at_before): (
            String,
            Option<String>,
            String,
        ) = db
            .connection()
            .query_row(
                "SELECT raw_json, chain_dialer_target, updated_at FROM nodes WHERE id = ?1",
                rusqlite::params!["orig-clone-row"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let identities_before = load_share_clone_identity_records(&db).unwrap();

        let fp_keep = node_dedup_fingerprint(&reg_keep);
        let fp_clone = node_dedup_fingerprint(&clone_orig);
        let sk_clone_orig = format!("{fp_clone}#id-{}", short_sha256_hex(&clone_orig.id, 12));

        // --- Part A: Cross-subscription import into `sub-other` (`ReplaceLatest` deletes
        //     `orig-upstream-drop`) with duplicate rejected `sk_clone_orig` AND a semantically
        //     equivalent legacy clone entry (`sync_key = ""`, same fp+name) attempting to claim
        //     `orig-clone-row` via fallback, plus a `node_meta` replay attempting to mutate
        //     `orig-clone-row` while another node references it read-only as upstream. ---
        let mut incoming_reg_keep = reg_keep.clone();
        incoming_reg_keep.id = "preview-reg-keep".to_string();
        incoming_reg_keep.name = "JP-Keep-Updated".to_string();
        let reg_keep_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: incoming_reg_keep.name.clone(),
            fingerprint: fp_keep.clone(),
            sync_key: fp_keep.clone(),
            is_local_clone: false,
            ..Default::default()
        };

        let mut dup_cln_1 = clone_orig.clone();
        dup_cln_1.id = "preview-dup-cln-1".to_string();
        dup_cln_1.name = "SG-Clone-Poison-1".to_string();
        dup_cln_1.chain_dialer = None;
        let dup_meta_1 = ShareNodeMetaRecord {
            index: 1,
            exported_name: dup_cln_1.name.clone(),
            fingerprint: fp_clone.clone(),
            sync_key: sk_clone_orig.clone(),
            is_local_clone: true,
            preaccel_override: Some(true),
            ..Default::default()
        };

        let mut dup_cln_2 = clone_orig.clone();
        dup_cln_2.id = "preview-dup-cln-2".to_string();
        dup_cln_2.name = "SG-Clone-Poison-2".to_string();
        dup_cln_2.chain_dialer = None;
        let dup_meta_2 = ShareNodeMetaRecord {
            index: 2,
            exported_name: dup_cln_2.name.clone(),
            fingerprint: fp_clone.clone(),
            sync_key: sk_clone_orig.clone(),
            is_local_clone: true,
            preaccel_override: Some(true),
            ..Default::default()
        };

        let mut equiv_legacy_cln = clone_orig.clone();
        equiv_legacy_cln.id = "preview-equiv-legacy".to_string();
        equiv_legacy_cln.name = "SG-Clone-Orig".to_string();
        equiv_legacy_cln.chain_dialer = None;
        let equiv_legacy_meta = ShareNodeMetaRecord {
            index: 3,
            exported_name: equiv_legacy_cln.name.clone(),
            raw_name: Some("SG-Clone-Orig".to_string()),
            fingerprint: fp_clone.clone(),
            sync_key: String::new(), // empty legacy key -> tries `(fp, name)` fallback!
            is_local_clone: true,
            preaccel_override: Some(true),
            entry_direct_verified: true,
            ..Default::default()
        };

        let meta_bundle = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![
                reg_keep_meta.clone(),
                dup_meta_1.clone(),
                dup_meta_2.clone(),
                equiv_legacy_meta.clone(),
            ],
        };
        let reg_pairs = vec![(incoming_reg_keep, Some(reg_keep_meta))];
        let cln_pairs = vec![
            (dup_cln_1, dup_meta_1),
            (dup_cln_2, dup_meta_2),
            (equiv_legacy_cln, equiv_legacy_meta),
        ];

        db.run_atomic_import_transaction(|| -> CatResult<()> {
            let initial_edges = snapshot_effective_cycle_edges(&db)?;
            let preflight = preflight_imported_sync_identities(
                &db,
                Some(&meta_bundle),
                &reg_pairs,
                &cln_pairs,
                Some("sub-other"),
                Some(SubscriptionUpdateMode::ReplaceLatest),
            )?;
            assert!(preflight.ambiguous_sync_keys.contains(&sk_clone_orig));
            assert!(
                preflight
                    .protected_readonly_target_sub_node_ids
                    .contains("orig-clone-row"),
                "rejected LOCAL_CHAIN_CLONES_SUB_ID row must enter protected_readonly_target_sub_node_ids even on cross-sub import"
            );
            assert!(
                !preflight
                    .preserved_target_sub_node_ids
                    .contains("orig-clone-row"),
                "cross-sub clone row must NOT enter preserved_target_sub_node_ids"
            );
            assert_eq!(preflight.allowed_clone_pairs.len(), 1);
            assert!(!preflight.skip_regular_subscription_write);

            let reg_nodes: Vec<ProxyNode> = preflight
                .allowed_regular_pairs
                .iter()
                .map(|(n, _)| n.clone())
                .collect();
            let upd = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                "sub-other",
                &reg_nodes,
                SubscriptionUpdateMode::ReplaceLatest,
                &preflight.preserved_target_sub_node_ids,
                &preflight.protected_readonly_target_sub_node_ids,
            )?;
            let mut auth_written: HashSet<String> = upd.written_local_ids.into_iter().collect();

            let cln_res = persist_imported_local_clones_with_guards(
                &db,
                &preflight.allowed_clone_pairs,
                &preflight.ambiguous_sync_keys,
                &preflight.protected_readonly_target_sub_node_ids,
            )?;
            assert_eq!(
                cln_res.persisted_count, 0,
                "semantically equivalent legacy clone entry claiming protected readonly row must be hard-rejected with 0 writes"
            );
            assert!(cln_res.written_clone_ids.is_empty());
            assert!(cln_res.sync_key_to_node_id.is_empty());
            assert!(
                cln_res
                    .warnings
                    .iter()
                    .any(|w| w.contains("只读保护") && w.contains("orig-clone-row")),
                "expected clear Chinese readonly warning from clone stage: {:?}",
                cln_res.warnings
            );
            auth_written.extend(cln_res.written_clone_ids);

            // Meta replay stage: attempt to mutate `orig-clone-row` via a clean alias mapping
            // while `orig-reg-keep` references `orig-clone-row` read-only as its upstream dialer.
            let mut forged_sk_map: HashMap<String, String> = HashMap::new();
            forged_sk_map.insert(fp_keep.clone(), "orig-reg-keep".to_string());
            forged_sk_map.insert(fp_clone.clone(), "orig-clone-row".to_string());
            let meta_attack = ShareNodeMetaBundle {
                schema: SHARE_NODE_META_SCHEMA.to_string(),
                entries: vec![
                    ShareNodeMetaRecord {
                        index: 0,
                        exported_name: "SG-Clone-Orig".to_string(),
                        fingerprint: fp_clone.clone(),
                        sync_key: fp_clone.clone(),
                        is_local_clone: true,
                        preaccel_override: Some(true),
                        entry_direct_verified: true,
                        chain_dialer: Some(ShareChainDialerRef::Node {
                            target_sync_key: fp_keep.clone(),
                            target_exported_name: "JP-Keep-Updated".to_string(),
                        }),
                        ..Default::default()
                    },
                    ShareNodeMetaRecord {
                        index: 1,
                        exported_name: "JP-Keep-Updated".to_string(),
                        fingerprint: fp_keep.clone(),
                        sync_key: fp_keep.clone(),
                        is_local_clone: false,
                        chain_dialer: Some(ShareChainDialerRef::Node {
                            target_sync_key: fp_clone.clone(),
                            target_exported_name: "SG-Clone-Orig".to_string(),
                        }),
                        ..Default::default()
                    },
                ],
            };
            let (meta_applied, meta_warns) = apply_imported_node_meta_into_storage_with_guards(
                &db,
                &meta_attack,
                &forged_sk_map,
                &preflight.ambiguous_sync_keys,
                &preflight.protected_readonly_target_sub_node_ids,
            )?;
            assert_eq!(
                meta_applied, 1,
                "only non-protected orig-reg-keep should apply its read-only upstream ref"
            );
            assert!(
                meta_warns
                    .iter()
                    .any(|w| w.contains("只读保护") && w.contains("orig-clone-row")),
                "expected clear Chinese readonly warning from meta stage: {meta_warns:?}"
            );

            let _ = backfill_and_audit_imported_chain_cycles_with_baseline(
                &db,
                &auth_written,
                &initial_edges,
            )?;
            Ok(())
        })
        .unwrap();

        assert!(db.get_node("orig-upstream-drop").unwrap().is_none());
        assert_eq!(
            db.get_node("orig-reg-keep").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "orig-clone-row".to_string(),
            }),
            "read-only upstream reference to protected row must be preserved"
        );
        let clone_after_a = db.get_node("orig-clone-row").unwrap().unwrap();
        assert_eq!(clone_after_a.name, "SG-Clone-Orig");
        assert_eq!(clone_after_a.preaccel_override, Some(false));
        assert!(!clone_after_a.entry_direct_verified);
        assert_eq!(
            clone_after_a.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "orig-upstream-drop".to_string(),
            })
        );
        let (raw_json_a, chain_target_a, updated_at_a): (String, Option<String>, String) = db
            .connection()
            .query_row(
                "SELECT raw_json, chain_dialer_target, updated_at FROM nodes WHERE id = ?1",
                rusqlite::params!["orig-clone-row"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(raw_json_a, raw_json_before);
        assert_eq!(chain_target_a, chain_target_before);
        assert_eq!(updated_at_a, updated_at_before);
        assert_eq!(
            load_share_clone_identity_records(&db).unwrap(),
            identities_before
        );

        // --- Part B: Brand-new subscription import (`target_sub_id = None`) with a reverse
        //     contradictory regular entry (`is_local_clone = false` + `#id-`) referencing
        //     `orig-clone-row` must still protect `orig-clone-row` with 0 writes. ---
        let mut fresh_node = sample_node_with_dialer(
            "preview-fresh",
            "HK-Fresh",
            "198.51.100.243",
            "00000000-0000-4000-8000-000000000243",
        );
        strip_raw_dialer_proxy_keys(&mut fresh_node.raw_config);
        let fp_fresh = node_dedup_fingerprint(&fresh_node);
        let fresh_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: fresh_node.name.clone(),
            fingerprint: fp_fresh.clone(),
            sync_key: fp_fresh,
            is_local_clone: false,
            ..Default::default()
        };

        let mut reverse_contradict_node = clone_orig.clone();
        reverse_contradict_node.id = "preview-reverse-contradict".to_string();
        reverse_contradict_node.name = "SG-Reverse-Contradict".to_string();
        let reverse_contradict_meta = ShareNodeMetaRecord {
            index: 1,
            exported_name: reverse_contradict_node.name.clone(),
            fingerprint: fp_clone.clone(),
            sync_key: sk_clone_orig.clone(),
            is_local_clone: false, // contradicts `#id-` -> lands in `regular_pairs`!
            ..Default::default()
        };

        let new_sub_meta = ShareNodeMetaBundle {
            schema: SHARE_NODE_META_SCHEMA.to_string(),
            entries: vec![fresh_meta.clone(), reverse_contradict_meta.clone()],
        };
        let new_reg_pairs = vec![
            (fresh_node, Some(fresh_meta)),
            (reverse_contradict_node, Some(reverse_contradict_meta)),
        ];

        db.run_atomic_import_transaction(|| -> CatResult<()> {
            let preflight = preflight_imported_sync_identities(
                &db,
                Some(&new_sub_meta),
                &new_reg_pairs,
                &[],
                None,
                None,
            )?;
            assert!(
                preflight
                    .protected_readonly_target_sub_node_ids
                    .contains("orig-clone-row"),
                "new-subscription import with rejected regular reverse-contradictory `#id-` must protect orig-clone-row"
            );
            assert!(preflight.preserved_target_sub_node_ids.is_empty());
            assert_eq!(preflight.allowed_regular_pairs.len(), 1);

            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-new-share".to_string(),
                name: "NewShareSub".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "new.yaml".to_string(),
                ..Default::default()
            })?;
            let allowed_nodes: Vec<ProxyNode> = preflight
                .allowed_regular_pairs
                .iter()
                .map(|(n, _)| n.clone())
                .collect();
            let res = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                "sub-new-share",
                &allowed_nodes,
                SubscriptionUpdateMode::ReplaceLatest,
                &HashSet::new(),
                &preflight.protected_readonly_target_sub_node_ids,
            )?;
            assert_eq!(res.total_count, 1);
            Ok(())
        })
        .unwrap();

        let (raw_json_b, chain_target_b, updated_at_b): (String, Option<String>, String) = db
            .connection()
            .query_row(
                "SELECT raw_json, chain_dialer_target, updated_at FROM nodes WHERE id = ?1",
                rusqlite::params!["orig-clone-row"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(raw_json_b, raw_json_before);
        assert_eq!(chain_target_b, chain_target_before);
        assert_eq!(updated_at_b, updated_at_before);
    }

    #[test]
    fn e2e_unmatched_contradictory_meta_blocks_replace_latest_without_downgrading_to_bare() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-target".to_string(),
            name: "TargetSub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "target.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut orig_keep = sample_node_with_dialer(
            "orig-keep",
            "JP-Keep",
            "198.51.100.244",
            "00000000-0000-4000-8000-000000000244",
        );
        orig_keep.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut orig_keep.raw_config);

        let mut orig_victim = sample_node_with_dialer(
            "orig-victim",
            "TW-Victim",
            "203.0.113.245",
            "00000000-0000-4000-8000-000000000245",
        );
        orig_victim.sub_id = "sub-target".to_string();
        strip_raw_dialer_proxy_keys(&mut orig_victim.raw_config);

        db.upsert_node(&orig_keep).unwrap();
        db.upsert_node(&orig_victim).unwrap();

        let fp_keep = node_dedup_fingerprint(&orig_keep);
        let fp_victim = node_dedup_fingerprint(&orig_victim);

        // Verify `#clone:` reverse contradiction classification (`!is_local_clone && contains("#clone:")`).
        let legacy_clone_sk = format!("{fp_victim}#clone:deadbeef0000");
        assert!(classify_imported_sync_role(false, &legacy_clone_sk).is_contradictory);
        assert!(!classify_imported_sync_role(true, &legacy_clone_sk).is_contradictory);

        // --- Part A: Unmatched contradictory `#var-` meta (tampered exported_name causes
        //     `partition_imported_nodes_with_meta` to downgrade node to `(node, None)`) MUST abort
        //     destructive `ReplaceLatest` rather than silently deleting `orig-victim`. ---
        let mut incoming_keep = orig_keep.clone();
        incoming_keep.id = "preview-keep".to_string();
        incoming_keep.name = "JP-Keep-Updated".to_string();

        let mut incoming_tw_actual = orig_victim.clone();
        incoming_tw_actual.id = "preview-tw-actual".to_string();
        incoming_tw_actual.name = "TW-Actual".to_string();

        let keep_meta = ShareNodeMetaRecord {
            index: 0,
            exported_name: incoming_keep.name.clone(),
            fingerprint: fp_keep.clone(),
            sync_key: fp_keep.clone(),
            is_local_clone: false,
            ..Default::default()
        };
        let unmatched_contradict_var = ShareNodeMetaRecord {
            index: 1,
            exported_name: "TW-Tampered-Mismatch".to_string(), // fails exact name match!
            fingerprint: fp_victim.clone(),
            sync_key: format!("{fp_victim}#var-000000000000"),
            is_local_clone: true, // contradicts `#var-`!
            ..Default::default()
        };

        let make_preview = |nodes: Vec<ProxyNode>, meta: Option<ShareNodeMetaBundle>| {
            ShareBundlePreview {
                manifest: ShareBundleManifest {
                    schema: SHARE_BUNDLE_SCHEMA.to_string(),
                    name: "UnmatchedContradict".to_string(),
                    created_at: "2026-12-19T00:00:00Z".to_string(),
                    node_count: nodes.len(),
                    relay_count: 0,
                    description: None,
                    sanitized_notice: String::new(),
                },
                nodes,
                relays: Vec::new(),
                warnings: Vec::new(),
                has_readme: false,
                groups_bundle: None,
                node_meta: meta,
                sync_prefs: None,
            }
        };

        let preview_a = make_preview(
            vec![incoming_keep.clone(), incoming_tw_actual.clone()],
            Some(ShareNodeMetaBundle {
                schema: SHARE_NODE_META_SCHEMA.to_string(),
                entries: vec![keep_meta.clone(), unmatched_contradict_var],
            }),
        );
        let (reg_pairs_a, cln_pairs_a) = partition_imported_nodes_with_meta(&preview_a, None);
        assert!(cln_pairs_a.is_empty());
        assert_eq!(reg_pairs_a.len(), 2);
        assert!(
            reg_pairs_a[1].1.is_none(),
            "tampered exported_name must leave second node downgraded to bare (node, None)"
        );

        let preflight_a = preflight_imported_sync_identities(
            &db,
            preview_a.node_meta.as_ref(),
            &reg_pairs_a,
            &cln_pairs_a,
            Some("sub-target"),
            Some(SubscriptionUpdateMode::ReplaceLatest),
        )
        .unwrap();
        assert!(
            preflight_a.skip_regular_subscription_write,
            "unmatched contradictory node_meta must atomically block ReplaceLatest"
        );
        assert!(preflight_a.allowed_regular_pairs.is_empty());
        assert!(preflight_a.warnings.iter().any(|w| w.contains("矛盾")));
        assert!(preflight_a.warnings.iter().any(|w| w.contains("ReplaceLatest")));

        // --- Part B: Unmatched reverse-contradictory `#clone:` (`is_local_clone = false`) also
        //     blocks `ReplaceLatest`. ---
        let unmatched_contradict_legacy_clone = ShareNodeMetaRecord {
            index: 1,
            exported_name: "TW-Tampered-LegacyClone".to_string(),
            fingerprint: fp_victim.clone(),
            sync_key: legacy_clone_sk,
            is_local_clone: false, // contradicts `#clone:`!
            ..Default::default()
        };
        let preview_b = make_preview(
            vec![incoming_keep.clone(), incoming_tw_actual],
            Some(ShareNodeMetaBundle {
                schema: SHARE_NODE_META_SCHEMA.to_string(),
                entries: vec![keep_meta.clone(), unmatched_contradict_legacy_clone],
            }),
        );
        let (reg_pairs_b, cln_pairs_b) = partition_imported_nodes_with_meta(&preview_b, None);
        let preflight_b = preflight_imported_sync_identities(
            &db,
            preview_b.node_meta.as_ref(),
            &reg_pairs_b,
            &cln_pairs_b,
            Some("sub-target"),
            Some(SubscriptionUpdateMode::ReplaceLatest),
        )
        .unwrap();
        assert!(
            preflight_b.skip_regular_subscription_write,
            "unmatched contradictory `#clone:` entry must also block ReplaceLatest"
        );
        assert!(preflight_b.allowed_regular_pairs.is_empty());

        // --- Part C: Non-regression controls — legacy bundle without `node_meta` AND explicitly
        //     deselected unrelated contradictory entry must NOT falsely block `ReplaceLatest`. ---
        let preview_legacy = make_preview(vec![incoming_keep.clone()], None);
        let (reg_legacy, cln_legacy) = partition_imported_nodes_with_meta(&preview_legacy, None);
        let preflight_legacy = preflight_imported_sync_identities(
            &db,
            None,
            &reg_legacy,
            &cln_legacy,
            Some("sub-target"),
            Some(SubscriptionUpdateMode::ReplaceLatest),
        )
        .unwrap();
        assert!(
            !preflight_legacy.skip_regular_subscription_write,
            "legacy bundle without node_meta must remain unaffected"
        );
        assert_eq!(preflight_legacy.allowed_regular_pairs.len(), 1);

        let mut unrelated_node = sample_node_with_dialer(
            "preview-unrelated",
            "DE-Unselected",
            "198.51.100.249",
            "00000000-0000-4000-8000-000000000249",
        );
        strip_raw_dialer_proxy_keys(&mut unrelated_node.raw_config);
        let fp_unrelated = node_dedup_fingerprint(&unrelated_node);
        let unrelated_contradict_meta = ShareNodeMetaRecord {
            index: 1,
            exported_name: "DE-Unselected".to_string(),
            fingerprint: fp_unrelated.clone(),
            sync_key: format!("{fp_unrelated}#clone:bad000000000"),
            is_local_clone: false,
            ..Default::default()
        };
        let preview_partial = make_preview(
            vec![incoming_keep.clone(), unrelated_node],
            Some(ShareNodeMetaBundle {
                schema: SHARE_NODE_META_SCHEMA.to_string(),
                entries: vec![keep_meta, unrelated_contradict_meta],
            }),
        );
        let selected_only_keep: HashSet<&str> = HashSet::from([incoming_keep.id.as_str()]);
        let (reg_partial, cln_partial) =
            partition_imported_nodes_with_meta(&preview_partial, Some(&selected_only_keep));
        assert_eq!(reg_partial.len(), 1);
        assert!(reg_partial[0].1.is_some());
        assert!(cln_partial.is_empty());
        let preflight_partial = preflight_imported_sync_identities(
            &db,
            preview_partial.node_meta.as_ref(),
            &reg_partial,
            &cln_partial,
            Some("sub-target"),
            Some(SubscriptionUpdateMode::ReplaceLatest),
        )
        .unwrap();
        assert!(
            !preflight_partial.skip_regular_subscription_write,
            "explicitly deselected unrelated contradictory entry must not falsely block ReplaceLatest"
        );
        assert_eq!(preflight_partial.allowed_regular_pairs.len(), 1);

        // Original target rows remain untouched throughout validation.
        assert!(db.get_node("orig-keep").unwrap().is_some());
        assert!(db.get_node("orig-victim").unwrap().is_some());
    }

    #[test]
    fn e2e_non_routing_update_on_preexisting_cycle_node_preserves_original_chain_and_edges() {
        let db = Storage::open_in_memory().unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-cycle".to_string(),
            name: "CycleSub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "cycle.yaml".to_string(),
            ..Default::default()
        })
        .unwrap();

        // Pre-existing structured cycle: `cyc-a <-> cyc-b`.
        let mut cyc_a = sample_node_with_dialer(
            "cyc-a",
            "Cyc-A",
            "198.51.100.246",
            "00000000-0000-4000-8000-000000000246",
        );
        cyc_a.sub_id = "sub-cycle".to_string();
        strip_raw_dialer_proxy_keys(&mut cyc_a.raw_config);
        cyc_a.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "cyc-b".to_string(),
        });

        let mut cyc_b = sample_node_with_dialer(
            "cyc-b",
            "Cyc-B",
            "198.51.100.247",
            "00000000-0000-4000-8000-000000000247",
        );
        cyc_b.sub_id = "sub-cycle".to_string();
        strip_raw_dialer_proxy_keys(&mut cyc_b.raw_config);
        cyc_b.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "cyc-a".to_string(),
        });

        // Pre-existing legacy `dialer-proxy` cycle: `cyc-leg-a (raw) <-> cyc-leg-b (structured)`.
        let mut cyc_leg_a = sample_node_with_dialer(
            "cyc-leg-a",
            "Cyc-Leg-A",
            "198.51.100.248",
            "00000000-0000-4000-8000-000000000248",
        );
        cyc_leg_a.sub_id = "sub-cycle".to_string();
        cyc_leg_a.chain_dialer = None;
        strip_raw_dialer_proxy_keys(&mut cyc_leg_a.raw_config);
        cyc_leg_a.raw_config["dialer-proxy"] = serde_json::json!("Cyc-Leg-B");

        let mut cyc_leg_b = sample_node_with_dialer(
            "cyc-leg-b",
            "Cyc-Leg-B",
            "198.51.100.249",
            "00000000-0000-4000-8000-000000000249",
        );
        cyc_leg_b.sub_id = "sub-cycle".to_string();
        strip_raw_dialer_proxy_keys(&mut cyc_leg_b.raw_config);
        cyc_leg_b.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "cyc-leg-a".to_string(),
        });

        for n in [&cyc_a, &cyc_b, &cyc_leg_a, &cyc_leg_b] {
            db.upsert_node(n).unwrap();
        }

        let initial_cycle_edges = snapshot_effective_cycle_edges(&db).unwrap();
        assert!(initial_cycle_edges.contains(&("node:cyc-a".to_string(), "node:cyc-b".to_string())));
        assert!(initial_cycle_edges.contains(&("node:cyc-b".to_string(), "node:cyc-a".to_string())));
        assert!(initial_cycle_edges
            .contains(&("node:cyc-leg-a".to_string(), "node:cyc-leg-b".to_string())));
        assert!(initial_cycle_edges
            .contains(&("node:cyc-leg-b".to_string(), "node:cyc-leg-a".to_string())));

        // --- Part A: Non-routing updates (display name / `preaccel_override`) preserving each
        //     node's original pre-existing cycle edge MUST NOT strip their chain or raw_config. ---
        let mut updated_a = cyc_a.clone();
        updated_a.name = "Cyc-A-Renamed".to_string();
        updated_a.raw_config["name"] = serde_json::json!("Cyc-A-Renamed");
        updated_a.preaccel_override = Some(true);

        let mut updated_leg_a = cyc_leg_a.clone();
        updated_leg_a.preaccel_override = Some(true);

        db.run_atomic_import_transaction(|| -> CatResult<()> {
            db.upsert_node(&updated_a)?;
            db.upsert_node(&updated_leg_a)?;
            let scoped = HashSet::from(["cyc-a".to_string(), "cyc-leg-a".to_string()]);
            let warns = backfill_and_audit_imported_chain_cycles_with_baseline(
                &db,
                &scoped,
                &initial_cycle_edges,
            )?;
            assert!(
                !warns
                    .iter()
                    .any(|w| w.contains("已撤销") || w.contains("已拦截并清除")),
                "baseline-aware audit must not strip unchanged pre-existing cycle edges: {warns:?}"
            );
            let final_edges = snapshot_effective_cycle_edges(&db)?;
            assert_eq!(
                final_edges, initial_cycle_edges,
                "historical cycle edges must remain intact with zero newly added edges"
            );
            Ok(())
        })
        .unwrap();

        let after_a = db.get_node("cyc-a").unwrap().unwrap();
        assert_eq!(after_a.name, "Cyc-A-Renamed");
        assert_eq!(after_a.preaccel_override, Some(true));
        assert_eq!(
            after_a.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "cyc-b".to_string(),
            }),
            "original structured chain_dialer must remain intact on non-routing update"
        );
        let after_leg_a = db.get_node("cyc-leg-a").unwrap().unwrap();
        assert_eq!(after_leg_a.preaccel_override, Some(true));
        assert_eq!(
            after_leg_a.raw_config.get("dialer-proxy").and_then(|v| v.as_str()),
            Some("Cyc-Leg-B"),
            "original legacy dialer-proxy must remain intact on non-routing update"
        );

        // --- Part B: Redirecting `cyc-a` to a NEW cycle edge (`cyc-a -> cyc-c -> cyc-a`) NOT
        //     present in `initial_cycle_edges` MUST still be stripped immediately. ---
        let mut cyc_c = sample_node_with_dialer(
            "cyc-c",
            "Cyc-C",
            "203.0.113.250",
            "00000000-0000-4000-8000-000000000250",
        );
        cyc_c.sub_id = "sub-cycle".to_string();
        strip_raw_dialer_proxy_keys(&mut cyc_c.raw_config);
        cyc_c.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "cyc-a".to_string(),
        });

        let mut redirected_a = after_a.clone();
        redirected_a.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "cyc-c".to_string(),
        });

        db.run_atomic_import_transaction(|| -> CatResult<()> {
            db.upsert_node(&cyc_c)?;
            db.upsert_node(&redirected_a)?;
            let scoped = HashSet::from(["cyc-a".to_string(), "cyc-c".to_string()]);
            let warns = backfill_and_audit_imported_chain_cycles_with_baseline(
                &db,
                &scoped,
                &initial_cycle_edges,
            )?;
            assert!(
                warns.iter().any(|w| w.contains("已撤销")),
                "newly redirected cycle edges must be stripped with explicit warning: {warns:?}"
            );
            Ok(())
        })
        .unwrap();

        assert!(
            db.get_node("cyc-a").unwrap().unwrap().chain_dialer.is_none(),
            "redirected edge cyc-a -> cyc-c must be stripped"
        );
        assert!(
            db.get_node("cyc-c").unwrap().unwrap().chain_dialer.is_none(),
            "new cycle edge cyc-c -> cyc-a must be stripped"
        );

        // Legacy wrapper without baseline continues stripping pre-existing cycle edges (100% backward compatible).
        let legacy_warns = backfill_and_audit_imported_chain_cycles(
            &db,
            &HashSet::from(["cyc-leg-b".to_string()]),
        )
        .unwrap();
        assert!(legacy_warns.iter().any(|w| w.contains("已撤销")));
        assert!(db.get_node("cyc-leg-b").unwrap().unwrap().chain_dialer.is_none());
    }

    #[test]
    fn share_groups_roundtrip_preserves_fallback_members_and_protects_local_primary_on_merge() {
        let n_tw = sample_node_with_dialer(
            "n-tw",
            "TW-Primary",
            "198.51.100.11",
            "00000000-0000-4000-8000-000000000011",
        );
        let n_jp = sample_node_with_dialer(
            "n-jp",
            "JP-Fallback",
            "198.51.100.12",
            "00000000-0000-4000-8000-000000000012",
        );
        let src_group = MultiGroup {
            id: "g-src".to_string(),
            name: "台湾主线".to_string(),
            member_node_ids: vec!["n-tw".into(), "n-jp".into()],
            fallback_member_node_ids: vec!["n-jp".into(), "dangling".into()],
            active_node_id: Some("n-tw".into()),
            ..Default::default()
        };
        let bundle = build_share_groups_bundle(
            std::slice::from_ref(&src_group),
            &[n_tw.clone(), n_jp.clone()],
            Some("g-src"),
            Some("group"),
        );
        assert_eq!(bundle.groups.len(), 1);
        assert_eq!(
            bundle.groups[0].fallback_member_fingerprints,
            vec![node_dedup_fingerprint(&n_jp)],
            "export must include only in-group fallback fingerprints"
        );

        // Fresh target DB: imports group with fallback_member_node_ids intact.
        let dst_db = Storage::open_in_memory().unwrap();
        dst_db
            .upsert_subscription(&SubscriptionRecord {
                id: n_tw.sub_id.clone(),
                name: "TargetSub".into(),
                kind: SubscriptionKind::File,
                url_or_cmd: "sync://target".into(),
                ..Default::default()
            })
            .unwrap();
        let mut dst_tw = n_tw.clone();
        dst_tw.id = "dst-tw".into();
        let mut dst_jp = n_jp.clone();
        dst_jp.id = "dst-jp".into();
        dst_db.upsert_node(&dst_tw).unwrap();
        dst_db.upsert_node(&dst_jp).unwrap();

        let (created_count, warns) =
            merge_imported_groups_into_storage_with_sync_keys(&dst_db, &bundle, &HashMap::new())
                .unwrap();
        assert_eq!(created_count, 1);
        assert!(warns.is_empty(), "unexpected warns: {warns:?}");
        let imported = dst_db
            .list_multi_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.name == "台湾主线")
            .unwrap();
        assert_eq!(imported.member_node_ids, vec!["dst-tw", "dst-jp"]);
        assert_eq!(imported.fallback_member_node_ids, vec!["dst-jp"]);

        // Existing same-name group where `dst-jp` is ALREADY a local primary: merging an incoming
        // bundle that tags `n-jp` as fallback MUST NOT demote the existing local primary, while a
        // newly merged third node tagged as fallback IS recorded as fallback.
        let n_sg = sample_node_with_dialer(
            "n-sg",
            "SG-Fallback",
            "198.51.100.13",
            "00000000-0000-4000-8000-000000000013",
        );
        let mut dst_sg = n_sg.clone();
        dst_sg.id = "dst-sg".into();
        let merge_db = Storage::open_in_memory().unwrap();
        merge_db
            .upsert_subscription(&SubscriptionRecord {
                id: dst_tw.sub_id.clone(),
                name: "MergeSub".into(),
                kind: SubscriptionKind::File,
                url_or_cmd: "sync://merge".into(),
                ..Default::default()
            })
            .unwrap();
        merge_db.upsert_node(&dst_tw).unwrap();
        merge_db.upsert_node(&dst_jp).unwrap();
        merge_db.upsert_node(&dst_sg).unwrap();
        merge_db
            .upsert_multi_group(&MultiGroup {
                id: "local-g".into(),
                name: "台湾主线".into(),
                member_node_ids: vec!["dst-tw".into(), "dst-jp".into()],
                fallback_member_node_ids: Vec::new(),
                ..Default::default()
            })
            .unwrap();

        let incoming_bundle = build_share_groups_bundle(
            &[MultiGroup {
                id: "src-2".into(),
                name: "台湾主线".into(),
                member_node_ids: vec!["n-tw".into(), "n-jp".into(), "n-sg".into()],
                fallback_member_node_ids: vec!["n-jp".into(), "n-sg".into()],
                ..Default::default()
            }],
            &[n_tw, n_jp, n_sg],
            None,
            None,
        );
        let _ = merge_imported_groups_into_storage_with_sync_keys(
            &merge_db,
            &incoming_bundle,
            &HashMap::new(),
        )
        .unwrap();
        let merged = merge_db.get_multi_group("local-g").unwrap().unwrap();
        assert_eq!(merged.member_node_ids, vec!["dst-tw", "dst-jp", "dst-sg"]);
        assert_eq!(
            merged.fallback_member_node_ids,
            vec!["dst-sg"],
            "same-name merge must protect existing local primary `dst-jp` while keeping newly merged fallback `dst-sg`"
        );
    }
}
