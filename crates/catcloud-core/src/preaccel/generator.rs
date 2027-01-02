use crate::config::is_forbidden_domestic_probe_host;
use crate::error::{CatError, CatResult};
use crate::models::group::PreAccelRelay;
use crate::models::node::{HostRelayAffinity, ProxyNode, is_ipv6_only_node};
use crate::models::settings::{PreAccelConfig, PreAccelDispatchStrategy};
use crate::preaccel::schema::{
    PREACCEL_LB_GROUP_NAME, RelayProtocol, RelayValidationSeverity, normalize_relay_host_key,
    parse_server_ip, relays_support_ipv6, select_physical_host_relays, validate_relay,
};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Number, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use url::Url;

/// Mihomo `select` proxy group name serving as the unified `dialer-proxy` target.
pub const PREACCEL_SELECT_GROUP: &str = "⚡ 国内预加速入口";

/// Mihomo outer `fallback` proxy group name providing multi-cloud failover + `DIRECT` safety net.
pub const PREACCEL_FALLBACK_GROUP: &str = "🔄 预加速自动双活";

/// Re-export inner `load-balance` group name for multi-cloud physical host aggregation.
pub const PREACCEL_LB_GROUP: &str = PREACCEL_LB_GROUP_NAME;

/// Shared prefix for deduplicated per-host affinity fallback proxy groups.
/// Intentionally contains `"预加速"` so existing prefix/substring classifiers recognize it.
pub const PREACCEL_AFFINITY_GROUP_PREFIX: &str = "🎯 预加速亲和 · ";

/// Shared prefix for pre-compiled leave-one-out multi-cloud `load-balance` subpools emitted when
/// `N >= 3` physical hosts are active, allowing the runtime watchdog to quarantine one faulty
/// cloud via a zero-reload Controller `PUT` while the remaining `N - 1` healthy clouds continue
/// load-balancing without dropping healthy streams.
pub const PREACCEL_LB_AVOID_GROUP_PREFIX: &str = "⚖️ 预加速避让 · ";

/// Maximum physical cloud count for emitting pre-compiled leave-one-out LB avoidance subpools
/// (keeps YAML size bounded while covering typical 3–6 cloud deployments).
pub const PREACCEL_LB_AVOID_MAX_HOSTS: usize = 6;

/// Explicit Mihomo proxy-group health-check timeout (ms) preventing slow 5s default hangs when
/// a domestic cloud drops packets on port 443.
pub const PREACCEL_GROUP_PROBE_TIMEOUT_MS: u64 = 2500;

/// Build the canonical leave-one-out LB avoidance group name for `excluded_member`.
pub fn preaccel_lb_avoid_group_name(excluded_member: &str) -> String {
    format!("{PREACCEL_LB_AVOID_GROUP_PREFIX}{}", excluded_member.trim())
}

/// Return `true` when `name` is the primary multi-cloud LB group or a leave-one-out LB avoidance
/// subpool.
pub fn is_preaccel_lb_group_name(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed == PREACCEL_LB_GROUP || trimmed.starts_with(PREACCEL_LB_AVOID_GROUP_PREFIX)
}

/// Internal sentinel token representing overseas tunnels trapped on temporary degraded `DIRECT`
/// fallback inside `PREACCEL_SELECT_GROUP` / `PREACCEL_FALLBACK_GROUP`.
///
/// Kept distinct from bare `"DIRECT"` so control-entry guards (`is_control_proxy_entry` /
/// `is_preaccel_control_proxy_name`) continue rejecting bare `"DIRECT"` everywhere, guaranteeing
/// ordinary domestic `DIRECT` connections (QQ/WeChat, local services, domestic sites) can NEVER
/// be torn down accidentally.
pub const PREACCEL_DEGRADED_DIRECT_TOKEN: &str = "__catcloud_preaccel_degraded_direct__";

/// Return `true` when `name` refers to any CatCloud-managed pre-acceleration `dialer-proxy`
/// target group (global entry, fallback, load-balance, leave-one-out LB subpool, or per-host
/// affinity group).
pub fn is_preaccel_dialer_target(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed == PREACCEL_SELECT_GROUP
        || trimmed == PREACCEL_FALLBACK_GROUP
        || is_preaccel_lb_group_name(trimmed)
        || trimmed.starts_with(PREACCEL_AFFINITY_GROUP_PREFIX)
}

/// Return `true` when an active Mihomo connection's `chains` represents an overseas exit tunnel
/// stuck on degraded `DIRECT` fallback through the global pre-acceleration selector/fallback group.
///
/// Ordinary domestic `DIRECT` rules (e.g. `["DIRECT"]`, `["DIRECT", "Match"]`) NEVER traverse
/// `PREACCEL_SELECT_GROUP` or `PREACCEL_FALLBACK_GROUP`, so this predicate strictly isolates
/// degraded pre-acceleration tunnels.
pub fn is_preaccel_degraded_direct_chain(chains: &[String]) -> bool {
    let has_direct = chains.iter().any(|c| c.trim().eq_ignore_ascii_case("DIRECT"));
    if !has_direct {
        return false;
    }
    chains.iter().any(|c| {
        let trimmed = c.trim();
        trimmed == PREACCEL_SELECT_GROUP || trimmed == PREACCEL_FALLBACK_GROUP
    })
}

/// Return `true` when an active Mihomo connection's `chains` represents an overseas exit tunnel
/// stuck on degraded `DIRECT` fallback inside the exact per-host affinity group
/// `affinity_group_name`.
///
/// Strictly requires `affinity_group_name` to start with [`PREACCEL_AFFINITY_GROUP_PREFIX`] and
/// `chains` to contain BOTH `"DIRECT"` (case-insensitive) AND an exact match for
/// `affinity_group_name`. Ordinary domestic `DIRECT` rules and other affinity groups NEVER match.
pub fn is_affinity_group_degraded_direct_chain(
    chains: &[String],
    affinity_group_name: &str,
) -> bool {
    let target = affinity_group_name.trim();
    if !target.starts_with(PREACCEL_AFFINITY_GROUP_PREFIX) {
        return false;
    }
    let has_direct = chains.iter().any(|c| c.trim().eq_ignore_ascii_case("DIRECT"));
    if !has_direct {
        return false;
    }
    chains.iter().any(|c| c.trim() == target)
}

/// Human-readable display label for drained relay tokens in user-facing `[国内提速]` event logs.
pub fn format_preaccel_drain_target_label(name: &str) -> &str {
    let trimmed = name.trim();
    if trimmed == PREACCEL_DEGRADED_DIRECT_TOKEN {
        "临时降级 DIRECT"
    } else {
        trimmed
    }
}

/// Unified pre-acceleration target decision for a single business proxy node.
#[derive(Debug, Clone)]
pub enum NodePreAccelTarget<'a> {
    /// Do not attach a pre-acceleration `dialer-proxy`.
    None {
        skipped_ipv6: bool,
        skipped_443_native: bool,
    },
    /// Attach the global `PREACCEL_SELECT_GROUP`.
    GlobalSelect,
    /// Attach a deduplicated per-host affinity fallback group backed by these ordered enabled relays.
    AffinityRelays(Vec<&'a PreAccelRelay>),
}

/// Resolve the ordered enabled affinity relays for raw node fields (`affinity_relay_ids`,
/// `is_ipv6_only`, `preaccel_override`) intersected with `enabled_relays`.
///
/// Orders non-degraded relays ahead of degraded ones, preserving `(priority ASC, id ASC)` within
/// each tier. Respects the IPv6-only node guard unless `preaccel_override == Some(true)`.
pub fn resolve_effective_affinity_relays_for_fields<'a>(
    affinity_relay_ids: &[String],
    is_ipv6_only: bool,
    preaccel_override: Option<bool>,
    enabled_relays: &'a [PreAccelRelay],
) -> Vec<&'a PreAccelRelay> {
    if affinity_relay_ids.is_empty() || enabled_relays.is_empty() {
        return Vec::new();
    }
    let allowed_ids: HashSet<&str> = affinity_relay_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed_ids.is_empty() {
        return Vec::new();
    }

    let require_ipv6 = is_ipv6_only && preaccel_override != Some(true);
    let mut healthy: Vec<&'a PreAccelRelay> = Vec::new();
    let mut degraded: Vec<&'a PreAccelRelay> = Vec::new();

    for relay in enabled_relays {
        if !relay.enabled || !allowed_ids.contains(relay.id.as_str()) {
            continue;
        }
        if require_ipv6 && !relay.supports_ipv6 {
            continue;
        }
        if is_relay_degraded_in_pool(relay, enabled_relays) {
            degraded.push(relay);
        } else {
            healthy.push(relay);
        }
    }

    healthy.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    degraded.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    healthy.extend(degraded);
    healthy
}

/// Resolve the ordered enabled affinity relays for `node`, checking an optional explicit
/// `host_affinities` map first and falling back to `node.affinity_relay_ids`.
pub fn resolve_effective_affinity_relays<'a>(
    node: &ProxyNode,
    enabled_relays: &'a [PreAccelRelay],
    host_affinities: Option<&HashMap<String, HostRelayAffinity>>,
) -> Vec<&'a PreAccelRelay> {
    if node.has_effective_chain_dialer() {
        return Vec::new();
    }
    let host_key = normalize_relay_host_key(&node.server);
    let ids_slice: &[String] = host_affinities
        .and_then(|map| map.get(&host_key))
        .map(|aff| aff.relay_ids.as_slice())
        .unwrap_or(node.affinity_relay_ids.as_slice());
    resolve_effective_affinity_relays_for_fields(
        ids_slice,
        is_ipv6_only_node(node),
        node.preaccel_override,
        enabled_relays,
    )
}

/// Shared single-source-of-truth decision for whether a node binds an affinity relay group,
/// the global `PREACCEL_SELECT_GROUP`, or no `dialer-proxy`.
///
/// Strictly preserves `entry_is_cn = 2` (`entry_direct_verified == true`) as a safe fallback
/// when affinity relays are disabled/removed: whenever the enabled affinity intersection is
/// non-empty, affinity takes precedence over `entry_direct_verified` without ever wiping it.
pub fn resolve_node_preaccel_target<'a>(
    node: &ProxyNode,
    skip_443_native: bool,
    enabled_relays: &'a [PreAccelRelay],
    host_affinities: Option<&HashMap<String, HostRelayAffinity>>,
) -> NodePreAccelTarget<'a> {
    if !node.enabled || enabled_relays.is_empty() || node.has_effective_chain_dialer() {
        return NodePreAccelTarget::None {
            skipped_ipv6: false,
            skipped_443_native: false,
        };
    }
    if node.preaccel_override == Some(false) {
        return NodePreAccelTarget::None {
            skipped_ipv6: false,
            skipped_443_native: false,
        };
    }
    if node.preaccel_override != Some(true)
        && (!node.preaccel_eligible || node.is_udp_only_transport())
    {
        return NodePreAccelTarget::None {
            skipped_ipv6: false,
            skipped_443_native: false,
        };
    }

    let skip_native_geoip_cn_443 = skip_443_native
        && node.is_443_native
        && node.entry_is_cn == Some(true)
        && !node.entry_direct_verified
        && node.preaccel_override != Some(true);

    if !skip_native_geoip_cn_443 {
        let aff_relays = resolve_effective_affinity_relays(node, enabled_relays, host_affinities);
        if !aff_relays.is_empty() {
            return NodePreAccelTarget::AffinityRelays(aff_relays);
        }
    }

    let wants_global = node.should_apply_preaccel(skip_443_native);
    let relays_ipv6 = relays_support_ipv6(enabled_relays);
    let skip_for_ipv6 =
        wants_global && !relays_ipv6 && is_ipv6_only_node(node) && node.preaccel_override != Some(true);

    if wants_global && !skip_for_ipv6 {
        NodePreAccelTarget::GlobalSelect
    } else {
        let skipped_443_native = !skip_for_ipv6
            && skip_443_native
            && node.is_443_native
            && (node.entry_is_cn == Some(true) || node.entry_direct_verified)
            && node.preaccel_override.is_none();
        NodePreAccelTarget::None {
            skipped_ipv6: skip_for_ipv6,
            skipped_443_native,
        }
    }
}

/// Expand primary affinity relays into a 4-tier concrete relay fallback sequence (prior to the
/// terminal Tier 5 `"DIRECT"` safety net appended by [`AffinityGroupPoolBuilder`]):
///
/// - **Tier 1**: original affinity relays (`primary_affinity_relays`, preserving healthy-before-degraded
///   and `(priority ASC, id ASC)` so the head relay and default group name never change);
/// - **Tier 2**: cross-physical-host enabled healthy relays (strictly excluding falsified physical
///   hosts `host ∈ tested_relay_hosts && host ∉ affinity_physical_hosts`, enforcing `require_ipv6`,
///   sorted by `(priority ASC, id ASC)`);
/// - **Tier 3**: same-physical-host other-protocol enabled healthy relays (enforcing `require_ipv6`,
///   sorted by `(priority ASC, id ASC)`);
/// - **Tier 4**: remaining non-falsified enabled degraded relays (enforcing `require_ipv6`, sorted
///   by `(priority ASC, id ASC)`).
///
/// Never nests `PREACCEL_LB_GROUP_NAME` or any other proxy group.
pub fn expand_affinity_fallback_relays<'a>(
    primary_affinity_relays: &[&'a PreAccelRelay],
    enabled_relays: &'a [PreAccelRelay],
    require_ipv6: bool,
    tested_relay_hosts: Option<&[String]>,
) -> Vec<&'a PreAccelRelay> {
    let mut ordered: Vec<&'a PreAccelRelay> = Vec::with_capacity(enabled_relays.len().max(primary_affinity_relays.len()));
    let mut seen_ids: HashSet<&str> = HashSet::new();
    let mut affinity_physical_hosts: HashSet<String> = HashSet::new();

    for &relay in primary_affinity_relays {
        if !relay.enabled {
            continue;
        }
        if seen_ids.insert(relay.id.as_str()) {
            ordered.push(relay);
            let hk = normalize_relay_host_key(&relay.server);
            if !hk.is_empty() {
                affinity_physical_hosts.insert(hk);
            }
        }
    }
    if ordered.is_empty() {
        return ordered;
    }

    let falsified_hosts: HashSet<String> = tested_relay_hosts
        .map(|hosts| {
            hosts
                .iter()
                .map(|h| normalize_relay_host_key(h))
                .filter(|h| !h.is_empty() && !affinity_physical_hosts.contains(h))
                .collect()
        })
        .unwrap_or_default();

    let mut tier2_cross_host_healthy: Vec<&'a PreAccelRelay> = Vec::new();
    let mut tier3_same_host_healthy: Vec<&'a PreAccelRelay> = Vec::new();
    let mut tier4_degraded: Vec<&'a PreAccelRelay> = Vec::new();

    for relay in enabled_relays {
        if !relay.enabled || seen_ids.contains(relay.id.as_str()) {
            continue;
        }
        if require_ipv6 && !relay.supports_ipv6 {
            continue;
        }
        let host_key = normalize_relay_host_key(&relay.server);
        if !host_key.is_empty() && falsified_hosts.contains(&host_key) {
            continue;
        }
        if is_relay_degraded_in_pool(relay, enabled_relays) {
            tier4_degraded.push(relay);
        } else if !host_key.is_empty() && affinity_physical_hosts.contains(&host_key) {
            tier3_same_host_healthy.push(relay);
        } else {
            tier2_cross_host_healthy.push(relay);
        }
    }

    let sort_by_prio = |list: &mut Vec<&'a PreAccelRelay>| {
        list.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    };
    sort_by_prio(&mut tier2_cross_host_healthy);
    sort_by_prio(&mut tier3_same_host_healthy);
    sort_by_prio(&mut tier4_degraded);

    for relay in tier2_cross_host_healthy
        .into_iter()
        .chain(tier3_same_host_healthy)
        .chain(tier4_degraded)
    {
        if seen_ids.insert(relay.id.as_str()) {
            ordered.push(relay);
        }
    }

    ordered
}

/// Deduplicating builder for per-host affinity Mihomo `fallback` proxy groups.
///
/// Callers pre-populate `reserved_names` with all user multi-group names, proxy names, and
/// reserved Mihomo names so affinity group names never collide with any existing target.
#[derive(Debug, Default)]
pub struct AffinityGroupPoolBuilder {
    key_to_group_name: HashMap<Vec<String>, String>,
    group_names: Vec<String>,
    group_yamls: Vec<Value>,
}

impl AffinityGroupPoolBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocate or reuse a deduplicated `fallback` group for `relays` expanded with 5-tier
    /// cross-physical-host / same-host backup failover relays (strictly concrete relay proxy names
    /// ending in `"DIRECT"`, never nesting `PREACCEL_LB_GROUP_NAME` or another proxy group).
    #[allow(clippy::too_many_arguments)]
    pub fn allocate_group_for_relays_with_failover(
        &mut self,
        relays: &[&PreAccelRelay],
        enabled_relays: &[PreAccelRelay],
        require_ipv6: bool,
        tested_relay_hosts: Option<&[String]>,
        relay_id_to_name: &HashMap<String, String>,
        probe_url: &str,
        interval_sec: u64,
        reserved_names: &mut HashSet<String>,
    ) -> Option<String> {
        let expanded = expand_affinity_fallback_relays(
            relays,
            enabled_relays,
            require_ipv6,
            tested_relay_hosts,
        );
        self.allocate_group_for_relays(
            &expanded,
            relay_id_to_name,
            probe_url,
            interval_sec,
            reserved_names,
        )
    }

    /// Allocate or reuse a deduplicated `fallback` group for the ordered `relays` slice.
    pub fn allocate_group_for_relays(
        &mut self,
        relays: &[&PreAccelRelay],
        relay_id_to_name: &HashMap<String, String>,
        probe_url: &str,
        interval_sec: u64,
        reserved_names: &mut HashSet<String>,
    ) -> Option<String> {
        let mut ordered_ids: Vec<String> = Vec::with_capacity(relays.len());
        let mut member_names: Vec<String> = Vec::with_capacity(relays.len() + 1);
        let mut seen_names: HashSet<String> = HashSet::new();

        for relay in relays {
            if let Some(proxy_name) = relay_id_to_name.get(&relay.id) {
                if !proxy_name.eq_ignore_ascii_case("DIRECT")
                    && seen_names.insert(proxy_name.clone())
                {
                    ordered_ids.push(relay.id.clone());
                    member_names.push(proxy_name.clone());
                }
            }
        }
        if ordered_ids.is_empty() {
            return None;
        }
        if let Some(existing) = self.key_to_group_name.get(&ordered_ids) {
            return Some(existing.clone());
        }

        let head_label = member_names
            .first()
            .map(String::as_str)
            .unwrap_or("专线");
        let base_name = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}{head_label}");
        let group_name = if reserved_names.insert(base_name.clone()) {
            base_name
        } else {
            let mut suffix = 2usize;
            loop {
                let candidate = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}{head_label} ({suffix})");
                if reserved_names.insert(candidate.clone()) {
                    break candidate;
                }
                suffix += 1;
            }
        };

        member_names.push("DIRECT".to_string());
        let clamped_interval = interval_sec.clamp(20, 300);
        let yaml = build_named_fallback_group_yaml(
            &group_name,
            &member_names,
            probe_url.trim(),
            clamped_interval,
        );
        self.key_to_group_name.insert(ordered_ids, group_name.clone());
        self.group_names.push(group_name.clone());
        self.group_yamls.push(yaml);
        Some(group_name)
    }

    pub fn group_names(&self) -> &[String] {
        &self.group_names
    }

    pub fn into_groups(self) -> Vec<Value> {
        self.group_yamls
    }
}

/// Identify probe-verified direct fallback hosts (`entry_is_cn = 2`) that currently lack an active
/// enabled affinity relay and have at least one enabled, non-degraded relay physical host that was
/// not yet tested in `tested_relay_hosts`.
pub fn list_direct_hosts_eligible_for_relay_reprobe(
    direct_verified_hosts: &[String],
    affinities: &HashMap<String, HostRelayAffinity>,
    enabled_relays: &[PreAccelRelay],
) -> Vec<String> {
    let active_healthy_relays: Vec<&PreAccelRelay> = enabled_relays
        .iter()
        .filter(|r| r.enabled && !is_relay_degraded_in_pool(r, enabled_relays))
        .collect();
    if direct_verified_hosts.is_empty() || active_healthy_relays.is_empty() {
        return Vec::new();
    }

    let enabled_relay_ids: HashSet<&str> = enabled_relays
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.id.as_str())
        .collect();
    let active_physical_hosts: HashSet<String> = active_healthy_relays
        .iter()
        .map(|r| normalize_relay_host_key(&r.server))
        .filter(|h| !h.is_empty())
        .collect();
    if active_physical_hosts.is_empty() {
        return Vec::new();
    }

    let mut eligible = Vec::new();
    let mut seen = HashSet::new();
    for raw_host in direct_verified_hosts {
        let host_key = normalize_relay_host_key(raw_host);
        if host_key.is_empty() || !seen.insert(host_key.clone()) {
            continue;
        }
        if let Some(aff) = affinities.get(&host_key) {
            // Already has an active enabled affinity relay -> no longer stuck on direct fallback.
            if aff
                .relay_ids
                .iter()
                .any(|rid| enabled_relay_ids.contains(rid.as_str()))
            {
                continue;
            }
            let tested_set: HashSet<String> = aff
                .tested_relay_hosts
                .iter()
                .map(|h| normalize_relay_host_key(h))
                .filter(|h| !h.is_empty())
                .collect();
            let has_untested_host = active_physical_hosts
                .iter()
                .any(|h| !tested_set.contains(h));
            if has_untested_host {
                eligible.push(host_key);
            }
        } else {
            // Legacy `entry_is_cn = 2` host with no recorded `tested_relay_hosts` yet:
            // eligible once at least 2 distinct physical relay hosts exist in the pool.
            if active_physical_hosts.len() >= 2 {
                eligible.push(host_key);
            }
        }
    }
    eligible.sort();
    eligible
}

/// Primary domestic HTTPS 204 health-check URL (Huawei Cloud) for Mihomo proxy groups.
pub const DEFAULT_DOMESTIC_204_PRIMARY: &str =
    "https://connectivitycheck.platform.hicloud.com/generate_204";

/// Secondary domestic HTTPS 204 health-check URL (Xiaomi MIUI) for Mihomo proxy groups.
pub const DEFAULT_DOMESTIC_204_FALLBACK: &str = "https://connect.rom.miui.com/generate_204";

/// Plaintext non-443 domestic HTTP 204 primary URL reserved for WinDivert dataplane
/// self-tests and campus captive-portal detection.
pub const DEFAULT_DOMESTIC_HTTP_204_PRIMARY: &str =
    "http://connectivitycheck.platform.hicloud.com/generate_204";

/// Plaintext non-443 domestic HTTP 204 fallback URL reserved for WinDivert dataplane
/// self-tests and campus captive-portal detection.
pub const DEFAULT_DOMESTIC_HTTP_204_FALLBACK: &str = "http://connect.rom.miui.com/generate_204";

/// Additional overseas captive/probe endpoints disallowed for domestic pre-acceleration probes.
const EXTRA_FORBIDDEN_OVERSEAS_PROBE_SUFFIXES: &[&str] = &[
    "captive.apple.com",
    "detectportal.firefox.com",
    "connectivitycheck.android.com",
    "msftconnecttest.com",
    "msftncsi.com",
];

/// Minimum healthy end-to-end bandwidth (Mbps) measured through an overseas reference node.
pub const RELAY_E2E_MIN_MBPS: f64 = 3.0;

/// Severe directional collapse floor (Mbps) used by shared batch reference-node anomaly guards.
pub const RELAY_BATCH_COLLAPSE_FLOOR_MBPS: f64 = 1.0;

/// End-to-end throughput floor (Mbps) below which a domestic relay is considered hard-collapsed
/// (including explicit `0.0` failed speed sentinels) and must immediately drain stale tunnels.
pub const RELAY_E2E_COLLAPSE_MBPS: f64 = RELAY_BATCH_COLLAPSE_FLOOR_MBPS;

/// Single-hop direct throughput floor (Mbps) below which a domestic relay without E2E metrics is
/// considered hard-collapsed.
pub const RELAY_DIRECT_COLLAPSE_MBPS: f64 = RELAY_BATCH_COLLAPSE_FLOOR_MBPS;

/// Single-relay observation fed into [`evaluate_relay_batch_reference_health`] so CLI speed tests,
/// desktop manual benchmarks, and background staggered maintenance share one authoritative guard
/// against condemning healthy domestic relays when the shared overseas reference node is broken,
/// returning HTTP 403/5xx, one-way dead, or severely ceiling-throttled.
#[derive(Debug, Clone, PartialEq)]
pub struct RelayBatchSpeedObservation {
    /// True when direct connectivity to the domestic relay itself succeeded (valid direct RTT,
    /// direct single-hop speed, or valid chain handshake latency).
    pub direct_ok: bool,
    /// True when the end-to-end two-hop speed probe produced at least one valid positive speed.
    pub chain_ok: bool,
    pub chain_up_mbps: Option<f64>,
    pub chain_down_mbps: Option<f64>,
    /// True when the two-hop probe failed specifically with an upstream/target HTTP status code
    /// error (e.g. `403`, `429`, `5xx`), indicating exit-IP rejection rather than relay outage.
    pub chain_http_status_error: bool,
}

/// Batch adjudication verdict produced by [`evaluate_relay_batch_reference_health`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayBatchReferenceVerdict {
    pub reference_suspect: bool,
    pub reason: Option<&'static str>,
}

/// Parse a 3-digit HTTP status code right after known status prefixes (`http status `,
/// `status code `, `status `) and return `true` when it is `403`, `429`, or `5xx` (`500..=599`).
/// Enforces digit boundaries so substrings like `status 5000ms` never falsely match.
pub fn is_likely_upstream_http_status_error(err: Option<&str>) -> bool {
    let Some(raw) = err else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for prefix in ["http status ", "status code ", "status "] {
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(prefix) {
            let start = search_from + pos + prefix.len();
            if start + 3 <= bytes.len()
                && bytes[start..start + 3].iter().all(u8::is_ascii_digit)
                && !bytes.get(start + 3).is_some_and(u8::is_ascii_digit)
            {
                if let Ok(code) = lower[start..start + 3].parse::<u16>() {
                    if code == 403 || code == 429 || (500..=599).contains(&code) {
                        return true;
                    }
                }
            }
            search_from = start;
        }
    }
    false
}

/// Return `true` when an individual relay observation failed BOTH direct reachability and
/// two-hop connectivity with no upstream HTTP status rejection — meaning the relay itself is
/// genuinely unreachable and must NOT be whitewashed when a batch verdict flags the shared
/// overseas reference node as suspect.
pub fn is_relay_observation_individually_dead(obs: &RelayBatchSpeedObservation) -> bool {
    !obs.direct_ok && !obs.chain_ok && !obs.chain_http_status_error
}

/// Evaluate a two-hop domestic-relay speed batch to determine whether the shared overseas
/// reference node (or host uplink ceiling) is suspect rather than every domestic relay failing:
/// - Single-relay batches (`len == 1`) ONLY flag suspect when direct connectivity passed AND
///   the overseas exit explicitly returned an upstream HTTP rejection (`403`/`429`/`5xx`);
///   timeouts or low speeds on a single relay never suppress failure.
/// - Multi-relay batches (`len >= 2`):
///   - All relays failed E2E (`!any_chain_ok`) while at least 1 relay has healthy direct
///     connectivity OR at least 2 relays hit upstream HTTP rejections (`403`/`429`/`5xx`) => suspect.
///   - Directional collapse and shared low-speed ceiling are evaluated STRICTLY across reachable
///     relays (`direct_ok || chain_ok`, count >= 2) so an individually dead relay (`direct_ok ==
///     false`) never contaminates healthy/reachable peers.
/// - Never suppresses genuine total relay outage (`direct_ok == false` across all relays and no
///   upstream HTTP status errors).
pub fn evaluate_relay_batch_reference_health(
    observations: &[RelayBatchSpeedObservation],
) -> RelayBatchReferenceVerdict {
    if observations.is_empty() {
        return RelayBatchReferenceVerdict {
            reference_suspect: false,
            reason: None,
        };
    }
    if observations.len() == 1 {
        let obs = &observations[0];
        if obs.direct_ok && !obs.chain_ok && obs.chain_http_status_error {
            return RelayBatchReferenceVerdict {
                reference_suspect: true,
                reason: Some("single_relay_upstream_http_rejected"),
            };
        }
        return RelayBatchReferenceVerdict {
            reference_suspect: false,
            reason: None,
        };
    }

    let any_chain_ok = observations.iter().any(|o| o.chain_ok);
    let reachable: Vec<&RelayBatchSpeedObservation> = observations
        .iter()
        .filter(|o| o.direct_ok || o.chain_ok)
        .collect();
    let direct_ok_count = reachable.len();
    let http_status_err_count = observations
        .iter()
        .filter(|o| !o.chain_ok && o.chain_http_status_error)
        .count();

    if !any_chain_ok && (direct_ok_count >= 1 || http_status_err_count >= 2) {
        return RelayBatchReferenceVerdict {
            reference_suspect: true,
            reason: Some(if http_status_err_count >= 2 {
                "all_relays_upstream_http_rejected"
            } else {
                "all_relays_e2e_failed_with_direct_alive"
            }),
        };
    }

    if direct_ok_count >= 2 {
        let any_up_healthy = reachable
            .iter()
            .any(|o| o.chain_up_mbps.is_some_and(|v| v.is_finite() && v >= RELAY_E2E_MIN_MBPS));
        let any_down_healthy = reachable
            .iter()
            .any(|o| o.chain_down_mbps.is_some_and(|v| v.is_finite() && v >= RELAY_E2E_MIN_MBPS));
        let any_up_collapsed = reachable.iter().any(|o| {
            o.chain_up_mbps
                .is_none_or(|v| !v.is_finite() || v < RELAY_BATCH_COLLAPSE_FLOOR_MBPS)
        });
        let any_down_collapsed = reachable.iter().any(|o| {
            o.chain_down_mbps
                .is_none_or(|v| !v.is_finite() || v < RELAY_BATCH_COLLAPSE_FLOOR_MBPS)
        });

        if (!any_up_healthy && any_up_collapsed) || (!any_down_healthy && any_down_collapsed) {
            return RelayBatchReferenceVerdict {
                reference_suspect: true,
                reason: Some("reference_directional_collapse"),
            };
        }

        if !any_up_healthy && !any_down_healthy {
            return RelayBatchReferenceVerdict {
                reference_suspect: true,
                reason: Some("reference_low_speed_ceiling"),
            };
        }
    }

    RelayBatchReferenceVerdict {
        reference_suspect: false,
        reason: None,
    }
}

/// Minimum healthy single-hop upload bandwidth (Mbps) when no end-to-end record exists.
pub const RELAY_DIRECT_MIN_UP_MBPS: f64 = 3.0;

/// Minimum healthy single-hop download bandwidth (Mbps) when no end-to-end record exists.
pub const RELAY_DIRECT_MIN_DOWN_MBPS: f64 = 2.0;

/// Domestic relay RTT threshold (ms) considered severely degraded when a healthy low-latency
/// relay (`< RELAY_HEALTHY_LATENCY_REF_MS`) exists in the same pool.
pub const RELAY_HIGH_LATENCY_DEGRADED_MS: f64 = 100.0;

/// Healthy domestic relay RTT reference ceiling (ms) used for relative high-latency comparison.
pub const RELAY_HEALTHY_LATENCY_REF_MS: f64 = 60.0;

#[inline]
fn valid_positive_metric(val: Option<f64>) -> Option<f64> {
    val.filter(|&v| v.is_finite() && v > 0.0)
}

/// Accept non-negative finite throughput values so explicit `Some(0.0)` written by a failed
/// speed benchmark is recognized as zero-throughput collapse (degraded), while untested `None`
/// (or NaN / negative invalid values) stays ignored and is NEVER falsely flagged degraded.
#[inline]
fn valid_measured_throughput(val: Option<f64>) -> Option<f64> {
    val.filter(|&v| v.is_finite() && v >= 0.0)
}

/// Determine whether a domestic pre-acceleration relay exhibits severe throughput degradation.
///
/// Design safeguards against false positives:
/// - Untested relays (all throughput metrics `None` or invalid negative/NaN) are NEVER marked degraded.
/// - Explicit `Some(0.0)` throughput (written when a speed test explicitly fails / collapses to zero)
///   IS recognized as degraded so dead relays are immediately demoted without altering DB schemas.
/// - Actual two-hop end-to-end bandwidth (`last_up_mbps` / legacy `last_mbps`, `last_down_mbps`)
///   takes strict precedence over single-hop theoretical throughput (`last_direct_up_mbps`,
///   `last_direct_down_mbps`). When end-to-end speeds are healthy (e.g. `31/57 Mbps`), cross-border
///   single-hop Cloudflare throttling (e.g. `0.7 Mbps`) will NOT trigger a false positive.
/// - End-to-end `last_up_mbps < 3.0` or `last_down_mbps < 3.0` => degraded.
/// - Without end-to-end records, `last_direct_up_mbps < 3.0` or `last_direct_down_mbps < 2.0` => degraded.
/// Resolve effective E2E `(up, down)` speeds without allowing legacy single-hop `last_mbps`
/// compatibility writes (when both explicit E2E columns are absent while direct-hop metrics exist)
/// to masquerade as E2E upload and mask degraded single-hop direct metrics.
fn resolve_effective_e2e_speeds(relay: &PreAccelRelay) -> (Option<f64>, Option<f64>) {
    let explicit_up = valid_measured_throughput(relay.last_up_mbps);
    let explicit_down = valid_measured_throughput(relay.last_down_mbps);
    let has_direct = valid_measured_throughput(relay.last_direct_up_mbps).is_some()
        || valid_measured_throughput(relay.last_direct_down_mbps).is_some();
    let has_e2e_ref = relay
        .last_speed_ref_node
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let legacy_up =
        if explicit_up.is_some() || explicit_down.is_some() || has_e2e_ref || !has_direct {
            valid_measured_throughput(relay.last_mbps)
        } else {
            None
        };
    (explicit_up.or(legacy_up), explicit_down)
}

pub fn is_relay_throughput_degraded(relay: &PreAccelRelay) -> bool {
    let (e2e_up, e2e_down) = resolve_effective_e2e_speeds(relay);

    if e2e_up.is_some() || e2e_down.is_some() {
        return e2e_up.is_some_and(|v| v < RELAY_E2E_MIN_MBPS)
            || e2e_down.is_some_and(|v| v < RELAY_E2E_MIN_MBPS);
    }

    let direct_up = valid_measured_throughput(relay.last_direct_up_mbps);
    let direct_down = valid_measured_throughput(relay.last_direct_down_mbps);
    direct_up.is_some_and(|v| v < RELAY_DIRECT_MIN_UP_MBPS)
        || direct_down.is_some_and(|v| v < RELAY_DIRECT_MIN_DOWN_MBPS)
}

/// Determine whether a domestic pre-acceleration relay exhibits severe throughput collapse
/// (`< 1.0 Mbps`, including explicit `0.0` failed speed sentinels) that requires immediate zombie
/// connection teardown rather than graceful draining.
///
/// Mirrors [`is_relay_throughput_degraded`]: actual two-hop E2E metrics strictly supersede
/// single-hop direct measurements, and untested (`None`/invalid) relays never trigger collapse.
pub fn is_relay_throughput_collapsed(relay: &PreAccelRelay) -> bool {
    let (e2e_up, e2e_down) = resolve_effective_e2e_speeds(relay);

    if e2e_up.is_some() || e2e_down.is_some() {
        return e2e_up.is_some_and(|v| v < RELAY_E2E_COLLAPSE_MBPS)
            || e2e_down.is_some_and(|v| v < RELAY_E2E_COLLAPSE_MBPS);
    }

    let direct_up = valid_measured_throughput(relay.last_direct_up_mbps);
    let direct_down = valid_measured_throughput(relay.last_direct_down_mbps);
    direct_up.is_some_and(|v| v < RELAY_DIRECT_COLLAPSE_MBPS)
        || direct_down.is_some_and(|v| v < RELAY_DIRECT_COLLAPSE_MBPS)
}

/// Pool-aware hard-degradation predicate combining throughput collapse (`< 1.0 Mbps` / `0.0`
/// sentinel) and relative high-latency anomaly (`>= 100 ms` vs `< 60 ms` healthy peer).
pub fn is_relay_hard_degraded_in_pool(relay: &PreAccelRelay, relays: &[PreAccelRelay]) -> bool {
    is_relay_throughput_collapsed(relay) || is_relay_high_latency_degraded(relay, relays)
}

/// Return `true` ONLY when `relay` is degraded solely by moderate, non-collapsed throughput
/// with positive evidence of BOTH:
/// 1. Valid low domestic latency (`last_probe_ms` present and `< RELAY_HIGH_LATENCY_DEGRADED_MS`
///    = `100 ms`), never failing open when RTT is missing or high without a `< 60 ms` peer;
/// 2. Explicit bidirectional non-collapsed coverage (`>= 1.0 Mbps` on BOTH upload and download in
///    the active metric tier, explicit E2E `last_up_mbps` + `last_down_mbps` if present else
///    direct-hop), preventing a missing direction or legacy `last_mbps` from masquerading as
///    non-collapsed.
///
/// Switching away from such a relay can route new dials to a healthier backup while letting
/// existing healthy streams drain gracefully instead of force-closing them with unexpected EOF.
pub fn is_relay_soft_throughput_degraded_only(
    relay: &PreAccelRelay,
    relays: &[PreAccelRelay],
) -> bool {
    if !is_relay_throughput_degraded(relay) || is_relay_hard_degraded_in_pool(relay, relays) {
        return false;
    }
    let has_low_latency =
        valid_positive_metric(relay.last_probe_ms).is_some_and(|ms| ms < RELAY_HIGH_LATENCY_DEGRADED_MS);
    if !has_low_latency {
        return false;
    }
    let explicit_e2e_up = valid_measured_throughput(relay.last_up_mbps);
    let explicit_e2e_down = valid_measured_throughput(relay.last_down_mbps);
    if explicit_e2e_up.is_some() || explicit_e2e_down.is_some() {
        return explicit_e2e_up.is_some_and(|v| v >= RELAY_E2E_COLLAPSE_MBPS)
            && explicit_e2e_down.is_some_and(|v| v >= RELAY_E2E_COLLAPSE_MBPS);
    }
    let direct_up = valid_measured_throughput(relay.last_direct_up_mbps);
    let direct_down = valid_measured_throughput(relay.last_direct_down_mbps);
    direct_up.is_some_and(|v| v >= RELAY_DIRECT_COLLAPSE_MBPS)
        && direct_down.is_some_and(|v| v >= RELAY_DIRECT_COLLAPSE_MBPS)
}

/// Determine whether `relay` suffers severe high latency (`>= 100.0 ms`) compared against at least
/// one other enabled, non-throughput-degraded relay in `relays` with RTT `< 60.0 ms`.
pub fn is_relay_high_latency_degraded(relay: &PreAccelRelay, relays: &[PreAccelRelay]) -> bool {
    let Some(rtt_ms) = valid_positive_metric(relay.last_probe_ms) else {
        return false;
    };
    if rtt_ms < RELAY_HIGH_LATENCY_DEGRADED_MS {
        return false;
    }
    relays.iter().any(|other| {
        other.enabled
            && other.id != relay.id
            && !is_relay_throughput_degraded(other)
            && valid_positive_metric(other.last_probe_ms)
                .is_some_and(|ms| ms < RELAY_HEALTHY_LATENCY_REF_MS)
    })
}

/// Pool-aware degradation check combining throughput collapse and relative high-latency anomaly.
pub fn is_relay_degraded_in_pool(relay: &PreAccelRelay, relays: &[PreAccelRelay]) -> bool {
    is_relay_throughput_degraded(relay) || is_relay_high_latency_degraded(relay, relays)
}

/// Format a concise human-readable Chinese reason describing why `relay` is degraded in `relays`.
pub fn describe_relay_degradation_reason(
    relay: &PreAccelRelay,
    relays: &[PreAccelRelay],
) -> Option<String> {
    let mut reasons: Vec<String> = Vec::new();
    let (e2e_up, e2e_down) = resolve_effective_e2e_speeds(relay);

    if e2e_up.is_some() || e2e_down.is_some() {
        if let Some(u) = e2e_up.filter(|&v| v < RELAY_E2E_MIN_MBPS) {
            if u == 0.0 {
                reasons.push("端到端上行实测失败 (0.00 Mbps)".to_string());
            } else {
                reasons.push(format!(
                    "端到端上行 {u:.2} Mbps (< {RELAY_E2E_MIN_MBPS:.1} Mbps)"
                ));
            }
        }
        if let Some(d) = e2e_down.filter(|&v| v < RELAY_E2E_MIN_MBPS) {
            if d == 0.0 {
                reasons.push("端到端下行实测失败 (0.00 Mbps)".to_string());
            } else {
                reasons.push(format!(
                    "端到端下行 {d:.2} Mbps (< {RELAY_E2E_MIN_MBPS:.1} Mbps)"
                ));
            }
        }
    } else {
        if let Some(u) = valid_measured_throughput(relay.last_direct_up_mbps)
            .filter(|&v| v < RELAY_DIRECT_MIN_UP_MBPS)
        {
            if u == 0.0 {
                reasons.push("单跳直连上行实测失败 (0.00 Mbps)".to_string());
            } else {
                reasons.push(format!(
                    "单跳直连上行 {u:.2} Mbps (< {RELAY_DIRECT_MIN_UP_MBPS:.1} Mbps)"
                ));
            }
        }
        if let Some(d) = valid_measured_throughput(relay.last_direct_down_mbps)
            .filter(|&v| v < RELAY_DIRECT_MIN_DOWN_MBPS)
        {
            if d == 0.0 {
                reasons.push("单跳直连下行实测失败 (0.00 Mbps)".to_string());
            } else {
                reasons.push(format!(
                    "单跳直连下行 {d:.2} Mbps (< {RELAY_DIRECT_MIN_DOWN_MBPS:.1} Mbps)"
                ));
            }
        }
    }

    if is_relay_high_latency_degraded(relay, relays)
        && let Some(rtt) = valid_positive_metric(relay.last_probe_ms)
    {
        reasons.push(format!(
            "国内延迟 {rtt:.1} ms (>= {RELAY_HIGH_LATENCY_DEGRADED_MS:.0} ms，同池存在 < {RELAY_HEALTHY_LATENCY_REF_MS:.0} ms 健康备线)"
        ));
    }

    if reasons.is_empty() {
        None
    } else {
        Some(reasons.join("；"))
    }
}

/// Rank healthy relays strictly by user-configured `priority ASC` first so stale historical speed
/// metrics on lower-priority relays never hijack higher-priority healthy relays. Equal priorities
/// tie-break by measured throughput/latency quality, then `id ASC`.
pub fn cmp_healthy_relays(a: &PreAccelRelay, b: &PreAccelRelay) -> std::cmp::Ordering {
    match a.priority.cmp(&b.priority) {
        std::cmp::Ordering::Equal => {}
        ord => return ord,
    }

    fn classify(r: &PreAccelRelay) -> (u8, f64, f64) {
        let (raw_e2e_up, raw_e2e_down) = resolve_effective_e2e_speeds(r);
        let e2e_up = raw_e2e_up.filter(|&v| v > 0.0);
        let e2e_down = raw_e2e_down.filter(|&v| v > 0.0);
        let rtt = valid_positive_metric(r.last_probe_ms);
        let rtt_penalty = rtt.unwrap_or(30.0) * 0.15;

        if e2e_up.is_some() || e2e_down.is_some() {
            let (bottleneck, avg) = match (e2e_up, e2e_down) {
                (Some(u), Some(d)) => (u.min(d), (u + d) * 0.5),
                (Some(u), None) => (u, u),
                (None, Some(d)) => (d, d),
                (None, None) => (0.0, 0.0),
            };
            let score = bottleneck + 0.25 * avg - rtt_penalty;
            return (0, score, rtt.unwrap_or(f64::INFINITY));
        }

        let direct_up = valid_positive_metric(r.last_direct_up_mbps);
        let direct_down = valid_positive_metric(r.last_direct_down_mbps);
        if direct_up.is_some() || direct_down.is_some() {
            let (bottleneck, avg) = match (direct_up, direct_down) {
                (Some(u), Some(d)) => (u.min(d), (u + d) * 0.5),
                (Some(u), None) => (u, u),
                (None, Some(d)) => (d, d),
                (None, None) => (0.0, 0.0),
            };
            let score = bottleneck + 0.25 * avg - rtt_penalty;
            return (1, score, rtt.unwrap_or(f64::INFINITY));
        }

        if let Some(ms) = rtt {
            return (2, -ms, ms);
        }

        (3, 0.0, f64::INFINITY)
    }

    let (tier_a, score_a, rtt_a) = classify(a);
    let (tier_b, score_b, rtt_b) = classify(b);
    tier_a
        .cmp(&tier_b)
        .then_with(|| score_b.total_cmp(&score_a))
        .then_with(|| rtt_a.total_cmp(&rtt_b))
        .then_with(|| a.id.cmp(&b.id))
}

/// Pick the best healthy, enabled domestic pre-acceleration relay ID from `relays`.
///
/// - If `current_active_id` refers to an enabled relay that is NOT degraded in the pool,
///   preserves stickiness and returns that ID to prevent needless flapping.
/// - Otherwise ranks all enabled non-degraded relays strictly by `priority ASC` first
///   (tie-breaking equal priorities by measured throughput/latency quality, then `id ASC`)
///   and returns the best candidate, or `None` if no healthy enabled relay exists.
pub fn pick_best_healthy_relay_id(
    relays: &[PreAccelRelay],
    current_active_id: Option<&str>,
) -> Option<String> {
    let active_trimmed = current_active_id
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(active_id) = active_trimmed
        && let Some(cur) = relays.iter().find(|r| r.enabled && r.id == active_id)
        && !is_relay_degraded_in_pool(cur, relays)
    {
        return Some(cur.id.clone());
    }

    let mut healthy: Vec<&PreAccelRelay> = relays
        .iter()
        .filter(|r| r.enabled && !is_relay_degraded_in_pool(r, relays))
        .collect();
    if healthy.is_empty() {
        return None;
    }
    healthy.sort_by(|a, b| cmp_healthy_relays(a, b));
    Some(healthy[0].id.clone())
}

/// Compiled Mihomo proxy-group bundle produced by [`build_preaccel_proxy_groups`] and shared
/// identically between the primary core compiler (`config_compiler.rs`) and standalone `:443`
/// tunnel compiler (`generator.rs` / `global_tunnel.rs`).
#[derive(Debug, Clone)]
pub struct BuiltPreAccelGroups {
    /// Compiled proxy-group mappings: `[select, fallback]` (single-layer) or
    /// `[select, fallback, lb]` (two-layer multi-cloud load-balance inside outer fallback).
    pub proxy_groups: Vec<Value>,
    /// Default head target selected for `PREACCEL_SELECT_GROUP`.
    pub default_select_target: String,
    /// True when the two-layer nested `load-balance` group is emitted.
    pub load_balance_active: bool,
    /// Number of distinct physical cloud hosts represented across enabled relays.
    pub distinct_host_count: usize,
}

/// Shared two-layer multi-cloud pre-acceleration proxy-group builder used by both the main
/// Mihomo config compiler and the standalone `:443` tunnel compiler.
///
/// Invariants:
/// - Inner `PREACCEL_LB_GROUP_NAME` (`type: load-balance`) NEVER contains `"DIRECT"`.
/// - Outer `PREACCEL_FALLBACK_GROUP` (`type: fallback`) ALWAYS terminates with `"DIRECT"`.
/// - When `distinct_host_count >= 2` and `dispatch_strategy` resolves to load-balancing
///   (`LoadBalance`, or `Auto` without a manually pinned `active_relay_id`), builds:
///   - `PREACCEL_LB_GROUP_NAME`: `load-balance`, `strategy: cfg.lb_strategy.as_str()`,
///     `proxies: [deduplicated physical-host TCP representatives]`, `lazy: false`;
///   - `PREACCEL_FALLBACK_GROUP`: `fallback`,
///     `proxies: [PREACCEL_LB_GROUP_NAME, same-host secondary protocols..., "DIRECT"]`, `lazy: false`.
/// - Otherwise builds single-layer `PREACCEL_FALLBACK_GROUP` (`fallback`,
///   `proxies: [ordered_relays..., "DIRECT"]`, `lazy: false`, promoting `active_relay_id` to index 0).
/// Determine the Mihomo `expected-status` expression matching a health-check probe URL.
///
/// Endpoints whose path or query string (case-insensitive) contains `"204"` (such as
/// `/generate_204` or `/gen_204`) enforce strict `"204"` matching so captive portals or
/// error responses cannot pass health checks; custom non-204 endpoints allow `"200/204"`.
pub fn expected_probe_status_for_url(url: &str) -> &'static str {
    let trimmed = url.trim();
    let path_and_query_lower = Url::parse(trimmed)
        .map(|u| match u.query() {
            Some(q) => format!("{}?{}", u.path(), q).to_ascii_lowercase(),
            None => u.path().to_ascii_lowercase(),
        })
        .unwrap_or_else(|_| trimmed.to_ascii_lowercase());
    if path_and_query_lower.contains("204") {
        "204"
    } else {
        "200/204"
    }
}

pub fn build_preaccel_proxy_groups(
    cfg: &PreAccelConfig,
    enabled_relays: &[PreAccelRelay],
    relay_id_to_name: &HashMap<String, String>,
    relay_names_ordered: &[String],
    probe_url: &str,
    interval_sec: u64,
) -> BuiltPreAccelGroups {
    let clamped_interval = interval_sec.clamp(20, 300);
    let trimmed_probe_url = probe_url.trim();
    let selection = select_physical_host_relays(enabled_relays);

    let active_relay_name = cfg
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|id| relay_id_to_name.get(id))
        .cloned();

    let use_two_layer_lb = selection.distinct_host_count >= 2
        && match cfg.dispatch_strategy {
            PreAccelDispatchStrategy::LoadBalance => true,
            PreAccelDispatchStrategy::Auto => active_relay_name.is_none(),
            PreAccelDispatchStrategy::Fallback => false,
        };

    let mut proxy_groups: Vec<Value> = Vec::with_capacity(if use_two_layer_lb { 3 } else { 2 });

    // Build `select` entry group referenced by `dialer-proxy` / standalone `MATCH`.
    let mut select_members: Vec<String> = Vec::with_capacity(relay_names_ordered.len() + 2);
    let mut select_seen: HashSet<String> = HashSet::new();
    if let Some(ref chosen) = active_relay_name {
        if !cfg.auto_failover {
            push_unique_exact(&mut select_members, &mut select_seen, chosen.clone());
        }
    }
    push_unique_exact(
        &mut select_members,
        &mut select_seen,
        PREACCEL_FALLBACK_GROUP.to_string(),
    );
    if let Some(ref chosen) = active_relay_name {
        push_unique_exact(&mut select_members, &mut select_seen, chosen.clone());
    }
    for name in relay_names_ordered {
        push_unique_exact(&mut select_members, &mut select_seen, name.clone());
    }
    push_unique_exact(&mut select_members, &mut select_seen, "DIRECT".to_string());

    let default_select_target = select_members
        .first()
        .cloned()
        .unwrap_or_else(|| PREACCEL_FALLBACK_GROUP.to_string());
    proxy_groups.push(build_select_group_yaml(&select_members));

    let name_to_relay: HashMap<&str, &PreAccelRelay> = enabled_relays
        .iter()
        .filter_map(|r| relay_id_to_name.get(&r.id).map(|name| (name.as_str(), r)))
        .collect();

    if use_two_layer_lb {
        // Inner `load-balance` group: strictly physical-host representatives, NEVER `"DIRECT"`.
        // When `auto_failover` is enabled and any primary representative is degraded while healthy
        // alternatives exist, substitute healthy same-host relays or demote degraded members to
        // outer `fallback` tail so congested relays never drag down the LB pool.
        let any_primary_degraded = cfg.auto_failover
            && selection
                .primary_host_relays
                .iter()
                .any(|r| is_relay_degraded_in_pool(r, enabled_relays));

        let mut lb_members: Vec<String> = Vec::with_capacity(selection.primary_host_relays.len());
        let mut lb_seen: HashSet<String> = HashSet::new();
        let mut fallback_members: Vec<String> =
            Vec::with_capacity(selection.secondary_protocol_relays.len() + 4);
        let mut fb_seen: HashSet<String> = HashSet::new();

        if any_primary_degraded {
            use crate::preaccel::schema::normalize_relay_host_key;

            let mut promoted_secondary_ids: HashSet<String> = HashSet::new();
            let mut demoted_primary_names: Vec<String> = Vec::new();
            for relay in &selection.primary_host_relays {
                if !is_relay_degraded_in_pool(relay, enabled_relays) {
                    if let Some(name) = relay_id_to_name.get(&relay.id)
                        && !name.eq_ignore_ascii_case("DIRECT")
                    {
                        push_unique_exact(&mut lb_members, &mut lb_seen, name.clone());
                    }
                    continue;
                }

                let host_key = normalize_relay_host_key(&relay.server);
                let mut same_host_healthy: Vec<&PreAccelRelay> = selection
                    .secondary_protocol_relays
                    .iter()
                    .filter(|sec| {
                        !promoted_secondary_ids.contains(&sec.id)
                            && normalize_relay_host_key(&sec.server) == host_key
                            && !is_relay_degraded_in_pool(sec, enabled_relays)
                    })
                    .collect();
                same_host_healthy.sort_by(|a, b| cmp_healthy_relays(a, b));
                if let Some(alt) = same_host_healthy.first()
                    && let Some(alt_name) = relay_id_to_name.get(&alt.id)
                    && !alt_name.eq_ignore_ascii_case("DIRECT")
                {
                    promoted_secondary_ids.insert(alt.id.clone());
                    push_unique_exact(&mut lb_members, &mut lb_seen, alt_name.clone());
                }
                if let Some(deg_name) = relay_id_to_name.get(&relay.id) {
                    demoted_primary_names.push(deg_name.clone());
                }
            }

            let mut remaining_healthy_sec: Vec<&PreAccelRelay> = selection
                .secondary_protocol_relays
                .iter()
                .filter(|sec| {
                    !promoted_secondary_ids.contains(&sec.id)
                        && !is_relay_degraded_in_pool(sec, enabled_relays)
                })
                .collect();
            remaining_healthy_sec.sort_by(|a, b| cmp_healthy_relays(a, b));

            let remaining_degraded_sec: Vec<&PreAccelRelay> = selection
                .secondary_protocol_relays
                .iter()
                .filter(|sec| {
                    !promoted_secondary_ids.contains(&sec.id)
                        && is_relay_degraded_in_pool(sec, enabled_relays)
                })
                .collect();

            if lb_members.is_empty() {
                // Every primary + same-host secondary is degraded; keep original LB members valid
                // (never empty) and promote any remaining healthy secondary ahead of LB in fallback.
                for relay in &selection.primary_host_relays {
                    if let Some(name) = relay_id_to_name.get(&relay.id)
                        && !name.eq_ignore_ascii_case("DIRECT")
                    {
                        push_unique_exact(&mut lb_members, &mut lb_seen, name.clone());
                    }
                }
                for relay in &remaining_healthy_sec {
                    if let Some(name) = relay_id_to_name.get(&relay.id) {
                        push_unique_exact(&mut fallback_members, &mut fb_seen, name.clone());
                    }
                }
                push_unique_exact(
                    &mut fallback_members,
                    &mut fb_seen,
                    PREACCEL_LB_GROUP_NAME.to_string(),
                );
                for relay in &remaining_degraded_sec {
                    if let Some(name) = relay_id_to_name.get(&relay.id) {
                        push_unique_exact(&mut fallback_members, &mut fb_seen, name.clone());
                    }
                }
            } else {
                push_unique_exact(
                    &mut fallback_members,
                    &mut fb_seen,
                    PREACCEL_LB_GROUP_NAME.to_string(),
                );
                for relay in &remaining_healthy_sec {
                    if let Some(name) = relay_id_to_name.get(&relay.id) {
                        push_unique_exact(&mut fallback_members, &mut fb_seen, name.clone());
                    }
                }
                for name in demoted_primary_names {
                    push_unique_exact(&mut fallback_members, &mut fb_seen, name);
                }
                for relay in &remaining_degraded_sec {
                    if let Some(name) = relay_id_to_name.get(&relay.id) {
                        push_unique_exact(&mut fallback_members, &mut fb_seen, name.clone());
                    }
                }
            }
            push_unique_exact(&mut fallback_members, &mut fb_seen, "DIRECT".to_string());
        } else {
            for relay in &selection.primary_host_relays {
                if let Some(name) = relay_id_to_name.get(&relay.id) {
                    if !name.eq_ignore_ascii_case("DIRECT") {
                        push_unique_exact(&mut lb_members, &mut lb_seen, name.clone());
                    }
                }
            }

            // Outer `fallback` group: [PREACCEL_LB_GROUP_NAME, secondary_protocol_relays..., "DIRECT"].
            // When `auto_failover` is enabled, place healthy secondary protocols ahead of degraded
            // ones (strictly respecting `priority ASC`) so degraded backups never jump ahead.
            push_unique_exact(
                &mut fallback_members,
                &mut fb_seen,
                PREACCEL_LB_GROUP_NAME.to_string(),
            );
            if cfg.auto_failover {
                let mut healthy_sec: Vec<&PreAccelRelay> = Vec::new();
                let mut degraded_sec: Vec<&PreAccelRelay> = Vec::new();
                for relay in &selection.secondary_protocol_relays {
                    if is_relay_degraded_in_pool(relay, enabled_relays) {
                        degraded_sec.push(relay);
                    } else {
                        healthy_sec.push(relay);
                    }
                }
                healthy_sec.sort_by(|a, b| cmp_healthy_relays(a, b));
                for relay in healthy_sec.into_iter().chain(degraded_sec) {
                    if let Some(name) = relay_id_to_name.get(&relay.id) {
                        push_unique_exact(&mut fallback_members, &mut fb_seen, name.clone());
                    }
                }
            } else {
                for relay in &selection.secondary_protocol_relays {
                    if let Some(name) = relay_id_to_name.get(&relay.id) {
                        push_unique_exact(&mut fallback_members, &mut fb_seen, name.clone());
                    }
                }
            }
            push_unique_exact(&mut fallback_members, &mut fb_seen, "DIRECT".to_string());
        }

        let outer_fallback_interval = clamped_interval.max(30);
        // When N >= 3 distinct physical clouds participate in the LB pool (bounded to <= 6 to keep
        // compiled YAML compact), emit leave-one-out LB subpools and expose them in
        // `PREACCEL_SELECT_GROUP` (right before `"DIRECT"`) so runtime single-cloud quarantine can
        // keep the remaining `N - 1` healthy clouds load-balancing with a zero-reload Controller PUT.
        let mut avoid_subpools: Vec<(String, Vec<String>)> = Vec::new();
        if lb_members.len() >= 3 && lb_members.len() <= PREACCEL_LB_AVOID_MAX_HOSTS {
            for excluded in &lb_members {
                let remaining: Vec<String> = lb_members
                    .iter()
                    .filter(|m| *m != excluded)
                    .cloned()
                    .collect();
                if remaining.len() >= 2 {
                    avoid_subpools.push((preaccel_lb_avoid_group_name(excluded), remaining));
                }
            }
        }
        if !avoid_subpools.is_empty() {
            // Re-insert avoid subpools into `PREACCEL_SELECT_GROUP` right before trailing `"DIRECT"`.
            let direct_pos = select_members
                .iter()
                .position(|m| m.eq_ignore_ascii_case("DIRECT"))
                .unwrap_or(select_members.len());
            let mut insert_at = direct_pos;
            for (avoid_name, _) in &avoid_subpools {
                if select_seen.insert(avoid_name.clone()) {
                    select_members.insert(insert_at, avoid_name.clone());
                    insert_at += 1;
                }
            }
            proxy_groups[0] = build_select_group_yaml(&select_members);
        }

        proxy_groups.push(build_fallback_group_yaml(
            &fallback_members,
            trimmed_probe_url,
            outer_fallback_interval,
        ));
        proxy_groups.push(build_load_balance_group_yaml(
            PREACCEL_LB_GROUP_NAME,
            cfg.lb_strategy.as_str(),
            &lb_members,
            trimmed_probe_url,
            clamped_interval,
            false,
        ));
        for (avoid_name, remaining) in avoid_subpools {
            // Keep leave-one-out avoid subpools `lazy: true` so idle standby subpools never
            // multiply background HTTPS 204 health-check timers or keep AnyTLS idle pools pinned.
            proxy_groups.push(build_load_balance_group_yaml(
                &avoid_name,
                cfg.lb_strategy.as_str(),
                &remaining,
                trimmed_probe_url,
                clamped_interval,
                true,
            ));
        }
    } else {
        // Single physical host or Fallback mode (or pinned active relay in Auto mode):
        // single-layer `fallback` strictly aligned with user-configured `priority ASC` among
        // healthy relays (keeping a healthy pinned `active_relay_id` at index 0), demoting any
        // degraded relays behind all healthy relays, and always ending with `"DIRECT"`.
        let mut ordered: Vec<String> = relay_names_ordered.to_vec();
        if let Some(ref chosen) = active_relay_name {
            if let Some(pos) = ordered.iter().position(|n| n == chosen) {
                let item = ordered.remove(pos);
                ordered.insert(0, item);
            }
        }
        if cfg.auto_failover && !ordered.is_empty() {
            let mut healthy: Vec<String> = Vec::with_capacity(ordered.len());
            let mut degraded: Vec<String> = Vec::new();
            for name in ordered {
                let is_deg = name_to_relay
                    .get(name.as_str())
                    .is_some_and(|r| is_relay_degraded_in_pool(r, enabled_relays));
                if is_deg {
                    degraded.push(name);
                } else {
                    healthy.push(name);
                }
            }
            // Keep a healthy user-pinned `active_relay_name` at index 0; sort all remaining
            // healthy relays strictly by `(priority ASC, id ASC)` so stale speed records on a
            // lower-priority relay never hijack higher-priority healthy relays.
            let sort_start = usize::from(
                active_relay_name
                    .as_deref()
                    .is_some_and(|chosen| healthy.first().map(String::as_str) == Some(chosen)),
            );
            if healthy.len() > sort_start + 1 {
                healthy[sort_start..].sort_by(|a, b| {
                    let ra = name_to_relay.get(a.as_str());
                    let rb = name_to_relay.get(b.as_str());
                    match (ra, rb) {
                        (Some(ra), Some(rb)) => cmp_healthy_relays(ra, rb),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => a.cmp(b),
                    }
                });
            }
            healthy.extend(degraded);
            ordered = healthy;
        }
        let mut fallback_members: Vec<String> = Vec::with_capacity(ordered.len() + 1);
        let mut fb_seen: HashSet<String> = HashSet::new();
        for name in ordered {
            push_unique_exact(&mut fallback_members, &mut fb_seen, name);
        }
        push_unique_exact(&mut fallback_members, &mut fb_seen, "DIRECT".to_string());

        proxy_groups.push(build_fallback_group_yaml(
            &fallback_members,
            trimmed_probe_url,
            clamped_interval,
        ));
    }

    BuiltPreAccelGroups {
        proxy_groups,
        default_select_target,
        load_balance_active: use_two_layer_lb,
        distinct_host_count: selection.distinct_host_count,
    }
}

/// Compiled domestic pre-acceleration artifacts ready to be merged into Mihomo YAML.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PreAccelCompilePlan {
    /// True when pre-acceleration is enabled and at least one enabled relay was compiled.
    pub active: bool,
    /// Name of the user-facing `select` entry group (`PREACCEL_SELECT_GROUP`).
    pub select_group_name: String,
    /// Name of the outer `fallback` group (`PREACCEL_FALLBACK_GROUP`).
    pub fallback_group_name: String,
    /// Optional inner `load-balance` group name (`PREACCEL_LB_GROUP_NAME`) when active.
    #[serde(default)]
    pub lb_group_name: Option<String>,
    /// Number of distinct physical domestic cloud hosts represented in the relay pool.
    #[serde(default)]
    pub distinct_host_count: usize,
    /// Validated domestic 204 probe URL used by the `fallback` / `load-balance` groups.
    pub effective_probe_url: String,
    /// Clamped probe interval in seconds (`20..=300`).
    pub effective_probe_interval_sec: u64,
    /// Ordered enabled relay IDs sorted by `(priority ASC, id ASC)`.
    pub ordered_relay_ids: Vec<String>,
    /// Unique Mihomo proxy names aligned 1-to-1 with `ordered_relay_ids`.
    pub ordered_relay_names: Vec<String>,
    /// Compiled Mihomo proxy YAML entries for enabled relays (pure IP, no SNI, skip-cert-verify).
    pub relay_proxies: Vec<Value>,
    /// Compiled Mihomo proxy-group YAML entries (`select` + `fallback` [+ inner `load-balance`]).
    pub proxy_groups: Vec<Value>,
    /// Per-node `dialer-proxy` assignment keyed by `node.id` (`Some(PREACCEL_SELECT_GROUP)`,
    /// `Some("🎯 预加速亲和 · ...")`, or `None`).
    pub node_dialer_map: BTreeMap<String, Option<String>>,
    /// Deduplicated per-host affinity fallback group names emitted into `proxy_groups`.
    #[serde(default)]
    pub affinity_group_names: Vec<String>,
    /// Node IDs routed through a dedicated per-host affinity fallback group.
    #[serde(default)]
    pub affinity_node_ids: Vec<String>,
    /// Node IDs that will be routed through pre-acceleration (global or per-host affinity).
    pub dialer_node_ids: Vec<String>,
    /// Node IDs that bypass pre-acceleration (e.g. native 443 nodes, IPv6-only nodes, or overridden off).
    pub skipped_node_ids: Vec<String>,
    /// IPv6-only business node IDs skipped because enabled relays lack public IPv6 egress.
    #[serde(default)]
    pub skipped_ipv6_node_ids: Vec<String>,
    /// Top-priority `DIRECT` anti-loop rules (deduplicated while preserving order).
    pub anti_loop_rules: Vec<String>,
    /// `dns.fake-ip-filter` entries for relay/node/probe/campus domains (deduplicated in order).
    pub fake_ip_filter: Vec<String>,
    /// Non-fatal warnings surfaced during compilation (e.g. expiring relay, fallback to auto group).
    pub warnings: Vec<String>,
}

impl PreAccelCompilePlan {
    /// Look up the `dialer-proxy` group name to attach to a given `node_id`, if any.
    pub fn dialer_for_node(&self, node_id: &str) -> Option<&str> {
        if !self.active {
            return None;
        }
        self.node_dialer_map
            .get(node_id)
            .and_then(|opt| opt.as_deref())
    }

    /// Inject `dialer-proxy` into a compiled Mihomo proxy YAML mapping if this node uses pre-accel.
    pub fn apply_dialer_to_proxy_yaml(&self, node_id: &str, proxy: &mut Value) -> bool {
        let Some(dialer) = self.dialer_for_node(node_id) else {
            return false;
        };
        if let Some(map) = proxy.as_mapping_mut() {
            map.insert(
                Value::String("dialer-proxy".to_string()),
                Value::String(dialer.to_string()),
            );
            return true;
        }
        false
    }
}

/// Strictly validate a domestic 204 health-check probe URL, rejecting overseas hosts such as
/// `gstatic.com`, `google.com`, `cloudflare.com`, and similar overseas endpoints.
pub fn validate_domestic_probe_url(raw_url: &str) -> CatResult<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(CatError::Validation(
            "domestic pre-acceleration probe URL cannot be empty".to_string(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| CatError::Validation(format!("invalid domestic probe URL `{trimmed}`: {e}")))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(CatError::Validation(format!(
            "domestic probe URL `{trimmed}` must use http:// or https://"
        )));
    }

    let host = parsed
        .host_str()
        .map(|h| h.trim().trim_start_matches('[').trim_end_matches(']'))
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            CatError::Validation(format!("domestic probe URL `{trimmed}` has no valid host"))
        })?;

    if is_disallowed_domestic_probe_host(host) {
        return Err(CatError::Validation(format!(
            "overseas host `{host}` is forbidden for domestic pre-acceleration probes; use a domestic 204 endpoint such as `{DEFAULT_DOMESTIC_204_PRIMARY}` or `{DEFAULT_DOMESTIC_204_FALLBACK}`"
        )));
    }

    Ok(parsed)
}

/// Check whether `host` belongs to overseas probe endpoints forbidden for domestic pre-accel checks.
pub fn is_disallowed_domestic_probe_host(host: &str) -> bool {
    if is_forbidden_domestic_probe_host(host) {
        return true;
    }
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    EXTRA_FORBIDDEN_OVERSEAS_PROBE_SUFFIXES
        .iter()
        .any(|suffix| normalized == *suffix || normalized.ends_with(&format!(".{suffix}")))
}

/// Convert a host/IP/wildcard string into a Mihomo `DIRECT` anti-loop rule.
/// - IPv4 -> `IP-CIDR,<ip>/32,DIRECT,no-resolve`
/// - IPv6 -> `IP-CIDR6,<ip>/128,DIRECT,no-resolve`
/// - `*.example.com` or `+.example.com` -> `DOMAIN-SUFFIX,example.com,DIRECT`
/// - `example.com` -> `DOMAIN,example.com,DIRECT`
pub fn host_to_direct_rule(raw_host: &str) -> Option<String> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(ip) = parse_server_ip(trimmed) {
        return Some(match ip {
            IpAddr::V4(v4) => format!("IP-CIDR,{v4}/32,DIRECT,no-resolve"),
            IpAddr::V6(v6) => format!("IP-CIDR6,{v6}/128,DIRECT,no-resolve"),
        });
    }

    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    if let Some(suffix) = normalized
        .strip_prefix("*.")
        .or_else(|| normalized.strip_prefix("+."))
    {
        let clean = suffix.trim_start_matches('.');
        if clean.is_empty() {
            return None;
        }
        return Some(format!("DOMAIN-SUFFIX,{clean},DIRECT"));
    }
    Some(format!("DOMAIN,{normalized},DIRECT"))
}

/// Convert a host/wildcard string into a Mihomo `dns.fake-ip-filter` entry.
/// Bare IP addresses return `None` because they do not undergo DNS fake-ip mapping.
pub fn host_to_fake_ip_filter(raw_host: &str) -> Option<String> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || parse_server_ip(trimmed).is_some() {
        return None;
    }
    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    if let Some(suffix) = normalized
        .strip_prefix("*.")
        .or_else(|| normalized.strip_prefix("+."))
    {
        let clean = suffix.trim_start_matches('.');
        if clean.is_empty() {
            return None;
        }
        return Some(format!("+.{clean}"));
    }
    Some(normalized)
}

/// Build the complete domestic pre-acceleration compile plan for Mihomo config generation.
pub fn build_preaccel_compile_plan(
    cfg: &PreAccelConfig,
    relays: &[PreAccelRelay],
    nodes: &[ProxyNode],
) -> CatResult<PreAccelCompilePlan> {
    build_preaccel_compile_plan_with_affinity(cfg, relays, nodes, &HashMap::new())
}

/// Build the complete domestic pre-acceleration compile plan with explicit per-host relay affinity
/// overrides (also honoring `node.affinity_relay_ids` when `host_affinities` omits a host).
pub fn build_preaccel_compile_plan_with_affinity(
    cfg: &PreAccelConfig,
    relays: &[PreAccelRelay],
    nodes: &[ProxyNode],
    host_affinities: &HashMap<String, HostRelayAffinity>,
) -> CatResult<PreAccelCompilePlan> {
    let primary_probe = validate_domestic_probe_url(&cfg.probe_url)?;
    let fallback_probe = if cfg.fallback_probe_url.trim().is_empty() {
        None
    } else {
        Some(validate_domestic_probe_url(&cfg.fallback_probe_url)?)
    };
    let effective_interval = cfg.probe_interval_sec.clamp(20, 300);

    let mut plan = PreAccelCompilePlan {
        active: false,
        select_group_name: PREACCEL_SELECT_GROUP.to_string(),
        fallback_group_name: PREACCEL_FALLBACK_GROUP.to_string(),
        lb_group_name: None,
        distinct_host_count: 0,
        effective_probe_url: primary_probe.as_str().to_string(),
        effective_probe_interval_sec: effective_interval,
        ordered_relay_ids: Vec::new(),
        ordered_relay_names: Vec::new(),
        relay_proxies: Vec::new(),
        proxy_groups: Vec::new(),
        node_dialer_map: BTreeMap::new(),
        affinity_group_names: Vec::new(),
        affinity_node_ids: Vec::new(),
        dialer_node_ids: Vec::new(),
        skipped_node_ids: Vec::new(),
        skipped_ipv6_node_ids: Vec::new(),
        anti_loop_rules: Vec::new(),
        fake_ip_filter: Vec::new(),
        warnings: Vec::new(),
    };

    if !cfg.enabled {
        for node in nodes {
            plan.node_dialer_map.insert(node.id.clone(), None);
            plan.skipped_node_ids.push(node.id.clone());
        }
        return Ok(plan);
    }

    let mut enabled_relays: Vec<&PreAccelRelay> = relays.iter().filter(|r| r.enabled).collect();
    if enabled_relays.is_empty() {
        plan.warnings.push(
            "domestic pre-acceleration is enabled, but no enabled relays are configured; bypassing dialer-proxy"
                .to_string(),
        );
        for node in nodes {
            plan.node_dialer_map.insert(node.id.clone(), None);
            plan.skipped_node_ids.push(node.id.clone());
        }
        return Ok(plan);
    }

    // Sort deterministically: lower numeric `priority` comes first, tie-broken by `id`.
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    let mut used_proxy_names: HashSet<String> = [
        "DIRECT",
        "REJECT",
        "PASS",
        PREACCEL_SELECT_GROUP,
        PREACCEL_FALLBACK_GROUP,
        PREACCEL_LB_GROUP,
    ]
    .into_iter()
    .map(ToString::to_string)
    .collect();
    let mut id_to_proxy_name: HashMap<String, String> = HashMap::new();

    for (idx, relay) in enabled_relays.iter().enumerate() {
        let issues = validate_relay(relay);
        let mut hard_errors = Vec::new();
        for issue in issues {
            match issue.severity {
                RelayValidationSeverity::Error => {
                    hard_errors.push(format!("{}: {}", issue.field, issue.message));
                }
                RelayValidationSeverity::Warning => {
                    let tag = if relay.name.trim().is_empty() {
                        relay.id.as_str()
                    } else {
                        relay.name.as_str()
                    };
                    plan.warnings
                        .push(format!("relay `{tag}` ({}): {}", issue.field, issue.message));
                }
                RelayValidationSeverity::Info => {}
            }
        }
        if !hard_errors.is_empty() {
            return Err(CatError::Validation(format!(
                "invalid pre-acceleration relay `{}`: {}",
                relay.id,
                hard_errors.join("; ")
            )));
        }

        let proxy_name = allocate_unique_relay_name(relay, idx, &mut used_proxy_names);
        let proxy_yaml = compile_relay_to_mihomo_yaml(relay, &proxy_name)?;

        plan.ordered_relay_ids.push(relay.id.clone());
        plan.ordered_relay_names.push(proxy_name.clone());
        plan.relay_proxies.push(proxy_yaml);
        id_to_proxy_name.insert(relay.id.clone(), proxy_name);
    }

    if let Some(active_id) = cfg
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !id_to_proxy_name.contains_key(active_id) {
            plan.warnings.push(format!(
                "configured active_relay_id `{active_id}` was not found among enabled relays; falling back to `{PREACCEL_FALLBACK_GROUP}`"
            ));
        }
    }

    let enabled_owned: Vec<PreAccelRelay> = enabled_relays.iter().map(|r| (*r).clone()).collect();
    let built_groups = build_preaccel_proxy_groups(
        cfg,
        &enabled_owned,
        &id_to_proxy_name,
        &plan.ordered_relay_names,
        &plan.effective_probe_url,
        effective_interval,
    );
    plan.proxy_groups = built_groups.proxy_groups;
    plan.distinct_host_count = built_groups.distinct_host_count;
    plan.lb_group_name = built_groups
        .load_balance_active
        .then(|| PREACCEL_LB_GROUP_NAME.to_string());
    plan.active = true;

    // Determine per-node `dialer-proxy` wrapping via shared `resolve_node_preaccel_target`
    // supporting deduplicated per-host affinity fallback groups + global fallback + IPv6 guard.
    let affinity_override = (!host_affinities.is_empty()).then_some(host_affinities);
    let mut affinity_builder = AffinityGroupPoolBuilder::new();
    for node in nodes {
        match resolve_node_preaccel_target(node, cfg.skip_443_native, &enabled_owned, affinity_override) {
            NodePreAccelTarget::AffinityRelays(aff_relays) => {
                let host_key = normalize_relay_host_key(&node.server);
                let tested_hosts = affinity_override
                    .and_then(|map| map.get(&host_key))
                    .map(|aff| aff.tested_relay_hosts.as_slice());
                let require_ipv6 = is_ipv6_only_node(node) && node.preaccel_override != Some(true);
                if let Some(group_name) = affinity_builder.allocate_group_for_relays_with_failover(
                    &aff_relays,
                    &enabled_owned,
                    require_ipv6,
                    tested_hosts,
                    &id_to_proxy_name,
                    &plan.effective_probe_url,
                    effective_interval,
                    &mut used_proxy_names,
                ) {
                    plan.node_dialer_map.insert(node.id.clone(), Some(group_name));
                    plan.dialer_node_ids.push(node.id.clone());
                    plan.affinity_node_ids.push(node.id.clone());
                } else {
                    plan.node_dialer_map.insert(node.id.clone(), None);
                    plan.skipped_node_ids.push(node.id.clone());
                }
            }
            NodePreAccelTarget::GlobalSelect => {
                plan.node_dialer_map
                    .insert(node.id.clone(), Some(PREACCEL_SELECT_GROUP.to_string()));
                plan.dialer_node_ids.push(node.id.clone());
            }
            NodePreAccelTarget::None { skipped_ipv6, .. } => {
                plan.node_dialer_map.insert(node.id.clone(), None);
                plan.skipped_node_ids.push(node.id.clone());
                if skipped_ipv6 {
                    plan.skipped_ipv6_node_ids.push(node.id.clone());
                }
            }
        }
    }
    plan.affinity_group_names = affinity_builder.group_names().to_vec();
    plan.proxy_groups.extend(affinity_builder.into_groups());

    // Build top-priority anti-loop DIRECT rules and `dns.fake-ip-filter` entries (deduplicated in order).
    let mut seen_rules: HashSet<String> = HashSet::new();
    let mut seen_filters: HashSet<String> = HashSet::new();

    // 1. All enabled relay servers (IP -> IP-CIDR,no-resolve; domain -> DOMAIN + fake-ip-filter).
    for relay in &enabled_relays {
        add_anti_loop_host(
            &relay.server,
            &mut plan.anti_loop_rules,
            &mut seen_rules,
            &mut plan.fake_ip_filter,
            &mut seen_filters,
        );
    }

    // 2. Enabled business node entry hosts/IPs to prevent local DNS fake-ip or routing loops.
    for node in nodes.iter().filter(|n| n.enabled) {
        add_anti_loop_host(
            &node.server,
            &mut plan.anti_loop_rules,
            &mut seen_rules,
            &mut plan.fake_ip_filter,
            &mut seen_filters,
        );
    }

    // 3. Domestic 204 probe endpoints (primary + fallback + standard hicloud/miui suffixes).
    if let Some(host) = primary_probe.host_str() {
        add_anti_loop_host(
            host,
            &mut plan.anti_loop_rules,
            &mut seen_rules,
            &mut plan.fake_ip_filter,
            &mut seen_filters,
        );
    }
    if let Some(fb) = fallback_probe.as_ref()
        && let Some(host) = fb.host_str()
    {
        add_anti_loop_host(
            host,
            &mut plan.anti_loop_rules,
            &mut seen_rules,
            &mut plan.fake_ip_filter,
            &mut seen_filters,
        );
    }
    push_unique_ci(
        &mut plan.anti_loop_rules,
        &mut seen_rules,
        "DOMAIN-SUFFIX,hicloud.com,DIRECT".to_string(),
    );
    push_unique_ci(
        &mut plan.anti_loop_rules,
        &mut seen_rules,
        "DOMAIN-SUFFIX,miui.com,DIRECT".to_string(),
    );
    push_unique_ci(
        &mut plan.fake_ip_filter,
        &mut seen_filters,
        "+.hicloud.com".to_string(),
    );
    push_unique_ci(
        &mut plan.fake_ip_filter,
        &mut seen_filters,
        "+.miui.com".to_string(),
    );

    // 4. Configured static campus direct domains (if any).
    for domain in &cfg.campus_direct_domains {
        add_anti_loop_host(
            domain,
            &mut plan.anti_loop_rules,
            &mut seen_rules,
            &mut plan.fake_ip_filter,
            &mut seen_filters,
        );
    }

    Ok(plan)
}

/// Compile a single validated `PreAccelRelay` into a Mihomo proxy YAML mapping.
/// Enforces pure-IP no-SNI (or empty VLESS `servername`) semantics for domestic `:443` relays.
pub fn compile_relay_to_mihomo_yaml(relay: &PreAccelRelay, proxy_name: &str) -> CatResult<Value> {
    let protocol = RelayProtocol::parse(&relay.protocol).ok_or_else(|| {
        CatError::Validation(format!("unsupported relay protocol `{}`", relay.protocol))
    })?;

    let mut map = Mapping::new();
    map.insert(
        Value::String("name".to_string()),
        Value::String(proxy_name.to_string()),
    );
    map.insert(
        Value::String("type".to_string()),
        Value::String(protocol.mihomo_type().to_string()),
    );
    let server_str = parse_server_ip(&relay.server)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| relay.server.trim().to_string());
    map.insert(
        Value::String("server".to_string()),
        Value::String(server_str),
    );
    map.insert(
        Value::String("port".to_string()),
        Value::Number(Number::from(relay.port)),
    );

    match protocol {
        RelayProtocol::AnyTls => {
            map.insert(
                Value::String("password".to_string()),
                Value::String(relay.password.clone()),
            );
            map.insert(Value::String("udp".to_string()), Value::Bool(true));
            map.insert(Value::String("tfo".to_string()), Value::Bool(false));
            // Keep domestic AnyTLS relay idle sessions below ~24s so intermediate NAT / carrier
            // idle teardowns never cause nested `failed to create session` bursts across all nodes.
            map.insert(
                Value::String("idle-session-check-interval".to_string()),
                Value::Number(Number::from(10u64)),
            );
            map.insert(
                Value::String("idle-session-timeout".to_string()),
                Value::Number(Number::from(15u64)),
            );
            map.insert(
                Value::String("min-idle-session".to_string()),
                Value::Number(Number::from(0u64)),
            );
            map.insert(
                Value::String("skip-cert-verify".to_string()),
                Value::Bool(relay.skip_cert_verify),
            );
            maybe_insert_non_443_sni(&mut map, relay);
        }
        RelayProtocol::Trojan => {
            map.insert(
                Value::String("password".to_string()),
                Value::String(relay.password.clone()),
            );
            map.insert(Value::String("udp".to_string()), Value::Bool(true));
            map.insert(Value::String("tfo".to_string()), Value::Bool(false));
            map.insert(
                Value::String("skip-cert-verify".to_string()),
                Value::Bool(relay.skip_cert_verify),
            );
            maybe_insert_non_443_sni(&mut map, relay);
        }
        RelayProtocol::Vless => {
            map.insert(
                Value::String("uuid".to_string()),
                Value::String(relay.password.trim().to_string()),
            );
            map.insert(
                Value::String("network".to_string()),
                Value::String("tcp".to_string()),
            );
            map.insert(Value::String("tls".to_string()), Value::Bool(true));
            map.insert(Value::String("udp".to_string()), Value::Bool(true));
            map.insert(Value::String("tfo".to_string()), Value::Bool(false));
            map.insert(
                Value::String("skip-cert-verify".to_string()),
                Value::Bool(relay.skip_cert_verify),
            );
            let servername = if relay.port == 443 {
                ""
            } else {
                relay.sni.as_deref().map(str::trim).unwrap_or("")
            };
            map.insert(
                Value::String("servername".to_string()),
                Value::String(servername.to_string()),
            );
        }
        RelayProtocol::Hysteria2 => {
            map.insert(
                Value::String("password".to_string()),
                Value::String(relay.password.clone()),
            );
            // 严禁硬编码固定速率 `up` / `down`（如 `"100 Mbps"` / `"200 Mbps"`）：
            // 在 Mihomo / Hysteria2 中一旦显式指定 `up`/`down`，就会关闭拥塞感知的 BBR 而强启固定速率 Brutal。
            // 家用/校园宽带真实上行通常仅 20-50 Mbps，大上下文持续上传遇丢包时 100 Mbps Brutal 会暴力喷包灌爆
            // 光猫发送队列，并在 3 秒内触发运营商/云端单 IP UDP 443 限速黑洞。
            // Intentionally omit `up` and `down` so Mihomo / Hysteria2 enables congestion-aware BBR
            // by default, saturating real available bandwidth without fixed-rate Brutal UDP flooding.
            map.insert(
                Value::String("skip-cert-verify".to_string()),
                Value::Bool(relay.skip_cert_verify),
            );
            maybe_insert_non_443_sni(&mut map, relay);
        }
        RelayProtocol::Tuic => {
            map.insert(
                Value::String("token".to_string()),
                Value::String(relay.password.clone()),
            );
            map.insert(
                Value::String("udp-relay-mode".to_string()),
                Value::String("native".to_string()),
            );
            map.insert(
                Value::String("skip-cert-verify".to_string()),
                Value::Bool(relay.skip_cert_verify),
            );
            maybe_insert_non_443_sni(&mut map, relay);
        }
    }

    Ok(Value::Mapping(map))
}

fn maybe_insert_non_443_sni(map: &mut Mapping, relay: &PreAccelRelay) {
    if relay.port != 443
        && let Some(sni) = relay.sni.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        map.insert(
            Value::String("sni".to_string()),
            Value::String(sni.to_string()),
        );
    }
}

fn build_select_group_yaml(members: &[String]) -> Value {
    let mut map = Mapping::new();
    map.insert(
        Value::String("name".to_string()),
        Value::String(PREACCEL_SELECT_GROUP.to_string()),
    );
    map.insert(
        Value::String("type".to_string()),
        Value::String("select".to_string()),
    );
    map.insert(
        Value::String("proxies".to_string()),
        Value::Sequence(members.iter().cloned().map(Value::String).collect()),
    );
    Value::Mapping(map)
}

fn build_fallback_group_yaml(
    relay_names: &[String],
    probe_url: &str,
    interval_sec: u64,
) -> Value {
    build_named_fallback_group_yaml(PREACCEL_FALLBACK_GROUP, relay_names, probe_url, interval_sec)
}

fn build_named_fallback_group_yaml(
    group_name: &str,
    relay_names: &[String],
    probe_url: &str,
    interval_sec: u64,
) -> Value {
    let mut map = Mapping::new();
    map.insert(
        Value::String("name".to_string()),
        Value::String(group_name.to_string()),
    );
    map.insert(
        Value::String("type".to_string()),
        Value::String("fallback".to_string()),
    );
    map.insert(
        Value::String("proxies".to_string()),
        Value::Sequence(relay_names.iter().cloned().map(Value::String).collect()),
    );
    map.insert(
        Value::String("url".to_string()),
        Value::String(probe_url.to_string()),
    );
    map.insert(
        Value::String("expected-status".to_string()),
        Value::String(expected_probe_status_for_url(probe_url).to_string()),
    );
    map.insert(
        Value::String("interval".to_string()),
        Value::Number(Number::from(interval_sec)),
    );
    map.insert(
        Value::String("timeout".to_string()),
        Value::Number(Number::from(PREACCEL_GROUP_PROBE_TIMEOUT_MS)),
    );
    map.insert(Value::String("lazy".to_string()), Value::Bool(false));
    Value::Mapping(map)
}

fn build_load_balance_group_yaml(
    group_name: &str,
    strategy: &str,
    relay_names: &[String],
    probe_url: &str,
    interval_sec: u64,
    lazy: bool,
) -> Value {
    let mut map = Mapping::new();
    map.insert(
        Value::String("name".to_string()),
        Value::String(group_name.to_string()),
    );
    map.insert(
        Value::String("type".to_string()),
        Value::String("load-balance".to_string()),
    );
    map.insert(
        Value::String("strategy".to_string()),
        Value::String(strategy.to_string()),
    );
    map.insert(
        Value::String("proxies".to_string()),
        Value::Sequence(relay_names.iter().cloned().map(Value::String).collect()),
    );
    map.insert(
        Value::String("url".to_string()),
        Value::String(probe_url.to_string()),
    );
    map.insert(
        Value::String("expected-status".to_string()),
        Value::String(expected_probe_status_for_url(probe_url).to_string()),
    );
    map.insert(
        Value::String("interval".to_string()),
        Value::Number(Number::from(interval_sec)),
    );
    map.insert(
        Value::String("timeout".to_string()),
        Value::Number(Number::from(PREACCEL_GROUP_PROBE_TIMEOUT_MS)),
    );
    map.insert(Value::String("lazy".to_string()), Value::Bool(lazy));
    Value::Mapping(map)
}

/// Sanitize a domestic relay display name into a Mihomo proxy name that is 100% safe inside
/// single-segment HTTP controller URLs (`/proxies/<name>/delay`) even behind strict path-traversal
/// filters that forbid `/` (`%2f`), `\` (`%5c`), `#`, and ASCII control characters, and that can
/// never collide with CatCloud's reserved internal preaccel control group prefixes.
///
/// Replaces `/` with fullwidth `／` (U+FF0F) and `\` with fullwidth `＼` (U+FF3C) so human-facing
/// names like `阿里云杭州443 AnyTLS（主力·¥68/年）` remain visually identical while never causing
/// 403 Forbidden in helper-service controller filtering.
pub fn sanitize_compiled_relay_proxy_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        match ch {
            '/' => out.push('／'),
            '\\' => out.push('＼'),
            '#' => out.push('＃'),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    let trimmed = out.trim();
    if trimmed.starts_with(PREACCEL_LB_AVOID_GROUP_PREFIX)
        || trimmed.starts_with(PREACCEL_AFFINITY_GROUP_PREFIX)
    {
        format!("中转·{trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// Authoritative 1-to-1 mapping from persisted `PreAccelRelay.id` to the exact compiled Mihomo
/// proxy name emitted into `runtime.yaml`.
///
/// Desktop control plane and runtime watchdog MUST use this single source of truth so controller
/// queries (`/proxies/<name>/delay`) and connection draining always match the compiled YAML.
pub fn build_compiled_relay_id_to_proxy_name(
    enabled_relays_sorted: &[PreAccelRelay],
) -> HashMap<String, String> {
    let mut used: HashSet<String> = [
        "DIRECT",
        "REJECT",
        "PASS",
        PREACCEL_SELECT_GROUP,
        PREACCEL_FALLBACK_GROUP,
        PREACCEL_LB_GROUP,
    ]
    .into_iter()
    .map(ToString::to_string)
    .collect();

    let mut out: HashMap<String, String> = HashMap::with_capacity(enabled_relays_sorted.len());
    for (idx, relay) in enabled_relays_sorted.iter().enumerate() {
        let allocated = allocate_unique_relay_name(relay, idx, &mut used);
        out.insert(relay.id.clone(), allocated);
    }
    out
}

fn allocate_unique_relay_name(
    relay: &PreAccelRelay,
    idx: usize,
    used: &mut HashSet<String>,
) -> String {
    let sanitized_name = sanitize_compiled_relay_proxy_name(&relay.name);
    let sanitized_id = sanitize_compiled_relay_proxy_name(&relay.id);
    let base = if !sanitized_name.is_empty() {
        sanitized_name
    } else if !sanitized_id.is_empty() {
        sanitized_id.clone()
    } else {
        format!("preaccel-relay-{}", idx + 1)
    };

    if used.insert(base.clone()) {
        return base;
    }

    if !sanitized_id.is_empty() {
        let with_id = format!("{base} ({sanitized_id})");
        if used.insert(with_id.clone()) {
            return with_id;
        }
    }

    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base} ({suffix})");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn add_anti_loop_host(
    raw_host: &str,
    rules: &mut Vec<String>,
    seen_rules: &mut HashSet<String>,
    filters: &mut Vec<String>,
    seen_filters: &mut HashSet<String>,
) {
    if let Some(rule) = host_to_direct_rule(raw_host) {
        push_unique_ci(rules, seen_rules, rule);
    }
    if let Some(filter) = host_to_fake_ip_filter(raw_host) {
        push_unique_ci(filters, seen_filters, filter);
    }
}

fn push_unique_exact(items: &mut Vec<String>, seen: &mut HashSet<String>, value: String) {
    if seen.insert(value.clone()) {
        items.push(value);
    }
}

fn push_unique_ci(items: &mut Vec<String>, seen: &mut HashSet<String>, value: String) {
    let key = value.to_ascii_lowercase();
    if seen.insert(key) {
        items.push(value);
    }
}

#[cfg(test)]
mod degradation_tests {
    use super::*;

    fn mk_relay(id: &str, name: &str, server: &str, protocol: &str, priority: i32) -> PreAccelRelay {
        PreAccelRelay {
            id: id.to_string(),
            name: name.to_string(),
            provider: "aliyun".to_string(),
            region: "CN-HZ".to_string(),
            server: server.to_string(),
            port: 443,
            protocol: protocol.to_string(),
            password: "relay-test-password".to_string(),
            sni: None,
            skip_cert_verify: true,
            priority,
            expires_at: None,
            enabled: true,
            last_probe_ms: None,
            last_mbps: None,
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: None,
            supports_ipv6: false,
        }
    }

    #[test]
    fn throughput_degradation_distinguishes_cf_direct_throttle_from_real_e2e_collapse() {
        // 1. Untested relay must NEVER be marked degraded.
        let untested = mk_relay("r-untested", "Untested", "203.0.113.10", "anytls", 10);
        assert!(!is_relay_throughput_degraded(&untested));

        // 2. False-positive guard: healthy end-to-end (31M up / 57M down) with single-hop CF
        //    direct download throttled to 0.7 Mbps MUST NOT be flagged degraded.
        let mut cf_throttled_only = mk_relay("r-cf", "Ali-HZ-AnyTLS", "203.0.113.10", "anytls", 10);
        cf_throttled_only.last_probe_ms = Some(19.1);
        cf_throttled_only.last_up_mbps = Some(31.0);
        cf_throttled_only.last_down_mbps = Some(57.0);
        cf_throttled_only.last_direct_down_mbps = Some(0.7);
        assert!(!is_relay_throughput_degraded(&cf_throttled_only));

        // 3. True end-to-end collapse (< 3.0 Mbps up or down) MUST be flagged degraded.
        let mut e2e_down_bad = cf_throttled_only.clone();
        e2e_down_bad.last_down_mbps = Some(1.8);
        assert!(is_relay_throughput_degraded(&e2e_down_bad));

        let mut e2e_up_bad = cf_throttled_only.clone();
        e2e_up_bad.last_up_mbps = Some(2.5);
        assert!(is_relay_throughput_degraded(&e2e_up_bad));

        // 4. Without end-to-end records, single-hop direct collapse (< 3.0 up or < 2.0 down)
        //    MUST be flagged degraded (18:38 live incident: 0.7 Mbps down / 2.27 Mbps up).
        let mut direct_down_bad = mk_relay("r-hz-any", "Ali-HZ-AnyTLS", "203.0.113.10", "anytls", 10);
        direct_down_bad.last_probe_ms = Some(19.1);
        direct_down_bad.last_direct_down_mbps = Some(0.7);
        assert!(is_relay_throughput_degraded(&direct_down_bad));

        let mut direct_up_bad = mk_relay("r-sh-any", "Ali-SH-AnyTLS", "198.51.100.20", "anytls", 20);
        direct_up_bad.last_probe_ms = Some(126.8);
        direct_up_bad.last_direct_up_mbps = Some(2.27);
        assert!(is_relay_throughput_degraded(&direct_up_bad));

        // 5. Healthy direct-only relay (>= 3.0 up and >= 2.0 down) is NOT degraded.
        let mut direct_healthy = mk_relay("r-hz-hy2", "Ali-HZ-HY2", "203.0.113.10", "hysteria2", 30);
        direct_healthy.last_probe_ms = Some(19.0);
        direct_healthy.last_direct_up_mbps = Some(35.0);
        direct_healthy.last_direct_down_mbps = Some(40.0);
        assert!(!is_relay_throughput_degraded(&direct_healthy));
    }

    #[test]
    fn high_latency_126ms_vs_19ms_trips_and_pick_best_healthy_relay_prefers_fast_healthy_backup() {
        let mut hz_any = mk_relay("r-hz-any", "Ali-HZ-AnyTLS", "203.0.113.10", "anytls", 10);
        hz_any.last_probe_ms = Some(19.1);
        hz_any.last_direct_down_mbps = Some(0.7); // degraded throughput

        let mut sh_any = mk_relay("r-sh-any", "Ali-SH-AnyTLS", "198.51.100.20", "anytls", 20);
        sh_any.last_probe_ms = Some(126.8); // degraded latency vs 19ms peer

        let mut hz_hy2 = mk_relay("r-hz-hy2", "Ali-HZ-HY2", "203.0.113.10", "hysteria2", 30);
        hz_hy2.last_probe_ms = Some(19.0);
        hz_hy2.last_direct_up_mbps = Some(35.0);
        hz_hy2.last_direct_down_mbps = Some(40.0);

        let mut sh_hy2 = mk_relay("r-sh-hy2", "Ali-SH-HY2", "198.51.100.20", "hysteria2", 40);
        sh_hy2.last_probe_ms = Some(24.0);
        sh_hy2.last_direct_up_mbps = Some(30.0);
        sh_hy2.last_direct_down_mbps = Some(32.0);

        let pool = vec![hz_any.clone(), sh_any.clone(), hz_hy2.clone(), sh_hy2.clone()];

        assert!(is_relay_degraded_in_pool(&hz_any, &pool));
        assert!(is_relay_high_latency_degraded(&sh_any, &pool));
        assert!(is_relay_degraded_in_pool(&sh_any, &pool));
        assert!(!is_relay_degraded_in_pool(&hz_hy2, &pool));
        assert!(!is_relay_degraded_in_pool(&sh_hy2, &pool));

        // Active degraded relay -> picks fastest healthy backup (`r-hz-hy2`).
        assert_eq!(
            pick_best_healthy_relay_id(&pool, Some("r-hz-any")).as_deref(),
            Some("r-hz-hy2")
        );
        assert_eq!(
            pick_best_healthy_relay_id(&pool, Some("r-sh-any")).as_deref(),
            Some("r-hz-hy2")
        );

        // Active healthy relay stays sticky (no needless switch).
        assert_eq!(
            pick_best_healthy_relay_id(&pool, Some("r-sh-hy2")).as_deref(),
            Some("r-sh-hy2")
        );

        // If ALL relays have >= 100ms RTT (e.g. local campus congestion), do NOT falsely flag high RTT.
        let mut slow_a = mk_relay("s-a", "Slow-A", "203.0.113.10", "anytls", 10);
        slow_a.last_probe_ms = Some(115.0);
        let mut slow_b = mk_relay("s-b", "Slow-B", "198.51.100.20", "anytls", 20);
        slow_b.last_probe_ms = Some(128.0);
        assert!(!is_relay_high_latency_degraded(&slow_a, &[slow_a.clone(), slow_b.clone()]));
        assert!(!is_relay_high_latency_degraded(&slow_b, &[slow_a.clone(), slow_b.clone()]));

        // If all relays are throughput-degraded -> returns None.
        let mut all_bad_1 = hz_any.clone();
        all_bad_1.id = "bad-1".to_string();
        let mut all_bad_2 = hz_any.clone();
        all_bad_2.id = "bad-2".to_string();
        assert_eq!(pick_best_healthy_relay_id(&[all_bad_1, all_bad_2], Some("bad-1")), None);
    }

    #[test]
    fn build_preaccel_proxy_groups_promotes_healthy_relays_ahead_of_degraded_and_keeps_direct_last() {
        let mut hz_any = mk_relay("r-hz-any", "Ali-HZ-AnyTLS", "203.0.113.10", "anytls", 10);
        hz_any.last_probe_ms = Some(19.1);
        hz_any.last_direct_down_mbps = Some(0.7);

        let mut sh_any = mk_relay("r-sh-any", "Ali-SH-AnyTLS", "198.51.100.20", "anytls", 20);
        sh_any.last_probe_ms = Some(126.8);

        let mut hz_hy2 = mk_relay("r-hz-hy2", "Ali-HZ-HY2", "203.0.113.10", "hysteria2", 30);
        hz_hy2.last_probe_ms = Some(19.0);
        hz_hy2.last_direct_up_mbps = Some(35.0);
        hz_hy2.last_direct_down_mbps = Some(40.0);

        let mut sh_hy2 = mk_relay("r-sh-hy2", "Ali-SH-HY2", "198.51.100.20", "hysteria2", 40);
        sh_hy2.last_probe_ms = Some(24.0);
        sh_hy2.last_direct_up_mbps = Some(30.0);
        sh_hy2.last_direct_down_mbps = Some(32.0);

        let relays = vec![hz_any.clone(), sh_any.clone(), hz_hy2.clone(), sh_hy2.clone()];

        // 1. Pinned active relay is degraded + auto_failover=true:
        //    fallback puts healthy relays first (best first), retains degraded relays, ends with DIRECT.
        let mut cfg = PreAccelConfig::default();
        cfg.enabled = true;
        cfg.auto_failover = true;
        cfg.active_relay_id = Some("r-hz-any".to_string());
        cfg.dispatch_strategy = PreAccelDispatchStrategy::Fallback;

        let plan = build_preaccel_compile_plan(&cfg, &relays, &[]).expect("compile fallback plan");
        let fb_proxies: Vec<&str> = plan.proxy_groups[1]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            fb_proxies,
            vec![
                "Ali-HZ-HY2",
                "Ali-SH-HY2",
                "Ali-HZ-AnyTLS",
                "Ali-SH-AnyTLS",
                "DIRECT",
            ]
        );

        // 2. Auto two-layer multi-cloud LB when both primary TCP AnyTLS relays are degraded:
        //    healthy same-host HY2 relays replace them inside LB, degraded AnyTLS demoted to fallback tail.
        let mut lb_cfg = PreAccelConfig::default();
        lb_cfg.enabled = true;
        lb_cfg.auto_failover = true;
        lb_cfg.active_relay_id = None;
        lb_cfg.dispatch_strategy = PreAccelDispatchStrategy::Auto;

        let lb_plan = build_preaccel_compile_plan(&lb_cfg, &relays, &[]).expect("compile LB plan");
        assert_eq!(lb_plan.lb_group_name.as_deref(), Some(PREACCEL_LB_GROUP_NAME));
        let lb_proxies: Vec<&str> = lb_plan.proxy_groups[2]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(lb_proxies, vec!["Ali-HZ-HY2", "Ali-SH-HY2"]);
        assert!(!lb_proxies.contains(&"DIRECT"));
        let outer_fb: Vec<&str> = lb_plan.proxy_groups[1]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            outer_fb,
            vec![
                PREACCEL_LB_GROUP_NAME,
                "Ali-HZ-AnyTLS",
                "Ali-SH-AnyTLS",
                "DIRECT",
            ]
        );

        // 3. When auto_failover=false, keep user's pinned relay at head without reordering.
        cfg.auto_failover = false;
        let manual_plan =
            build_preaccel_compile_plan(&cfg, &relays, &[]).expect("compile manual pin plan");
        let manual_fb: Vec<&str> = manual_plan.proxy_groups[1]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(manual_fb[0], "Ali-HZ-AnyTLS");
        assert_eq!(*manual_fb.last().unwrap(), "DIRECT");
    }

    #[test]
    fn hysteria2_relay_omits_up_down_to_enable_bbr_congestion_control() {
        let hy2 = mk_relay("r-hy2", "Ali-SH-HY2", "198.51.100.20", "hysteria2", 30);
        let hy2_alias = mk_relay("r-hy2-alias", "Ali-HZ-HY2", "203.0.113.10", "hy2", 40);

        for (relay, name) in [(&hy2, "Ali-SH-HY2"), (&hy2_alias, "Ali-HZ-HY2")] {
            let compiled = compile_relay_to_mihomo_yaml(relay, name).expect("compile hy2");
            assert_eq!(
                compiled.get("type").and_then(Value::as_str),
                Some("hysteria2")
            );
            assert!(
                compiled.get("up").is_none(),
                "Hysteria2 must omit `up` so Mihomo uses congestion-aware BBR instead of Brutal"
            );
            assert!(
                compiled.get("down").is_none(),
                "Hysteria2 must omit `down` so Mihomo uses congestion-aware BBR instead of Brutal"
            );
            assert_eq!(
                compiled.get("skip-cert-verify").and_then(Value::as_bool),
                Some(true)
            );
            assert!(compiled.get("sni").is_none());
        }
    }

    #[test]
    fn explicit_zero_throughput_marks_degraded_while_untested_none_stays_healthy() {
        // 1. Untested relay (`None` across all throughput fields) must NEVER be marked degraded.
        let untested = mk_relay("r-none", "Untested", "203.0.113.10", "anytls", 10);
        assert!(!is_relay_throughput_degraded(&untested));
        assert!(describe_relay_degradation_reason(&untested, &[untested.clone()]).is_none());

        // 2. Explicit `Some(0.0)` written on speed-test failure marks relay degraded with reason.
        let mut zero_e2e_up = untested.clone();
        zero_e2e_up.last_up_mbps = Some(0.0);
        assert!(is_relay_throughput_degraded(&zero_e2e_up));
        let reason_up = describe_relay_degradation_reason(&zero_e2e_up, &[zero_e2e_up.clone()])
            .expect("zero e2e up reason");
        assert!(reason_up.contains("0.00 Mbps"));

        let mut zero_e2e_down = untested.clone();
        zero_e2e_down.last_down_mbps = Some(0.0);
        assert!(is_relay_throughput_degraded(&zero_e2e_down));
        assert!(
            describe_relay_degradation_reason(&zero_e2e_down, &[zero_e2e_down.clone()]).is_some()
        );

        let mut zero_legacy = untested.clone();
        zero_legacy.last_mbps = Some(0.0);
        assert!(is_relay_throughput_degraded(&zero_legacy));

        let mut zero_direct_up = untested.clone();
        zero_direct_up.last_direct_up_mbps = Some(0.0);
        assert!(is_relay_throughput_degraded(&zero_direct_up));
        let reason_dir =
            describe_relay_degradation_reason(&zero_direct_up, &[zero_direct_up.clone()])
                .expect("zero direct up reason");
        assert!(reason_dir.contains("0.00 Mbps"));

        let mut zero_direct_down = untested.clone();
        zero_direct_down.last_direct_down_mbps = Some(0.0);
        assert!(is_relay_throughput_degraded(&zero_direct_down));

        // 3. Healthy end-to-end throughput still overrides single-hop CF failure/zeroing.
        let mut healthy_e2e_zero_direct = untested.clone();
        healthy_e2e_zero_direct.last_up_mbps = Some(31.0);
        healthy_e2e_zero_direct.last_down_mbps = Some(57.0);
        healthy_e2e_zero_direct.last_direct_down_mbps = Some(0.0);
        assert!(!is_relay_throughput_degraded(&healthy_e2e_zero_direct));

        // 4. Invalid negative/NaN values are ignored (never falsely degraded), and `last_probe_ms = Some(0.0)`
        //    must NOT act as a `< 60ms` healthy reference to falsely flag peers as high-latency.
        let mut invalid_vals = untested.clone();
        invalid_vals.last_up_mbps = Some(f64::NAN);
        invalid_vals.last_down_mbps = Some(-5.0);
        invalid_vals.last_probe_ms = Some(0.0);
        assert!(!is_relay_throughput_degraded(&invalid_vals));

        let mut peer_120ms = mk_relay("r-120", "Peer-120", "198.51.100.20", "anytls", 20);
        peer_120ms.last_probe_ms = Some(120.0);
        assert!(!is_relay_high_latency_degraded(
            &peer_120ms,
            &[invalid_vals, peer_120ms.clone()]
        ));
    }

    #[test]
    fn relay_soft_throughput_degradation_distinguished_from_collapse_and_high_latency() {
        let mut healthy_peer = mk_relay("r-hz", "Ali-HZ", "198.51.100.20", "anytls", 20);
        healthy_peer.last_probe_ms = Some(20.0);
        healthy_peer.last_up_mbps = Some(18.4);
        healthy_peer.last_down_mbps = Some(13.6);

        // 1. Untested and bidirectionally healthy relays are neither soft-degraded nor collapsed.
        let untested = mk_relay("r-untested", "Untested", "203.0.113.10", "anytls", 10);
        let pool_untested = [untested.clone(), healthy_peer.clone()];
        assert!(!is_relay_throughput_collapsed(&untested));
        assert!(!is_relay_soft_throughput_degraded_only(&untested, &pool_untested));
        assert!(!is_relay_soft_throughput_degraded_only(&healthy_peer, &pool_untested));

        // 2. Moderate upload-only dip (2.35M / 17.5M, 20ms) -> soft-only (graceful drain eligible).
        let mut soft_up = mk_relay("r-sh", "Ali-SH", "203.0.113.11", "anytls", 10);
        soft_up.last_probe_ms = Some(20.0);
        soft_up.last_up_mbps = Some(2.35);
        soft_up.last_down_mbps = Some(17.5);
        let pool_soft_up = [soft_up.clone(), healthy_peer.clone()];
        assert!(is_relay_throughput_degraded(&soft_up));
        assert!(!is_relay_throughput_collapsed(&soft_up));
        assert!(!is_relay_hard_degraded_in_pool(&soft_up, &pool_soft_up));
        assert!(is_relay_soft_throughput_degraded_only(&soft_up, &pool_soft_up));

        // 3. Moderate download-only dip (19.8M / 2.6M, 21ms) -> soft-only.
        let mut soft_down = soft_up.clone();
        soft_down.last_up_mbps = Some(19.8);
        soft_down.last_down_mbps = Some(2.6);
        let pool_soft_down = [soft_down.clone(), healthy_peer.clone()];
        assert!(is_relay_soft_throughput_degraded_only(&soft_down, &pool_soft_down));

        // 4. Severe upload or download collapse (< 1.0 Mbps or 0.0 sentinel) -> hard-degraded.
        let mut collapsed_up = soft_up.clone();
        collapsed_up.last_up_mbps = Some(0.8);
        let pool_col_up = [collapsed_up.clone(), healthy_peer.clone()];
        assert!(is_relay_throughput_collapsed(&collapsed_up));
        assert!(is_relay_hard_degraded_in_pool(&collapsed_up, &pool_col_up));
        assert!(!is_relay_soft_throughput_degraded_only(&collapsed_up, &pool_col_up));

        let mut collapsed_down = soft_up.clone();
        collapsed_down.last_up_mbps = Some(15.0);
        collapsed_down.last_down_mbps = Some(0.0);
        let pool_col_down = [collapsed_down.clone(), healthy_peer.clone()];
        assert!(is_relay_throughput_collapsed(&collapsed_down));
        assert!(!is_relay_soft_throughput_degraded_only(&collapsed_down, &pool_col_down));

        // 5. Moderate throughput dip combined with relative high latency (>= 100ms) -> hard-degraded.
        let mut high_lat_soft = soft_up.clone();
        high_lat_soft.last_probe_ms = Some(135.0);
        let pool_high_lat = [high_lat_soft.clone(), healthy_peer.clone()];
        assert!(!is_relay_throughput_collapsed(&high_lat_soft));
        assert!(is_relay_hard_degraded_in_pool(&high_lat_soft, &pool_high_lat));
        assert!(!is_relay_soft_throughput_degraded_only(&high_lat_soft, &pool_high_lat));

        // 6. Healthy E2E metrics still override collapsed direct-only readings.
        let mut e2e_overrides = healthy_peer.clone();
        e2e_overrides.last_direct_down_mbps = Some(0.3);
        assert!(!is_relay_throughput_collapsed(&e2e_overrides));

        // 7. Direct-only fallback without E2E records distinguishes soft (1.5M) vs collapse (0.5M).
        let mut direct_soft = mk_relay("r-dir-s", "Direct-Soft", "203.0.113.12", "anytls", 10);
        direct_soft.last_probe_ms = Some(25.0);
        direct_soft.last_direct_up_mbps = Some(2.1);
        direct_soft.last_direct_down_mbps = Some(12.0);
        let pool_dir_soft = [direct_soft.clone(), healthy_peer.clone()];
        assert!(is_relay_soft_throughput_degraded_only(&direct_soft, &pool_dir_soft));

        let mut direct_col = direct_soft.clone();
        direct_col.last_direct_down_mbps = Some(0.5);
        let pool_dir_col = [direct_col.clone(), healthy_peer.clone()];
        assert!(is_relay_throughput_collapsed(&direct_col));
        assert!(!is_relay_soft_throughput_degraded_only(&direct_col, &pool_dir_col));

        // 8. Fail-closed on missing RTT, absolute high RTT (>= 100ms) even without < 60ms peer,
        //    or incomplete single-direction E2E coverage (`up=2.0, down=None`).
        let mut no_rtt = soft_up.clone();
        no_rtt.last_probe_ms = None;
        assert!(!is_relay_soft_throughput_degraded_only(
            &no_rtt,
            &[no_rtt.clone(), healthy_peer.clone()]
        ));

        let mut high_rtt_no_fast_peer = soft_up.clone();
        high_rtt_no_fast_peer.last_probe_ms = Some(130.0);
        let mut slow_peer = healthy_peer.clone();
        slow_peer.last_probe_ms = Some(75.0);
        assert!(!is_relay_soft_throughput_degraded_only(
            &high_rtt_no_fast_peer,
            &[high_rtt_no_fast_peer.clone(), slow_peer]
        ));

        let mut partial_e2e = soft_up;
        partial_e2e.last_down_mbps = None;
        assert!(!is_relay_soft_throughput_degraded_only(
            &partial_e2e,
            &[partial_e2e.clone(), healthy_peer]
        ));
    }

    #[test]
    fn healthy_fallback_order_strictly_follows_priority_over_stale_speed_and_demotes_degraded() {
        let mut hz_any = mk_relay("r-hz-any", "杭州 AnyTLS", "203.0.113.10", "anytls", 1);
        hz_any.last_probe_ms = Some(19.0); // healthy, no historical speed test yet

        let mut sh_any = mk_relay("r-sh-any", "上海 AnyTLS", "198.51.100.20", "anytls", 2);
        sh_any.last_probe_ms = Some(25.0); // healthy, no historical speed test yet

        let mut sh_hy2 = mk_relay("r-sh-hy2", "上海 Hy2", "198.51.100.20", "hysteria2", 3);
        sh_hy2.last_probe_ms = Some(24.0);
        sh_hy2.last_up_mbps = Some(45.0); // stale e2e speed on lower priority
        sh_hy2.last_down_mbps = Some(60.0);

        let mut hz_hy2 = mk_relay("r-hz-hy2", "杭州 Hy2", "203.0.113.10", "hysteria2", 4);
        hz_hy2.last_probe_ms = Some(18.5);
        hz_hy2.last_up_mbps = Some(35.0);
        hz_hy2.last_down_mbps = Some(40.0);

        let all_healthy = vec![hz_any.clone(), sh_any.clone(), sh_hy2.clone(), hz_hy2.clone()];

        let mut cfg = PreAccelConfig::default();
        cfg.enabled = true;
        cfg.auto_failover = true;
        cfg.active_relay_id = None;
        cfg.dispatch_strategy = PreAccelDispatchStrategy::Fallback;

        // 1. All relays healthy: fallback order 100% aligns with `priority` (1, 2, 3, 4),
        //    and `pick_best_healthy_relay_id` picks priority 1 despite stale e2e speeds on priority 3/4.
        assert_eq!(
            pick_best_healthy_relay_id(&all_healthy, None).as_deref(),
            Some("r-hz-any")
        );
        let plan_all_ok =
            build_preaccel_compile_plan(&cfg, &all_healthy, &[]).expect("compile healthy plan");
        let fb_all_ok: Vec<&str> = plan_all_ok.proxy_groups[1]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            fb_all_ok,
            vec!["杭州 AnyTLS", "上海 AnyTLS", "上海 Hy2", "杭州 Hy2", "DIRECT"]
        );

        // 2. Priority 1 explicitly fails speed test (`Some(0.0)`):
        //    priority 2 (`上海 AnyTLS`, untested speed) MUST take slot 0 ahead of priority 3 (`上海 Hy2`
        //    with stale e2e speed), while failed priority 1 is demoted ahead of DIRECT.
        let mut hz_any_dead = hz_any.clone();
        hz_any_dead.last_up_mbps = Some(0.0);
        let p1_dead_pool = vec![
            hz_any_dead,
            sh_any.clone(),
            sh_hy2.clone(),
            hz_hy2.clone(),
        ];
        assert_eq!(
            pick_best_healthy_relay_id(&p1_dead_pool, Some("r-hz-any")).as_deref(),
            Some("r-sh-any")
        );
        let plan_p1_dead =
            build_preaccel_compile_plan(&cfg, &p1_dead_pool, &[]).expect("compile p1 dead plan");
        let fb_p1_dead: Vec<&str> = plan_p1_dead.proxy_groups[1]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            fb_p1_dead,
            vec!["上海 AnyTLS", "上海 Hy2", "杭州 Hy2", "杭州 AnyTLS", "DIRECT"]
        );

        // 3. Priority 1 is healthy, middle priority 2 explicitly fails (`Some(0.0)`):
        //    priority 2 is still demoted behind all healthy relays (`[p1, p3, p4, p2, DIRECT]`).
        let mut sh_any_dead = sh_any.clone();
        sh_any_dead.last_down_mbps = Some(0.0);
        let p2_dead_pool = vec![hz_any.clone(), sh_any_dead, sh_hy2.clone(), hz_hy2.clone()];
        let plan_p2_dead =
            build_preaccel_compile_plan(&cfg, &p2_dead_pool, &[]).expect("compile p2 dead plan");
        let fb_p2_dead: Vec<&str> = plan_p2_dead.proxy_groups[1]["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            fb_p2_dead,
            vec!["杭州 AnyTLS", "上海 Hy2", "杭州 Hy2", "上海 AnyTLS", "DIRECT"]
        );

        // 4. Equal priority tie-breaker still prefers better measured quality.
        let mut same_p_untested = mk_relay("r-eq-a", "Eq-A", "203.0.113.10", "anytls", 10);
        same_p_untested.last_probe_ms = Some(22.0);
        let mut same_p_fast = mk_relay("r-eq-b", "Eq-B", "198.51.100.20", "anytls", 10);
        same_p_fast.last_probe_ms = Some(19.0);
        same_p_fast.last_up_mbps = Some(40.0);
        same_p_fast.last_down_mbps = Some(55.0);
        assert_eq!(
            pick_best_healthy_relay_id(&[same_p_untested, same_p_fast], None).as_deref(),
            Some("r-eq-b")
        );
    }

    #[test]
    fn per_host_affinity_overrides_direct_verified_deduplicates_groups_and_falls_back_when_disabled() {
        let mut cfg = PreAccelConfig::default();
        cfg.enabled = true;
        cfg.auto_failover = true;
        cfg.dispatch_strategy = PreAccelDispatchStrategy::Fallback;
        cfg.active_relay_id = Some("r-ali".to_string());

        let r_ali = PreAccelRelay {
            id: "r-ali".to_string(),
            name: "Ali-SH".to_string(),
            provider: "aliyun".to_string(),
            region: "CN-SH".to_string(),
            server: "203.0.113.10".to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "p1".to_string(),
            sni: None,
            skip_cert_verify: true,
            priority: 1,
            expires_at: None,
            enabled: true,
            last_probe_ms: Some(20.0),
            last_mbps: None,
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: None,
            supports_ipv6: false,
        };
        let mut r_cm = r_ali.clone();
        r_cm.id = "r-cm".to_string();
        r_cm.name = "CMCC-NJ".to_string();
        r_cm.server = "198.51.100.20".to_string();
        r_cm.priority = 2;

        // Two TAG nodes sharing the same `entry_direct_verified = true` host + one ordinary node.
        let tag_1 = ProxyNode {
            id: "tag-1".to_string(),
            sub_id: "sub-tag".to_string(),
            name: "TAG-TW-01".to_string(),
            protocol: "ss".to_string(),
            server: "198.51.100.170".to_string(),
            port: 10086,
            enabled: true,
            entry_is_cn: Some(true),
            entry_direct_verified: true,
            affinity_relay_ids: vec!["r-cm".to_string()],
            ..Default::default()
        };
        let mut tag_2 = tag_1.clone();
        tag_2.id = "tag-2".to_string();
        tag_2.name = "TAG-TW-02".to_string();
        let shark = ProxyNode {
            id: "shark-1".to_string(),
            sub_id: "sub-shark".to_string(),
            name: "Shark-TW-03".to_string(),
            protocol: "vless".to_string(),
            server: "192.0.2.50".to_string(),
            port: 443,
            is_443_native: true,
            entry_is_cn: Some(false),
            enabled: true,
            ..Default::default()
        };

        // 1a. With CMCC relay enabled and NO falsification record for Ali-SH: both TAG nodes share
        //     ONE deduplicated affinity group starting with `CMCC-NJ` and including unfalsified
        //     cross-physical-host healthy backup `Ali-SH` in Tier 2 before `DIRECT` (never nesting
        //     `PREACCEL_LB_GROUP_NAME`), overriding `entry_direct_verified = true` without wiping it.
        let plan = build_preaccel_compile_plan(
            &cfg,
            &[r_ali.clone(), r_cm.clone()],
            &[tag_1.clone(), tag_2.clone(), shark.clone()],
        )
        .expect("compile plan with affinity");
        assert_eq!(plan.affinity_group_names.len(), 1);
        let aff_group = &plan.affinity_group_names[0];
        assert!(aff_group.starts_with(PREACCEL_AFFINITY_GROUP_PREFIX));
        assert!(is_preaccel_dialer_target(aff_group));
        assert_eq!(plan.dialer_for_node("tag-1"), Some(aff_group.as_str()));
        assert_eq!(plan.dialer_for_node("tag-2"), Some(aff_group.as_str()));
        assert_eq!(plan.dialer_for_node("shark-1"), Some(PREACCEL_SELECT_GROUP));

        let emitted_aff = plan
            .proxy_groups
            .iter()
            .find(|g| g["name"].as_str() == Some(aff_group.as_str()))
            .expect("affinity proxy group emitted");
        let members: Vec<&str> = emitted_aff["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(members, vec!["CMCC-NJ", "Ali-SH", "DIRECT"]);
        assert!(!members.contains(&PREACCEL_LB_GROUP_NAME));

        // 1b. When `tested_relay_hosts` explicitly falsified Ali-SH (`203.0.113.10`) while keeping
        //     CMCC-NJ (`198.51.100.20`), Ali-SH MUST be strictly excluded from Tier 2 failover.
        let falsified_affinities = HashMap::from([(
            "198.51.100.170".to_string(),
            HostRelayAffinity {
                host_key: "198.51.100.170".to_string(),
                relay_ids: vec!["r-cm".to_string()],
                tested_relay_hosts: vec![
                    "203.0.113.10".to_string(),
                    "198.51.100.20".to_string(),
                ],
                updated_at: "2026-12-31T00:00:00Z".to_string(),
            },
        )]);
        let plan_falsified = build_preaccel_compile_plan_with_affinity(
            &cfg,
            &[r_ali.clone(), r_cm.clone()],
            &[tag_1.clone(), tag_2.clone(), shark.clone()],
            &falsified_affinities,
        )
        .expect("compile plan with falsified physical host");
        assert_eq!(plan_falsified.affinity_group_names.len(), 1);
        let emitted_falsified = plan_falsified
            .proxy_groups
            .iter()
            .find(|g| g["name"].as_str() == Some(plan_falsified.affinity_group_names[0].as_str()))
            .expect("falsified affinity proxy group emitted");
        let members_falsified: Vec<&str> = emitted_falsified["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(members_falsified, vec!["CMCC-NJ", "DIRECT"]);

        // 2. When CMCC relay is disabled: TAG nodes safely fall back to bare direct (because
        //    `entry_direct_verified = true` was never wiped!) and zero empty affinity groups exist.
        let mut r_cm_disabled = r_cm.clone();
        r_cm_disabled.enabled = false;
        let plan_fallback = build_preaccel_compile_plan(
            &cfg,
            &[r_ali, r_cm_disabled],
            &[tag_1, tag_2, shark],
        )
        .expect("compile plan after disabling affinity relay");
        assert!(plan_fallback.affinity_group_names.is_empty());
        assert_eq!(plan_fallback.dialer_for_node("tag-1"), None);
        assert_eq!(plan_fallback.dialer_for_node("tag-2"), None);
        assert_eq!(
            plan_fallback.dialer_for_node("shark-1"),
            Some(PREACCEL_SELECT_GROUP)
        );
    }

    #[test]
    fn compiled_relay_proxy_name_sanitizes_slashes_and_matches_lookup_map() {
        assert_eq!(
            sanitize_compiled_relay_proxy_name("  🚀 Relay-A（主力·¥68/年） "),
            "🚀 Relay-A（主力·¥68／年）"
        );
        assert_eq!(
            sanitize_compiled_relay_proxy_name("Relay\\B#1\r\n"),
            "Relay＼B＃1"
        );

        let r1 = PreAccelRelay {
            id: "relay-a".to_string(),
            name: "🚀 阿里云杭州443 AnyTLS（主力·¥68/年）".to_string(),
            provider: "aliyun".to_string(),
            region: "CN-HZ".to_string(),
            protocol: "anytls".to_string(),
            server: "198.51.100.10".to_string(),
            port: 443,
            password: "pw".to_string(),
            sni: None,
            skip_cert_verify: true,
            enabled: true,
            priority: 1,
            expires_at: None,
            last_probe_ms: None,
            last_mbps: None,
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: None,
            supports_ipv6: false,
        };
        let lookup = build_compiled_relay_id_to_proxy_name(std::slice::from_ref(&r1));
        let mapped = lookup.get("relay-a").expect("mapped name");
        assert_eq!(mapped, "🚀 阿里云杭州443 AnyTLS（主力·¥68／年）");
        assert!(!mapped.contains('/'));
        assert!(!mapped.contains('\\'));
        assert!(!mapped.contains('#'));

        let mut cfg = crate::models::AppConfig::default();
        cfg.preaccel.enabled = true;
        let plan = build_preaccel_compile_plan(&cfg.preaccel, &[r1], &[]).expect("compile plan");
        let fb_group = plan
            .proxy_groups
            .iter()
            .find(|g| g["name"].as_str() == Some(PREACCEL_FALLBACK_GROUP))
            .expect("fallback proxy group");
        let members: Vec<&str> = fb_group["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            members.contains(&mapped.as_str()),
            "compiled fallback group must contain sanitized relay name; got: {:?}",
            members
        );
    }

    #[test]
    fn degraded_direct_chain_predicate_matches_only_preaccel_fallback_tunnels() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert!(is_preaccel_degraded_direct_chain(&s(&[
            "DIRECT",
            PREACCEL_SELECT_GROUP
        ])));
        assert!(is_preaccel_degraded_direct_chain(&s(&[
            "direct",
            PREACCEL_FALLBACK_GROUP,
            PREACCEL_SELECT_GROUP
        ])));
        assert!(is_preaccel_degraded_direct_chain(&s(&[
            "DIRECT",
            PREACCEL_SELECT_GROUP,
            "TW-05"
        ])));

        // Negative cases: ordinary domestic DIRECT rules & healthy relay chains MUST NOT match.
        assert!(!is_preaccel_degraded_direct_chain(&s(&["DIRECT"])));
        assert!(!is_preaccel_degraded_direct_chain(&s(&["DIRECT", "Match"])));
        assert!(!is_preaccel_degraded_direct_chain(&s(&["DIRECT", "国内直连"])));
        assert!(!is_preaccel_degraded_direct_chain(&s(&[
            "Ali-SH-AnyTLS",
            PREACCEL_FALLBACK_GROUP,
            PREACCEL_SELECT_GROUP
        ])));
        assert_eq!(
            format_preaccel_drain_target_label(PREACCEL_DEGRADED_DIRECT_TOKEN),
            "临时降级 DIRECT"
        );
        assert_eq!(
            format_preaccel_drain_target_label("Ali-SH-AnyTLS"),
            "Ali-SH-AnyTLS"
        );
    }

    #[test]
    fn evaluate_relay_batch_reference_health_protects_relays_from_broken_reference_and_preserves_real_outages() {
        // 1. All 4 relays hit upstream HTTP 403 on the shared overseas reference node -> suspect!
        let all_403 = vec![
            RelayBatchSpeedObservation {
                direct_ok: false,
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
                chain_http_status_error: true,
            };
            4
        ];
        let v_403 = evaluate_relay_batch_reference_health(&all_403);
        assert!(v_403.reference_suspect);
        assert_eq!(v_403.reason, Some("all_relays_upstream_http_rejected"));
        assert!(is_likely_upstream_http_status_error(Some(
            "connectivity probe failed: all 2 samples failed: unexpected HTTP status 403"
        )));

        // 2. 15:12 field regression: 4 relays all reachable directly/chained, yet EVERY relay
        //    timed out on upload (`up=None`) while 1 passed low/mid download -> directional collapse!
        let one_way_up_dead = vec![
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
                chain_http_status_error: false,
            },
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
                chain_http_status_error: false,
            },
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: true,
                chain_up_mbps: None,
                chain_down_mbps: Some(5.33),
                chain_http_status_error: false,
            },
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: true,
                chain_up_mbps: None,
                chain_down_mbps: Some(0.53),
                chain_http_status_error: false,
            },
        ];
        let v_up = evaluate_relay_batch_reference_health(&one_way_up_dead);
        assert!(v_up.reference_suspect);
        assert_eq!(v_up.reason, Some("reference_directional_collapse"));

        // 3. Shared low-speed ceiling: all relays alive directly yet every relay < 3.0 Mbps both ways.
        let low_ceiling = vec![
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: true,
                chain_up_mbps: Some(1.8),
                chain_down_mbps: Some(2.1),
                chain_http_status_error: false,
            },
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: true,
                chain_up_mbps: Some(2.4),
                chain_down_mbps: Some(1.6),
                chain_http_status_error: false,
            },
        ];
        let v_ceil = evaluate_relay_batch_reference_health(&low_ceiling);
        assert!(v_ceil.reference_suspect);
        assert_eq!(v_ceil.reason, Some("reference_low_speed_ceiling"));

        // 4. Negative case: genuine total relay outage (all direct_ok=false, no HTTP 403/5xx) -> NOT suspect!
        let true_all_dead = vec![
            RelayBatchSpeedObservation {
                direct_ok: false,
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
                chain_http_status_error: false,
            };
            3
        ];
        assert!(!evaluate_relay_batch_reference_health(&true_all_dead).reference_suspect);

        // 5. Negative case: 1 relay genuinely healthy (21/18 Mbps) and 1 relay genuinely dead -> NOT suspect!
        let mixed_real = vec![
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: true,
                chain_up_mbps: Some(21.6),
                chain_down_mbps: Some(9.69),
                chain_http_status_error: false,
            },
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
                chain_http_status_error: false,
            },
        ];
        assert!(!evaluate_relay_batch_reference_health(&mixed_real).reference_suspect);

        // 6. Single-relay batch:
        //    - direct_ok=false + 403 OR timeout/low speed -> NOT suspect;
        //    - direct_ok=true + explicit upstream HTTP 403/429/5xx -> suspect.
        assert!(!evaluate_relay_batch_reference_health(&all_403[..1]).reference_suspect);
        let single_direct_ok_403 = vec![RelayBatchSpeedObservation {
            direct_ok: true,
            chain_ok: false,
            chain_up_mbps: None,
            chain_down_mbps: None,
            chain_http_status_error: true,
        }];
        let v_single_403 = evaluate_relay_batch_reference_health(&single_direct_ok_403);
        assert!(v_single_403.reference_suspect);
        assert_eq!(v_single_403.reason, Some("single_relay_upstream_http_rejected"));
        let single_direct_ok_timeout = vec![RelayBatchSpeedObservation {
            direct_ok: true,
            chain_ok: false,
            chain_up_mbps: None,
            chain_down_mbps: None,
            chain_http_status_error: false,
        }];
        assert!(!evaluate_relay_batch_reference_health(&single_direct_ok_timeout).reference_suspect);

        // 7. Upload/download 5xx & 429 HTTP status parsing with strict 3-digit boundary checks.
        assert!(is_likely_upstream_http_status_error(Some(
            "上行测速节点返回异常状态码（unexpected upload HTTP status 502）"
        )));
        assert!(is_likely_upstream_http_status_error(Some(
            "unexpected download HTTP status 503"
        )));
        assert!(is_likely_upstream_http_status_error(Some(
            "probe failed: status 429 too many requests"
        )));
        assert!(!is_likely_upstream_http_status_error(Some(
            "probe status 5000ms timeout"
        )));
        assert!(!is_likely_upstream_http_status_error(Some(
            "unexpected HTTP status 200"
        )));

        // 8. An individually dead relay (direct_ok=false, chain_ok=false) MUST NOT contaminate
        //    reachable peers into false directional collapse, AND must be recognized as dead.
        let two_moderate_one_dead = vec![
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: true,
                chain_up_mbps: Some(20.0),
                chain_down_mbps: Some(2.2),
                chain_http_status_error: false,
            },
            RelayBatchSpeedObservation {
                direct_ok: true,
                chain_ok: true,
                chain_up_mbps: Some(18.0),
                chain_down_mbps: Some(2.4),
                chain_http_status_error: false,
            },
            RelayBatchSpeedObservation {
                direct_ok: false,
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
                chain_http_status_error: false,
            },
        ];
        assert!(
            !evaluate_relay_batch_reference_health(&two_moderate_one_dead).reference_suspect,
            "an unreachable dead relay must not trigger directional collapse across moderate peers"
        );
        assert!(is_relay_observation_individually_dead(&two_moderate_one_dead[2]));
        assert!(!is_relay_observation_individually_dead(&two_moderate_one_dead[0]));
        assert!(!is_relay_observation_individually_dead(&all_403[0]));
    }

    #[test]
    fn legacy_direct_last_mbps_never_masks_degraded_direct_download() {
        // Older single-hop writer populated `last_mbps` from direct upload while explicit E2E
        // columns (`last_up_mbps`, `last_down_mbps`) remained `None` and `last_direct_down_mbps`
        // was degraded (`1.2 Mbps < 2.0`). Must remain degraded and never whitewashed as E2E.
        let legacy_direct_row = PreAccelRelay {
            id: "r-leg".into(),
            name: "Legacy-Direct".into(),
            protocol: "anytls".into(),
            server: "203.0.113.80".into(),
            port: 443,
            password: "pw".into(),
            enabled: true,
            priority: 1,
            last_probe_ms: Some(20.0),
            last_mbps: Some(18.0),
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: Some(18.0),
            last_direct_down_mbps: Some(1.2),
            ..Default::default()
        };
        assert!(
            is_relay_throughput_degraded(&legacy_direct_row),
            "legacy single-hop last_mbps must NOT mask degraded direct download"
        );
        assert!(!is_relay_throughput_collapsed(&legacy_direct_row));
        assert!(is_relay_soft_throughput_degraded_only(
            &legacy_direct_row,
            &[legacy_direct_row.clone()]
        ));
        let reason = describe_relay_degradation_reason(
            &legacy_direct_row,
            &[legacy_direct_row.clone()],
        );
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("单跳直连下行")),
            "describe_relay_degradation_reason must share resolve_effective_e2e_speeds and report direct-hop dip"
        );
        // Comparing equal-priority E2E-measured peer vs legacy-direct row must NOT place the
        // legacy-direct row in tier-0 E2E.
        let mut e2e_peer = legacy_direct_row.clone();
        e2e_peer.id = "r-e2e".into();
        e2e_peer.last_up_mbps = Some(10.0);
        e2e_peer.last_down_mbps = Some(10.0);
        assert_eq!(
            cmp_healthy_relays(&e2e_peer, &legacy_direct_row),
            std::cmp::Ordering::Less,
            "genuine E2E relay must outrank legacy direct-only row in cmp_healthy_relays"
        );
        // When `last_speed_ref_node` is populated, legacy `last_mbps` IS acknowledged as E2E.
        let mut legacy_e2e_ref = legacy_direct_row.clone();
        legacy_e2e_ref.last_speed_ref_node = Some("TW-05".into());
        assert!(!is_relay_throughput_degraded(&legacy_e2e_ref));
    }

    #[test]
    fn affinity_fallback_five_tier_ordering_respects_cross_host_priority_ipv6_and_dedup() {
        let mut r_aff_primary = mk_relay("r-aff-a", "Aff-AnyTLS", "198.51.100.10", "anytls", 10);
        r_aff_primary.last_probe_ms = Some(20.0);
        r_aff_primary.supports_ipv6 = true;

        // Same physical host, higher numeric priority (better) than cross-host, MUST still be Tier 3
        // behind Tier 2 cross-physical-host healthy backups!
        let mut r_same_host_hy2 = mk_relay("r-aff-hy2", "Aff-Hy2", "198.51.100.10", "hysteria2", 1);
        r_same_host_hy2.last_probe_ms = Some(19.0);
        r_same_host_hy2.supports_ipv6 = true;

        // Cross-physical-host healthy backup (IPv4 only) -> Tier 2 for IPv4, excluded for IPv6-only.
        let mut r_cross_v4 = mk_relay("r-cross-v4", "Cross-V4", "203.0.113.20", "anytls", 5);
        r_cross_v4.last_probe_ms = Some(22.0);
        r_cross_v4.supports_ipv6 = false;

        // Cross-physical-host healthy backup (IPv6 capable) -> Tier 2 for both IPv4 & IPv6-only.
        let mut r_cross_v6 = mk_relay("r-cross-v6", "Cross-V6", "203.0.113.30", "anytls", 8);
        r_cross_v6.last_probe_ms = Some(24.0);
        r_cross_v6.supports_ipv6 = true;

        // Falsified physical host (present in tested_relay_hosts, not in affinity hosts) -> excluded.
        let mut r_falsified = mk_relay("r-falsified", "Falsified-Host", "192.0.2.40", "anytls", 2);
        r_falsified.last_probe_ms = Some(18.0);
        r_falsified.supports_ipv6 = true;

        // Non-falsified degraded relay -> Tier 4 (behind Tier 3 same-host healthy).
        let mut r_degraded = mk_relay("r-deg", "Degraded-Host", "203.0.113.50", "anytls", 3);
        r_degraded.last_probe_ms = Some(21.0);
        r_degraded.last_up_mbps = Some(0.5);
        r_degraded.supports_ipv6 = true;

        let enabled = vec![
            r_aff_primary.clone(),
            r_same_host_hy2.clone(),
            r_cross_v4.clone(),
            r_cross_v6.clone(),
            r_falsified.clone(),
            r_degraded.clone(),
        ];
        let tested = vec![
            "198.51.100.10".to_string(),
            "192.0.2.40".to_string(),
        ];

        // IPv4 node: Tier 1 (r-aff-a) -> Tier 2 cross-host healthy (r-cross-v4, r-cross-v6)
        // -> Tier 3 same-host healthy (r-aff-hy2) -> Tier 4 degraded (r-deg); falsified excluded!
        let expanded_v4 = expand_affinity_fallback_relays(
            &[&r_aff_primary],
            &enabled,
            false,
            Some(&tested),
        );
        let ids_v4: Vec<&str> = expanded_v4.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids_v4,
            vec!["r-aff-a", "r-cross-v4", "r-cross-v6", "r-aff-hy2", "r-deg"]
        );

        // IPv6-only node: `r-cross-v4` (supports_ipv6=false) MUST be omitted across Tiers 2-4.
        let expanded_v6 = expand_affinity_fallback_relays(
            &[&r_aff_primary],
            &enabled,
            true,
            Some(&tested),
        );
        let ids_v6: Vec<&str> = expanded_v6.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids_v6,
            vec!["r-aff-a", "r-cross-v6", "r-aff-hy2", "r-deg"]
        );

        // Builder deduplicates by FULL final `ordered_ids` (different final backup sets get distinct groups).
        let id_to_name = build_compiled_relay_id_to_proxy_name(&enabled);
        let mut reserved: HashSet<String> = HashSet::new();
        let mut builder = AffinityGroupPoolBuilder::new();
        let g1 = builder
            .allocate_group_for_relays_with_failover(
                &[&r_aff_primary],
                &enabled,
                false,
                Some(&tested),
                &id_to_name,
                DEFAULT_DOMESTIC_204_PRIMARY,
                30,
                &mut reserved,
            )
            .expect("group 1");
        let g1_dup = builder
            .allocate_group_for_relays_with_failover(
                &[&r_aff_primary],
                &enabled,
                false,
                Some(&tested),
                &id_to_name,
                DEFAULT_DOMESTIC_204_PRIMARY,
                30,
                &mut reserved,
            )
            .expect("group 1 dedup");
        let g2_v6 = builder
            .allocate_group_for_relays_with_failover(
                &[&r_aff_primary],
                &enabled,
                true,
                Some(&tested),
                &id_to_name,
                DEFAULT_DOMESTIC_204_PRIMARY,
                30,
                &mut reserved,
            )
            .expect("group 2 ipv6");
        assert_eq!(g1, format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Aff-AnyTLS"));
        assert_eq!(g1_dup, g1);
        assert_ne!(g2_v6, g1);
        assert_eq!(g2_v6, format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Aff-AnyTLS (2)"));
    }

    #[test]
    fn affinity_group_degraded_direct_chain_predicate_isolates_exact_group_only() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        let group_a = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}CMCC-NJ");
        let group_b = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Ali-SH");

        assert!(is_affinity_group_degraded_direct_chain(
            &s(&["DIRECT", &group_a]),
            &group_a
        ));
        assert!(is_affinity_group_degraded_direct_chain(
            &s(&["direct", &group_a, "TW-01"]),
            &group_a
        ));

        // Negative: different affinity group, ordinary DIRECT, global preaccel, healthy relay, non-affinity prefix.
        assert!(!is_affinity_group_degraded_direct_chain(
            &s(&["DIRECT", &group_b]),
            &group_a
        ));
        assert!(!is_affinity_group_degraded_direct_chain(
            &s(&["DIRECT"]),
            &group_a
        ));
        assert!(!is_affinity_group_degraded_direct_chain(
            &s(&["DIRECT", "Match"]),
            &group_a
        ));
        assert!(!is_affinity_group_degraded_direct_chain(
            &s(&["DIRECT", PREACCEL_SELECT_GROUP]),
            &group_a
        ));
        assert!(!is_affinity_group_degraded_direct_chain(
            &s(&["CMCC-NJ", &group_a]),
            &group_a
        ));
        assert!(!is_affinity_group_degraded_direct_chain(
            &s(&["DIRECT", PREACCEL_SELECT_GROUP]),
            PREACCEL_SELECT_GROUP
        ));
        assert!(!is_affinity_group_degraded_direct_chain(
            &s(&["DIRECT", "DIRECT"]),
            "DIRECT"
        ));
    }
}
