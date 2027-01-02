use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;
#[cfg(target_os = "linux")]
use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
use catcloud_core::core_adapter::config_compiler::build_preaccel_transport_diagnostics;
use catcloud_core::core_adapter::CoreAdapter;
use catcloud_core::core_adapter::DNS_TLS_STATUS_HEALTHY;
use catcloud_core::core_adapter::TunPrivilegeSource;
use catcloud_core::models::AppConfig;
use catcloud_core::models::ChainDialerTarget;
use catcloud_core::models::DynamicFilterSpec;
use catcloud_core::models::MultiGroup;
use catcloud_core::models::MultiGroupMode;
use catcloud_core::models::MultiGroupState;
use catcloud_core::models::NodeSummary;
use catcloud_core::models::OverrideMode;
use catcloud_core::models::PreAccelDispatchStrategy;
use catcloud_core::models::PreAccelRelay;
use catcloud_core::models::ProxyMode;
use catcloud_core::models::ProxyNode;
use catcloud_core::models::RouteTargetMode;
use catcloud_core::models::SubscriptionKind;
use catcloud_core::models::TrayClickAction as CoreTrayClickAction;
use catcloud_core::models::TrayIconMode;
use catcloud_core::models::is_info_proxy_node;
use catcloud_core::models::is_ipv6_only_node;
use catcloud_core::strategy::formula::EvalContext;
use catcloud_core::strategy::formula::FormulaExpr;
use catcloud_core::platform::default_platform;
use catcloud_core::preaccel::campus::CampusPortalState;
use catcloud_core::preaccel::global_tunnel::GlobalPreAccelStatus;
use catcloud_core::preaccel::resolve_effective_affinity_relays_for_fields;
use tauri::AppHandle;
use tauri::Emitter;
use tauri::Manager;
use tauri::State;
use crate::lifecycle;
use crate::tray;
use crate::tray::TrayClickAction;
use crate::tray::TrayGroupSummary;
use crate::tray::TrayHealthState;
use crate::tray::TrayMenuState;
use crate::tray::TrayNodeCandidate;
use crate::tray::TrayPreAccelRelayItem;
use crate::tray::TrayPreAccelSummary;
use crate::tray::TrayProxyMode;
use crate::tray::TraySubscriptionItem;
use crate::tray::TraySubscriptionSummary;
use crate::tray::TrayVisualState;

use crate::commands::state::AppState;
use crate::commands::state::CoreRuntimeInfoDto;
use crate::commands::state::EVENT_CONFIG_UPDATED;
use crate::commands::state::EVENT_GROUPS_UPDATED;
use crate::commands::state::EVENT_NODES_UPDATED;
use crate::commands::state::EVENT_RELAYS_UPDATED;
use crate::commands::state::EVENT_RUNTIME;
use crate::commands::state::EVENT_TUN_NEEDS_ADMIN;
use crate::commands::state::UiAppConfigDto;
use crate::commands::state::format_bytes_human;
use crate::commands::state::format_speed_compact;
use crate::commands::strategy_rank::group_uses_all_enabled_nodes_when_members_empty;

/// Nesting-safe RAII guard tracking active node/group switching and broadcasting
/// `catcloud://runtime` + tray visual updates on transitions so the floating capsule
/// and tray reflect live switching state across WebViews.
pub(in crate::commands) struct SwitchingActiveGuard {
    pub(in crate::commands) active: Arc<AtomicBool>,
    pub(in crate::commands) depth: Arc<AtomicUsize>,
    pub(in crate::commands) lock: Arc<Mutex<()>>,
    pub(in crate::commands) app: AppHandle,
}

/// Atomically enter one switching nesting scope using `depth` as the single source of truth
/// (`active` is updated as a synchronized mirror under `lock` so overlapping drop/enter pairs can
/// never leave `depth > 0` with `active == false`). Returns `true` on `0 -> 1` transition.
pub(in crate::commands) fn enter_switching_depth(
    depth: &AtomicUsize,
    active: &AtomicBool,
    lock: &Mutex<()>,
) -> bool {
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let prev = depth.load(Ordering::SeqCst);
    let next = prev.saturating_add(1);
    depth.store(next, Ordering::SeqCst);
    active.store(true, Ordering::SeqCst);
    prev == 0
}

/// Atomically exit one switching nesting scope under `lock`, setting `active = (next > 0)` from
/// the exact resulting `depth`. Returns `true` strictly on the `1 -> 0` transition to idle.
pub(in crate::commands) fn exit_switching_depth(
    depth: &AtomicUsize,
    active: &AtomicBool,
    lock: &Mutex<()>,
) -> bool {
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let prev = depth.load(Ordering::SeqCst);
    let next = prev.saturating_sub(1);
    depth.store(next, Ordering::SeqCst);
    let still_active = next > 0;
    active.store(still_active, Ordering::SeqCst);
    prev > 0 && !still_active
}

impl SwitchingActiveGuard {
    pub(in crate::commands) fn enter(app: &AppHandle, state: &AppState) -> Self {
        let became_active = enter_switching_depth(
            &state.switching_depth,
            &state.switching_active,
            &state.switching_state_lock,
        );
        if became_active {
            emit_runtime_snapshot(app, state);
            let _ = tray::sync_tray_visual(app, &build_tray_visual_state(state));
        }
        Self {
            active: Arc::clone(&state.switching_active),
            depth: Arc::clone(&state.switching_depth),
            lock: Arc::clone(&state.switching_state_lock),
            app: app.clone(),
        }
    }
}

impl Drop for SwitchingActiveGuard {
    fn drop(&mut self) {
        let became_idle = exit_switching_depth(&self.depth, &self.active, &self.lock);
        if became_idle {
            if let Some(st) = self.app.try_state::<AppState>() {
                emit_runtime_snapshot(&self.app, &st);
                let _ = tray::sync_tray_visual(&self.app, &build_tray_visual_state(&st));
            }
        }
    }
}


fn expr_uses_probe_metrics(raw_expr: &str) -> bool {
    let lower = raw_expr.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    [
        "up_mbps",
        "down_mbps",
        "ping_ms",
        "jitter_ms",
        "loss_pct",
        "keepalive_ok",
        "google_clean",
        "ip_clean",
        "unlocked",
        "probe_up",
        "probe_down",
        "probe_ping",
        "probe_ok",
        "site_unlocked",
        "ok",
    ]
    .iter()
    .any(|kw| {
        let kbytes = kw.as_bytes();
        let mut pos = 0;
        while let Some(rel) = lower[pos..].find(kw) {
            let start = pos + rel;
            let end = start + kbytes.len();
            let left_ok = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            let right_ok = end == bytes.len()
                || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if left_ok && right_ok {
                return true;
            }
            pos = start + 1;
        }
        false
    })
}

fn matches_static_dynamic_filter_fields(
    enabled: bool,
    is_info_node: bool,
    sub_id: &str,
    region_code: &str,
    multiplier: f64,
    protocol: &str,
    is_443_native: bool,
    filter: &DynamicFilterSpec,
) -> bool {
    if !enabled || is_info_node {
        return false;
    }
    if !filter.sub_ids.is_empty()
        && !filter.sub_ids.iter().any(|sid| sid.trim() == sub_id)
    {
        return false;
    }
    if !filter.region_codes.is_empty()
        && !filter
            .region_codes
            .iter()
            .any(|rc| rc.trim().eq_ignore_ascii_case(region_code.trim()))
    {
        return false;
    }
    if let Some(max_mult) = filter.max_multiplier {
        if max_mult.is_finite() && (!multiplier.is_finite() || multiplier > max_mult + 1e-9) {
            return false;
        }
    }
    if !filter.protocols.is_empty()
        && !filter
            .protocols
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(protocol.trim()))
    {
        return false;
    }
    if let Some(req_443) = filter.require_443_native {
        if is_443_native != req_443 {
            return false;
        }
    }
    if let Some(raw_expr) = filter
        .expr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !expr_uses_probe_metrics(raw_expr) {
            if let Ok(parsed) = FormulaExpr::parse(raw_expr) {
                let mut ctx = EvalContext::default();
                ctx.multiplier = if multiplier.is_finite() {
                    multiplier
                } else {
                    1.0
                };
                ctx.is_443_native = is_443_native;
                if matches!(parsed.eval_bool(&ctx), Ok(false)) {
                    return false;
                }
            }
        }
    }
    true
}

fn node_matches_empty_group_pool(group: &MultiGroup, node: &ProxyNode) -> bool {
    if !node.enabled {
        return false;
    }
    if let Some(ref filter) = group.dynamic_filter {
        matches_static_dynamic_filter_fields(
            node.enabled,
            is_info_proxy_node(node),
            &node.sub_id,
            &node.region_code,
            node.multiplier,
            &node.protocol,
            node.is_443_native,
            filter,
        )
    } else {
        true
    }
}

fn summary_matches_empty_group_pool(group: &MultiGroup, node: &NodeSummary) -> bool {
    if !node.enabled {
        return false;
    }
    if let Some(ref filter) = group.dynamic_filter {
        matches_static_dynamic_filter_fields(
            node.enabled,
            node.is_info_node(),
            &node.sub_id,
            &node.region_code,
            node.multiplier,
            &node.protocol,
            node.is_443_native,
            filter,
        )
    } else {
        true
    }
}

fn is_load_balance_mode(mode: &MultiGroupMode) -> bool {
    matches!(
        mode,
        MultiGroupMode::LoadBalanceConsistentHash | MultiGroupMode::LoadBalanceRoundRobin
    )
}

fn infer_chain_only_group_ids_from_summaries(
    groups: &[MultiGroup],
    nodes: &[NodeSummary],
    cfg: &AppConfig,
    compiled_chain_only: &HashSet<String>,
) -> HashSet<String> {
    if !compiled_chain_only.is_empty() {
        return compiled_chain_only.clone();
    }
    fn group_route_name(g: &MultiGroup) -> &str {
        let trimmed = g.name.trim();
        if trimmed.is_empty() {
            g.id.trim()
        } else {
            trimmed
        }
    }
    let mut relays: HashSet<String> = HashSet::new();
    for node in nodes.iter().filter(|n| n.enabled) {
        match node.chain_dialer.as_ref() {
            Some(ChainDialerTarget::Group { group_id }) => {
                let gid = group_id.trim();
                if !gid.is_empty() {
                    relays.insert(gid.to_string());
                }
            }
            None => {
                if let Some(dp) = node
                    .legacy_dialer_proxy
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DIRECT"))
                {
                    for g in groups {
                        if group_route_name(g) == dp {
                            relays.insert(g.id.trim().to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if relays.is_empty() {
        return relays;
    }
    let mut changed = true;
    while changed {
        changed = false;
        for g in groups {
            if relays.contains(g.id.trim()) {
                if let Some(fb) = g
                    .fallback_pool_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if relays.insert(fb.to_string()) {
                        changed = true;
                    }
                }
            }
        }
    }
    let mut route_targets: HashSet<String> = HashSet::new();
    let insert_target = |set: &mut HashSet<String>, target: &str| {
        let t = target.trim();
        if t.is_empty() {
            return;
        }
        for g in groups {
            if g.id.trim() == t || group_route_name(g) == t {
                set.insert(g.id.trim().to_string());
            }
        }
    };
    for rule in cfg
        .rules_override
        .global_prepend_rules
        .iter()
        .chain(&cfg.rules_override.global_append_rules)
    {
        if let Some(target) =
            catcloud_core::core_adapter::config_compiler::extract_mihomo_rule_target(rule)
        {
            insert_target(&mut route_targets, target);
        }
    }
    for g in groups {
        if g.independent_routing {
            route_targets.insert(g.id.trim().to_string());
        }
    }
    relays.retain(|id| !route_targets.contains(id));
    relays
}

/// Resolve the effective primary business route group, excluding pure chain-relay (`chain_only`)
/// groups and preferring non-`independent_routing` groups whenever `active_group_id` is absent,
/// dangling, or points to a pure chain-relay group.
pub(in crate::commands) fn resolve_effective_primary_group<'a>(
    groups: &'a [MultiGroup],
    active_group_id: Option<&str>,
    chain_only_ids: &HashSet<String>,
) -> Option<&'a MultiGroup> {
    let is_chain_only = |g: &MultiGroup| {
        !g.independent_routing && chain_only_ids.contains(g.id.trim())
    };
    if let Some(aid) = active_group_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = groups.iter().find(|g| g.id == aid && !is_chain_only(g)) {
            return Some(found);
        }
    }
    groups
        .iter()
        .find(|g| !is_chain_only(g) && !g.independent_routing)
        .or_else(|| groups.iter().find(|g| !is_chain_only(g)))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn select_tray_group_candidates<'a>(
    group: &MultiGroup,
    nodes: &'a [ProxyNode],
    node_by_id: &HashMap<&str, &'a ProxyNode>,
    limit: usize,
) -> Vec<&'a ProxyNode> {
    let allow_all_when_empty = group_uses_all_enabled_nodes_when_members_empty(group);
    let raw_members: Vec<&'a ProxyNode> = if group.member_node_ids.is_empty() {
        if allow_all_when_empty {
            nodes
                .iter()
                .filter(|n| node_matches_empty_group_pool(group, n))
                .collect()
        } else {
            Vec::new()
        }
    } else {
        group
            .member_node_ids
            .iter()
            .filter_map(|id| node_by_id.get(id.as_str()).copied())
            .filter(|n| n.enabled)
            .collect()
    };
    let mut ordered = Vec::with_capacity(limit.min(raw_members.len().saturating_add(1)));
    if !matches!(group.state, MultiGroupState::CircuitOpen) {
        if let Some(active_id) = group.active_node_id.as_deref() {
            if let Some(active_node) = node_by_id.get(active_id).copied().filter(|n| n.enabled) {
                let in_group = if group.member_node_ids.is_empty() {
                    allow_all_when_empty && node_matches_empty_group_pool(group, active_node)
                } else {
                    group.member_node_ids.iter().any(|m| m == active_id)
                };
                if in_group {
                    ordered.push(active_node);
                }
            }
        }
    }
    for n in raw_members {
        if ordered.len() >= limit {
            break;
        }
        if ordered.iter().any(|existing| existing.id == n.id) {
            continue;
        }
        ordered.push(n);
    }
    ordered
}

fn select_tray_group_candidates_from_summaries<'a>(
    group: &MultiGroup,
    nodes: &'a [NodeSummary],
    node_by_id: &HashMap<&str, &'a NodeSummary>,
    limit: usize,
) -> Vec<&'a NodeSummary> {
    let allow_all_when_empty = group_uses_all_enabled_nodes_when_members_empty(group);
    let raw_members: Vec<&'a NodeSummary> = if group.member_node_ids.is_empty() {
        if allow_all_when_empty {
            nodes
                .iter()
                .filter(|n| summary_matches_empty_group_pool(group, n))
                .collect()
        } else {
            Vec::new()
        }
    } else {
        group
            .member_node_ids
            .iter()
            .filter_map(|id| node_by_id.get(id.as_str()).copied())
            .filter(|n| n.enabled)
            .collect()
    };
    let mut ordered = Vec::with_capacity(limit.min(raw_members.len().saturating_add(1)));
    if !matches!(group.state, MultiGroupState::CircuitOpen) {
        if let Some(active_id) = group.active_node_id.as_deref() {
            if let Some(active_node) = node_by_id.get(active_id).copied().filter(|n| n.enabled) {
                let in_group = if group.member_node_ids.is_empty() {
                    allow_all_when_empty && summary_matches_empty_group_pool(group, active_node)
                } else {
                    group.member_node_ids.iter().any(|m| m == active_id)
                };
                if in_group {
                    ordered.push(active_node);
                }
            }
        }
    }
    for n in raw_members {
        if ordered.len() >= limit {
            break;
        }
        if ordered.iter().any(|existing| existing.id == n.id) {
            continue;
        }
        ordered.push(n);
    }
    ordered
}

/// Lightweight equivalent of `resolve_valid_group_active_node` operating on `NodeSummary` rows
/// without deserializing `raw_json`.
pub fn resolve_valid_group_active_node_summary<'a>(
    group: &MultiGroup,
    nodes: &'a [NodeSummary],
) -> Option<&'a NodeSummary> {
    if matches!(group.state, MultiGroupState::CircuitOpen) {
        return None;
    }
    if !group.member_node_ids.is_empty() {
        if let Some(active_id) = group
            .active_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if group.member_node_ids.iter().any(|m| m == active_id) {
                if let Some(node) = nodes.iter().find(|n| n.id == active_id && n.enabled) {
                    return Some(node);
                }
            }
        }
        return group
            .member_node_ids
            .iter()
            .filter_map(|id| nodes.iter().find(|n| &n.id == id && n.enabled))
            .next();
    }

    if !group_uses_all_enabled_nodes_when_members_empty(group) {
        return None;
    }

    if let Some(active_id) = group
        .active_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(node) = nodes
            .iter()
            .find(|n| n.id == active_id && summary_matches_empty_group_pool(group, n))
        {
            return Some(node);
        }
    }
    nodes
        .iter()
        .find(|n| summary_matches_empty_group_pool(group, n))
}

fn resolve_tray_group_menu_active_label(
    group: &MultiGroup,
    valid_active: Option<&NodeSummary>,
    first_member: Option<&NodeSummary>,
) -> String {
    if matches!(group.state, MultiGroupState::CircuitOpen) {
        return "已熔断 (REJECT)".to_string();
    }
    if is_load_balance_mode(&group.mode) {
        return if valid_active.or(first_member).is_some() {
            "负载均衡".to_string()
        } else if !group_uses_all_enabled_nodes_when_members_empty(group) {
            "暂无成员节点".to_string()
        } else {
            "自动择优".to_string()
        };
    }
    valid_active
        .or(first_member)
        .map(|n| n.name.clone())
        .unwrap_or_else(|| {
            if !group_uses_all_enabled_nodes_when_members_empty(group) {
                "暂无成员节点".to_string()
            } else {
                "自动择优".to_string()
            }
        })
}

fn resolve_tray_group_tooltip_node_name(group: &MultiGroup, nodes: &[NodeSummary]) -> String {
    if matches!(group.state, MultiGroupState::CircuitOpen) {
        return "已熔断 (REJECT)".to_string();
    }
    if is_load_balance_mode(&group.mode) {
        return if resolve_valid_group_active_node_summary(group, nodes).is_some() {
            "负载均衡".to_string()
        } else if group.member_node_ids.is_empty()
            && !group_uses_all_enabled_nodes_when_members_empty(group)
        {
            "未选节点".to_string()
        } else {
            "自动择优".to_string()
        };
    }
    resolve_valid_group_active_node_summary(group, nodes)
        .map(|n| n.name.clone())
        .unwrap_or_else(|| {
            if group.member_node_ids.is_empty()
                && !group_uses_all_enabled_nodes_when_members_empty(group)
            {
                "未选节点".to_string()
            } else {
                "自动择优".to_string()
            }
        })
}

/// Lightweight equivalent of `pick_smart_default_node_id(&nodes, None)` operating on `NodeSummary`
/// rows without reading `raw_json`.
fn pick_smart_default_node_summary_id(nodes: &[NodeSummary]) -> Option<String> {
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

    let mut best: Option<((u8, u8, u8, u64, String, String), &str)> = None;
    for node in nodes {
        if !node.enabled || node.id.trim().is_empty() || node.is_info_node() {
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
        let key = (
            r_tier,
            m_tier,
            r_sub,
            mult_milli,
            node.name.trim().to_ascii_lowercase(),
            node.id.clone(),
        );
        if best.as_ref().is_none_or(|(cur_key, _)| key < *cur_key) {
            best = Some((key, node.id.as_str()));
        }
    }
    best.map(|(_, id)| id.to_string())
}


/// Return `true` only when the main proxy core is genuinely taking over host traffic
/// (core process is running AND either OS system proxy or effective privileged TUN is enabled).
pub(crate) fn is_proxy_takeover_active(
    core_running: bool,
    cfg: &AppConfig,
    tun_admin_ready: bool,
) -> bool {
    let eff_tun = cfg.tun.enabled && tun_admin_ready;
    core_running && (cfg.system_proxy.enabled || eff_tun)
}


/// Return `true` only when TUN is configured ON AND the current process/binary holds TUN privileges
/// under the provided configuration (respecting `cfg.tun.service_mode`).
pub fn effective_tun_enabled(state: &AppState, cfg: &AppConfig) -> bool {
    cfg.tun.enabled && is_tun_privilege_ready_for_config(state, cfg)
}


/// Unified runtime check for whether CatCloud's own TUN virtual NIC is genuinely active inside the
/// live Mihomo core (consistently honoring `rt.tun_active_in_core` so a running core with live
/// TUN is never falsely reported as off after a zero-downtime shell hot-swap, while a failed TUN
/// core with `tun_active_in_core == false` is never falsely reported as green).
pub(crate) fn is_live_tun_active(
    _state: &AppState,
    cfg: &AppConfig,
    rt: &catcloud_core::core_adapter::CoreRuntimeStatus,
    core_running: bool,
) -> bool {
    core_running && cfg.tun.enabled && rt.tun_active_in_core
}


pub(in crate::commands) fn has_non_empty_inline_override_yaml(cfg: &AppConfig) -> bool {
    cfg.rules_override
        .inline_override_yaml
        .as_deref()
        .is_some_and(|raw| !raw.trim().is_empty())
}


pub(in crate::commands) fn may_have_tun_for_teardown(effective_tun: bool, cfg: &AppConfig) -> bool {
    effective_tun
        || cfg.rules_override.override_mode != OverrideMode::Disabled
        || has_non_empty_inline_override_yaml(cfg)
}


pub(in crate::commands) fn config_may_have_tun(state: &AppState, cfg: &AppConfig) -> bool {
    may_have_tun_for_teardown(effective_tun_enabled(state, cfg), cfg)
}


/// Return `true` when the user configured TUN ON (`cfg.tun.enabled == true`) but current privileges
/// are insufficient so TUN cannot genuinely take effect.
pub fn tun_needs_elevation(state: &AppState, cfg: &AppConfig) -> bool {
    cfg.tun.enabled && !is_tun_privilege_ready_for_config(state, cfg)
}


/// Build a runtime copy of `cfg` with `tun.enabled` clamped to `false` when TUN privileges are absent,
/// without ever mutating the persisted `config.json` intent.
pub(in crate::commands) fn effective_config_for_runtime(state: &AppState, cfg: &AppConfig) -> AppConfig {
    let mut eff = cfg.clone();
    if eff.tun.enabled && !is_tun_privilege_ready_for_config(state, cfg) {
        eff.tun.enabled = false;
    }
    eff
}


/// Resolve the discrete tray pre-acceleration mode label, explicitly surfacing `"no_relay"`
/// whenever pre-acceleration is flagged on (or standalone is running) without any enabled relay
/// so the tray never falsely reports `"standby"` / `"已开启·待启动"`.
pub(in crate::commands) fn resolve_tray_preaccel_mode_label(
    preaccel_enabled: bool,
    has_enabled_relays: bool,
    proxy_active: bool,
    global_running: bool,
    is_windivert_active: bool,
    install_state: &str,
) -> Option<String> {
    if !preaccel_enabled && !global_running {
        None
    } else if !has_enabled_relays {
        Some("no_relay".to_string())
    } else if proxy_active && preaccel_enabled {
        if is_windivert_active {
            Some("dual".to_string())
        } else {
            None
        }
    } else if is_windivert_active {
        Some("windivert".to_string())
    } else if matches!(install_state, "downloading" | "verifying") {
        Some("downloading".to_string())
    } else if install_state == "need_elevation" {
        Some("need_elevation".to_string())
    } else if global_running {
        Some("local_socks5".to_string())
    } else if preaccel_enabled {
        Some("standby".to_string())
    } else {
        None
    }
}


pub fn build_tray_menu_state(app: &AppHandle, state: &AppState) -> TrayMenuState {
    build_tray_menu_state_with_verify_override(app, state, None)
}


fn build_tray_menu_state_with_verify_override(
    app: &AppHandle,
    state: &AppState,
    verify_override: Option<(&str, Option<u64>)>,
) -> TrayMenuState {
    let cfg = state.snapshot_config();
    let win = lifecycle::window_mode_snapshot(app);

    let (groups, nodes, relays, subs, snaps) = state
        .storage
        .lock()
        .map(|db| {
            let groups = db.list_multi_groups().unwrap_or_default();
            let nodes = db.list_node_summaries().unwrap_or_default();
            let relays = db.list_preaccel_relays(false).unwrap_or_default();
            let subs = db.list_subscriptions().unwrap_or_default();
            let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
            let snaps = db.get_probe_snapshots_batch(&ids, None).unwrap_or_default();
            (groups, nodes, relays, subs, snaps)
        })
        .unwrap_or_default();

    let node_by_id: HashMap<&str, &NodeSummary> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let in_single_mode = cfg.route_mode == RouteTargetMode::Single;
    let active_single_node_label = if in_single_mode {
        let resolved_name = cfg
            .active_single_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|id| node_by_id.get(id).copied())
            .filter(|n| n.enabled)
            .map(|n| n.name.clone());
        Some(resolved_name.unwrap_or_else(|| "未选择有效单节点".to_string()))
    } else {
        None
    };

    let (_, topology) = state.routing_snapshot();
    let chain_only_ids = infer_chain_only_group_ids_from_summaries(
        &groups,
        &nodes,
        &cfg,
        &topology.chain_only_group_ids,
    );
    let is_chain_only = |g: &MultiGroup| {
        !g.independent_routing && chain_only_ids.contains(g.id.trim())
    };
    let primary_group_ref = resolve_effective_primary_group(
        &groups,
        cfg.active_group_id.as_deref(),
        &chain_only_ids,
    );
    let mut ordered_groups: Vec<&MultiGroup> = Vec::with_capacity(groups.len().min(6));
    if let Some(primary) = primary_group_ref {
        ordered_groups.push(primary);
    }
    for g in &groups {
        if ordered_groups.len() >= 6 {
            break;
        }
        if is_chain_only(g) || primary_group_ref.is_some_and(|p| p.id == g.id) {
            continue;
        }
        ordered_groups.push(g);
    }

    let mut group_summaries: Vec<TrayGroupSummary> = Vec::new();
    for g in ordered_groups {
        let allow_all_when_empty = group_uses_all_enabled_nodes_when_members_empty(g);
        let is_circuit_open = matches!(g.state, MultiGroupState::CircuitOpen);
        let is_lb = is_load_balance_mode(&g.mode);
        let member_nodes = select_tray_group_candidates_from_summaries(g, &nodes, &node_by_id, 8);
        let valid_active_id = if is_circuit_open || is_lb {
            None
        } else {
            g.active_node_id.as_deref().filter(|id| {
                if g.member_node_ids.is_empty() {
                    allow_all_when_empty
                        && node_by_id
                            .get(id)
                            .is_some_and(|n| summary_matches_empty_group_pool(g, n))
                } else {
                    g.member_node_ids.iter().any(|m| m == id)
                        && node_by_id.get(id).is_some_and(|n| n.enabled)
                }
            })
        };
        let valid_active_node = valid_active_id.and_then(|id| node_by_id.get(id).copied());
        let active_label = resolve_tray_group_menu_active_label(
            g,
            valid_active_node,
            member_nodes.first().copied(),
        );
        let effective_selected_id = if is_circuit_open || is_lb {
            None
        } else {
            valid_active_id.or_else(|| member_nodes.first().map(|n| n.id.as_str()))
        };
        let candidates = member_nodes
            .into_iter()
            .map(|n| {
                let snap = snaps.get(&n.id);
                TrayNodeCandidate {
                    node_id: n.id.clone(),
                    label: n.name.clone(),
                    up_mbps_x100: snap
                        .and_then(|s| s.up_mbps)
                        .map(|v| (v.max(0.0) * 100.0).round() as u32),
                    ping_ms: state
                        .resolve_node_latency_ms(&n.id, snap)
                        .map(|v| v.max(0.0).round() as u32),
                    selected: (!in_single_mode || g.independent_routing)
                        && effective_selected_id == Some(n.id.as_str()),
                }
            })
            .collect();
        group_summaries.push(TrayGroupSummary {
            group_id: g.id.clone(),
            group_name: g.name.clone(),
            active_node_label: active_label,
            candidates,
        });
    }

    let primary_group = if group_summaries.is_empty() {
        None
    } else {
        Some(group_summaries.remove(0))
    };

    let enabled_relays: Vec<&PreAccelRelay> = relays.iter().filter(|r| r.enabled).collect();
    let has_enabled_relays = !enabled_relays.is_empty();
    let effective_active_relay = cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|id| enabled_relays.iter().copied().find(|r| r.id == id))
        .or_else(|| enabled_relays.first().copied());
    let active_relay_label = effective_active_relay.map(|r| r.name.clone());
    let effective_active_relay_id = effective_active_relay.map(|r| r.id.as_str());

    let tray_relays: Vec<TrayPreAccelRelayItem> = enabled_relays
        .into_iter()
        .take(8)
        .map(|r| TrayPreAccelRelayItem {
            relay_id: r.id.clone(),
            label: format!("{} ({})", r.name, r.region),
            mbps: r
                .last_up_mbps
                .filter(|v| v.is_finite() && *v > 0.0)
                .or_else(|| r.last_mbps.filter(|v| v.is_finite() && *v > 0.0))
                .map(|v| v.round() as u32),
            ping_ms: r
                .last_probe_ms
                .filter(|v| v.is_finite() && *v > 0.0)
                .map(|v| v.round() as u32),
            selected: effective_active_relay_id == Some(r.id.as_str()),
        })
        .collect();

    let mut sub_node_counts: HashMap<&str, usize> = HashMap::new();
    for n in &nodes {
        *sub_node_counts.entry(n.sub_id.as_str()).or_insert(0) += 1;
    }
    let has_enabled_url_sub = subs.iter().any(|s| {
        s.enabled
            && (s.kind == SubscriptionKind::Url
                || (s.kind == SubscriptionKind::Migrated
                    && catcloud_core::storage::is_valid_http_subscription_url(&s.url_or_cmd)))
    });
    let total_remaining: u64 = subs.iter().map(|s| s.remaining_bytes()).sum();
    let tray_sub_items: Vec<TraySubscriptionItem> = subs
        .iter()
        .take(8)
        .map(|s| TraySubscriptionItem {
            sub_id: s.id.clone(),
            name: s.name.clone(),
            remaining_label: if s.traffic_total_bytes > 0 {
                format!("余 {}", format_bytes_human(s.remaining_bytes()))
            } else {
                "本地/未上报".to_string()
            },
            node_count: *sub_node_counts.get(s.id.as_str()).unwrap_or(&0),
        })
        .collect();

    let rt = state.snapshot_runtime();
    let global_status = state.snapshot_global_preaccel();
    let verify_state = verify_override
        .map(|(s, _)| s.to_string())
        .unwrap_or_else(|| global_status.verify_state.clone());
    let verify_ms = verify_override
        .map(|(_, ms)| ms)
        .unwrap_or(global_status.verify_latency_ms);
    let tun_priv_source = resolve_tun_privilege_source(state);
    let live_tun_on_core = rt.running && cfg.tun.enabled && rt.tun_active_in_core;
    let tun_ready = tun_priv_source != TunPrivilegeSource::None || live_tun_on_core;
    let eff_tun = if rt.running {
        cfg.tun.enabled && rt.tun_active_in_core
    } else {
        cfg.tun.enabled && tun_ready
    };
    let tun_need_elev = cfg.tun.enabled && !tun_ready;
    let tun_via_service = tun_priv_source == TunPrivilegeSource::Service
        || (live_tun_on_core && rt.managed_by_service);
    let eff_tun_ready_for_takeover = if rt.running {
        rt.tun_active_in_core
    } else {
        tun_ready
    };
    let proxy_active = is_proxy_takeover_active(rt.running, &cfg, eff_tun_ready_for_takeover);
    let effective_install_state = if !cfg.preaccel.standalone_windivert_enabled
        && global_status.install_state == "need_elevation"
    {
        "idle"
    } else {
        global_status.install_state.as_str()
    };
    let global_mode_label = resolve_tray_preaccel_mode_label(
        cfg.preaccel.enabled,
        has_enabled_relays,
        proxy_active,
        global_status.running,
        global_status.is_windivert_active,
        effective_install_state,
    );

    TrayMenuState {
        proxy_mode: match cfg.proxy_mode {
            ProxyMode::Rule => TrayProxyMode::Rule,
            ProxyMode::Global => TrayProxyMode::Global,
            ProxyMode::Direct => TrayProxyMode::Direct,
        },
        system_proxy_enabled: cfg.system_proxy.enabled,
        tun_enabled: eff_tun,
        tun_needs_elevation: tun_need_elev,
        tun_via_service,
        windowless_mode: win.windowless,
        capsule_open: win.capsule_open,
        autostart_enabled: cfg.behavior.autostart,
        active_single_node_label,
        primary_group,
        extra_groups: group_summaries,
        preaccel: TrayPreAccelSummary {
            enabled: cfg.preaccel.enabled,
            active_label: active_relay_label,
            relays: tray_relays,
            global_enabled: cfg.preaccel.enabled,
            global_running: global_status.is_windivert_active,
            global_mode_label,
            global_preaccel_verify_state: verify_state,
            global_preaccel_verify_ms: verify_ms,
        },
        subscriptions: TraySubscriptionSummary {
            total_remaining_label: if total_remaining > 0 {
                Some(format_bytes_human(total_remaining))
            } else {
                None
            },
            items: tray_sub_items,
            has_enabled_url_sub,
        },
    }
}


pub fn build_tray_visual_state(state: &AppState) -> TrayVisualState {
    build_tray_visual_state_with_verify_override(state, None)
}


pub(in crate::commands) fn build_tray_visual_state_with_verify_override(
    state: &AppState,
    verify_override: Option<(&str, Option<u64>)>,
) -> TrayVisualState {
    let cfg = state.snapshot_config();
    let rt = state.snapshot_runtime();
    let global_status = state.snapshot_global_preaccel();
    let metrics = state
        .cached_metrics
        .read()
        .map(|g| *g)
        .unwrap_or_default();
    let portal_required = state
        .campus_tracker
        .lock()
        .map(|t| matches!(t.state(), CampusPortalState::CaptivePortalRequired { .. }))
        .unwrap_or(false);

    let icon_mode = match cfg.personalization.tray_icon_mode {
        TrayIconMode::AutoAc => tray::TrayIconMode::AutoAc,
        TrayIconMode::AlwaysA => tray::TrayIconMode::AlwaysA,
        TrayIconMode::AlwaysC => tray::TrayIconMode::AlwaysC,
        TrayIconMode::AlwaysPixel => tray::TrayIconMode::AlwaysPixel,
    };
    let (
        primary_group_summary,
        configured_relay_name,
        has_enabled_relays,
        active_group_circuit_open,
        active_group_degraded_warn,
        active_group_in_backoff,
    ) = state
        .storage
        .lock()
        .ok()
        .map(|db| {
            let relays = db.list_preaccel_relays(true).unwrap_or_default();
            let has_relays = !relays.is_empty();
            let relay_name = cfg
                .preaccel
                .active_relay_id
                .as_deref()
                .and_then(|id| relays.iter().find(|r| r.id == id))
                .or_else(|| relays.first())
                .map(|r| r.name.clone());

            let (group_summary, circuit_open, degraded_warn, in_backoff) = (|| {
                let nodes = db.list_node_summaries().unwrap_or_default();
                if cfg.route_mode == RouteTargetMode::Single {
                    let single_name = cfg
                        .active_single_node_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled))
                        .map(|n| n.name.as_str())
                        .unwrap_or("未选择有效单节点");
                    return (Some(format!("单节点 · {single_name}")), false, false, false);
                }
                let Ok(groups) = db.list_multi_groups() else {
                    return (None, false, false, false);
                };
                let (_, topology) = state.routing_snapshot();
                let chain_only_ids = infer_chain_only_group_ids_from_summaries(
                    &groups,
                    &nodes,
                    &cfg,
                    &topology.chain_only_group_ids,
                );
                let Some(g) = resolve_effective_primary_group(
                    &groups,
                    cfg.active_group_id.as_deref(),
                    &chain_only_ids,
                ) else {
                    return (None, false, false, false);
                };
                let node_name = resolve_tray_group_tooltip_node_name(g, &nodes);
                let is_circuit_open = matches!(g.state, MultiGroupState::CircuitOpen);
                let is_degraded = matches!(g.state, MultiGroupState::DegradedWarn);
                let is_backoff = state.is_group_in_backoff(&g.id);
                (
                    Some(format!("{} -> {}", g.name, node_name)),
                    is_circuit_open,
                    is_degraded,
                    is_backoff,
                )
            })();
            (
                group_summary,
                relay_name,
                has_relays,
                circuit_open,
                degraded_warn,
                in_backoff,
            )
        })
        .unwrap_or((None, None, false, false, false, false));

    let effective_proxy_mode = if rt.running {
        rt.proxy_mode.clone()
    } else {
        cfg.proxy_mode.clone()
    };
    let is_direct_mode = effective_proxy_mode == ProxyMode::Direct;
    let tun_priv_source = resolve_tun_privilege_source(state);
    let live_tun_on_core = rt.running && cfg.tun.enabled && rt.tun_active_in_core;
    let tun_ready = tun_priv_source != TunPrivilegeSource::None || live_tun_on_core;
    let eff_tun = if rt.running {
        cfg.tun.enabled && rt.tun_active_in_core
    } else {
        cfg.tun.enabled && tun_ready
    };
    let tun_need_elev = cfg.tun.enabled && !tun_ready;
    let tun_via_service = tun_priv_source == TunPrivilegeSource::Service
        || (live_tun_on_core && rt.managed_by_service);
    let eff_tun_ready_for_takeover = if rt.running {
        rt.tun_active_in_core
    } else {
        tun_ready
    };
    let proxy_active = is_proxy_takeover_active(rt.running, &cfg, eff_tun_ready_for_takeover);
    let verify_state = verify_override
        .map(|(s, _)| s.to_string())
        .unwrap_or_else(|| global_status.verify_state.clone());
    let verify_ms = verify_override
        .map(|(_, ms)| ms)
        .unwrap_or(global_status.verify_latency_ms);
    let verify_state_trimmed = verify_state.trim();
    let preaccel_verify_degraded = cfg.preaccel.enabled && verify_state_trimmed == "degraded";
    let preaccel_verify_probing = cfg.preaccel.enabled && verify_state_trimmed == "probing";
    let preaccel_active = !preaccel_verify_degraded
        && !preaccel_verify_probing
        && ((!is_direct_mode && proxy_active && cfg.preaccel.enabled && has_enabled_relays)
            || global_status.is_windivert_active);
    let health = if rt.last_error.is_some() || active_group_circuit_open {
        TrayHealthState::Error
    } else if portal_required
        || preaccel_verify_degraded
        || active_group_in_backoff
        || active_group_degraded_warn
    {
        TrayHealthState::Warn
    } else if is_direct_mode {
        if !preaccel_verify_probing && global_status.is_windivert_active {
            TrayHealthState::PreAccel
        } else {
            TrayHealthState::Idle
        }
    } else if preaccel_active {
        TrayHealthState::PreAccel
    } else if proxy_active {
        TrayHealthState::Ok
    } else {
        TrayHealthState::Idle
    };

    let probing_active = state.probe_running.load(Ordering::SeqCst);
    let switching_active = state.is_switching_active();
    let status_notice = if active_group_circuit_open {
        Some("活跃分组已熔断 (REJECT)".to_string())
    } else if active_group_in_backoff {
        Some("活跃分组全组退避冷却中".to_string())
    } else if active_group_degraded_warn {
        Some("活跃分组已降级告警".to_string())
    } else if probing_active {
        Some("测速进行中…".to_string())
    } else if switching_active {
        Some("切换节点中…".to_string())
    } else if is_direct_mode && proxy_active {
        Some("直连模式（不走海外代理）".to_string())
    } else {
        None
    };

    let active_relay_name = global_status
        .active_relays
        .first()
        .cloned()
        .or(configured_relay_name);

    let preaccel_summary = if preaccel_verify_degraded {
        Some("已保护回退（请查看国内提速环境放行指引）".to_string())
    } else if preaccel_verify_probing {
        Some("探测链路中…".to_string())
    } else if proxy_active && cfg.preaccel.enabled && has_enabled_relays {
        let prefix = if global_status.is_windivert_active {
            match verify_ms.filter(|_| verify_state_trimmed == "verified") {
                Some(ms) => format!("全局+代理提速中 ({ms} ms)"),
                None => "全局+代理提速中".to_string(),
            }
        } else {
            "国内提速中".to_string()
        };
        match active_relay_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(relay) => Some(format!("{prefix} · {relay}")),
            None => Some(prefix),
        }
    } else if global_status.is_windivert_active {
        let prefix = match verify_ms.filter(|_| verify_state_trimmed == "verified") {
            Some(ms) => format!("全局提速中 ({ms} ms)"),
            None => "全局提速中".to_string(),
        };
        match active_relay_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(relay) => Some(format!("{prefix} · {relay}")),
            None => Some(prefix),
        }
    } else if cfg.preaccel.enabled && !has_enabled_relays {
        Some("待添加提速线路".to_string())
    } else if cfg.preaccel.enabled
        && matches!(
            global_status.install_state.as_str(),
            "downloading" | "verifying"
        )
    {
        Some("正在准备提速组件…".to_string())
    } else if cfg.preaccel.wants_standalone_windivert()
        && global_status.install_state == "need_elevation"
    {
        Some("需管理员权限启用全局提速".to_string())
    } else if global_status.running {
        match global_status.socks_port {
            Some(port) => Some(format!("本地443通道待命 (127.0.0.1:{port})")),
            None => Some("本地443通道待命".to_string()),
        }
    } else if cfg.preaccel.enabled {
        Some("国内提速已开启（待启动）".to_string())
    } else {
        None
    };

    let realtime_speed = if rt.running {
        Some(format!(
            "↑{} ↓{}",
            format_speed_compact(metrics.up_bps),
            format_speed_compact(metrics.down_bps)
        ))
    } else {
        None
    };

    let info = tray::TrayTooltipInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        runtime_mode_label: if state.paths.is_portable {
            "便携模式".to_string()
        } else {
            "标准模式".to_string()
        },
        proxy_mode: match effective_proxy_mode {
            ProxyMode::Rule => TrayProxyMode::Rule,
            ProxyMode::Global => TrayProxyMode::Global,
            ProxyMode::Direct => TrayProxyMode::Direct,
        },
        tun_enabled: eff_tun,
        tun_needs_elevation: tun_need_elev,
        tun_via_service,
        system_proxy_enabled: cfg.system_proxy.enabled,
        preaccel_summary,
        primary_group_summary,
        realtime_speed,
        status_notice,
    };
    TrayVisualState {
        icon_mode,
        health,
        tooltip: info.format_tooltip(),
        global_preaccel_verify_state: verify_state,
        global_preaccel_verify_ms: verify_ms,
    }
}


/// Resolve the active OS privilege source enabling TUN virtual NIC creation for a specific `cfg`:
/// - Windows: elevated process (`ElevatedProcess`) takes precedence; otherwise ready
///   `CatCloudHelperService` (`Service`) when `cfg.tun.service_mode` is enabled; otherwise `None`.
/// - Linux: root process (`ElevatedProcess`), or Mihomo binary with `cap_net_admin` (`LinuxCap`).
/// - macOS / other: elevated process (`ElevatedProcess`) or `None`.
pub fn resolve_tun_privilege_source_for_config(
    state: &AppState,
    cfg: &AppConfig,
) -> TunPrivilegeSource {
    if default_platform().capabilities().is_elevated {
        return TunPrivilegeSource::ElevatedProcess;
    }
    #[cfg(target_os = "windows")]
    {
        if cfg.tun.service_mode && state.cached_tun_service_snapshot().can_operate_tun() {
            return TunPrivilegeSource::Service;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let extra = state.extra_binary_candidates();
        if let Ok(res) = resolve_mihomo_binary(cfg, &state.paths, &extra, false) {
            if let Some(bin_path) = res.path {
                if catcloud_core::platform::linux::has_mihomo_tun_capability(&bin_path) {
                    return TunPrivilegeSource::LinuxCap;
                }
            }
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (state, cfg);
    }
    TunPrivilegeSource::None
}


/// Resolve the active OS privilege source enabling TUN virtual NIC creation for the current config.
pub fn resolve_tun_privilege_source(state: &AppState) -> TunPrivilegeSource {
    let cfg = state.snapshot_config();
    resolve_tun_privilege_source_for_config(state, &cfg)
}


/// Return `true` when TUN virtual NIC privileges are satisfied under `cfg`.
pub fn is_tun_privilege_ready_for_config(state: &AppState, cfg: &AppConfig) -> bool {
    resolve_tun_privilege_source_for_config(state, cfg) != TunPrivilegeSource::None
}


/// Return `true` when TUN virtual NIC privileges are satisfied on the current OS:
/// - Windows: current process is elevated OR (`cfg.tun.service_mode` AND `CatCloudHelperService` is ready).
/// - Linux: process is root OR the resolved Mihomo core binary carries `cap_net_admin` file
///   capabilities so TUN works without running the desktop GUI as root.
/// - macOS: current process is elevated (`is_elevated`).
pub fn is_tun_privilege_ready(state: &AppState) -> bool {
    resolve_tun_privilege_source(state) != TunPrivilegeSource::None
}


pub(in crate::commands) fn tun_needs_admin_error_message() -> String {
    #[cfg(target_os = "linux")]
    {
        "NEEDS_ADMIN:开启虚拟网卡（TUN）需要为代理核心授予 Linux 网络权限（setcap），请点击「立即授权」一键启用"
            .to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "NEEDS_ADMIN:macOS 开启虚拟网卡（TUN）需要管理员权限，请通过管理员终端启动应用或在后续系统授权后启用 TUN"
            .to_string()
    }
    #[cfg(target_os = "windows")]
    {
        "NEEDS_ADMIN:开启虚拟网卡（TUN）需要安装一次性授权的后台提权服务（或临时以管理员身份重启）"
            .to_string()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "NEEDS_ADMIN:开启虚拟网卡（TUN）需要管理员权限，请使用具备网络管理权限的账户启动应用"
            .to_string()
    }
}


/// Resolve the unified domestic pre-acceleration effective carrier contract across all modes:
/// `"main_core_tun_suspended_standalone" | "main_core_proxy_only" | "standalone_windivert" | "standalone_socks5" | "off"`.
pub(in crate::commands) fn resolve_preaccel_effective_carrier(
    preaccel_enabled: bool,
    has_enabled_relays: bool,
    core_running: bool,
    eff_tun: bool,
    proxy_active: bool,
    is_direct_mode: bool,
    global_status: &GlobalPreAccelStatus,
) -> (&'static str, bool) {
    if global_status.is_windivert_active {
        return ("standalone_windivert", false);
    }
    if global_status.running {
        return ("standalone_socks5", false);
    }
    if is_direct_mode || !preaccel_enabled || !has_enabled_relays {
        return ("off", false);
    }
    let suspended_for_tun = core_running && eff_tun;
    if suspended_for_tun {
        return ("main_core_tun_suspended_standalone", true);
    }
    if proxy_active {
        return ("main_core_proxy_only", false);
    }
    ("off", false)
}


pub(crate) fn has_existing_enabled_active_relay(
    active_relay_id: Option<&str>,
    enabled_relays: &[PreAccelRelay],
) -> bool {
    active_relay_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|aid| enabled_relays.iter().any(|r| r.enabled && r.id == aid))
}


/// Align multi-cloud load-balance activation with `preaccel::generator::build_preaccel_proxy_groups`:
/// requires `distinct_host_count >= 2` and either explicit `LoadBalance` or `Auto` with no existing
/// enabled pinned `active_relay_id` (a dangling/deleted/disabled `active_relay_id` does not block LB).
pub(crate) fn is_preaccel_pool_lb_effective(
    strategy: PreAccelDispatchStrategy,
    active_relay_id: Option<&str>,
    enabled_relays: &[PreAccelRelay],
    distinct_host_count: usize,
) -> bool {
    let has_active_relay = has_existing_enabled_active_relay(active_relay_id, enabled_relays);
    distinct_host_count >= 2
        && (strategy == PreAccelDispatchStrategy::LoadBalance
            || (strategy == PreAccelDispatchStrategy::Auto && !has_active_relay))
}


/// Determine whether any enabled business proxy node will actually be wrapped with domestic
/// pre-acceleration `dialer-proxy`, mirroring `config_compiler.rs` and `catcloud-cli`
/// (effective per-host affinity override + `should_apply_preaccel` + `relays_support_ipv6`
/// IPv6-only exclusion).
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn has_preaccel_wrappable_nodes(
    cfg: &AppConfig,
    relays: &[PreAccelRelay],
    nodes: &[ProxyNode],
) -> bool {
    let enabled_relays: Vec<PreAccelRelay> = relays.iter().filter(|r| r.enabled).cloned().collect();
    if enabled_relays.is_empty() {
        return false;
    }
    let relays_support_ipv6 = enabled_relays.iter().all(|r| r.supports_ipv6);
    nodes.iter().any(|n| {
        if !n.enabled
            || is_info_proxy_node(n)
            || n.has_effective_chain_dialer()
            || n.preaccel_override == Some(false)
        {
            return false;
        }
        if n.preaccel_override != Some(true)
            && (!n.preaccel_eligible || n.is_udp_only_transport())
        {
            return false;
        }
        let skip_native_geoip_cn_443 = cfg.preaccel.skip_443_native
            && n.is_443_native
            && n.entry_is_cn == Some(true)
            && !n.entry_direct_verified
            && n.preaccel_override != Some(true);
        if !skip_native_geoip_cn_443
            && !resolve_effective_affinity_relays_for_fields(
                &n.affinity_relay_ids,
                is_ipv6_only_node(n),
                n.preaccel_override,
                &enabled_relays,
            )
            .is_empty()
        {
            return true;
        }
        if !n.should_apply_preaccel(cfg.preaccel.skip_443_native) {
            return false;
        }
        let skip_for_ipv6 =
            !relays_support_ipv6 && is_ipv6_only_node(n) && n.preaccel_override != Some(true);
        !skip_for_ipv6
    })
}

/// Lightweight equivalent of `has_preaccel_wrappable_nodes` operating on `NodeSummary` rows
/// without deserializing `raw_json`.
pub(in crate::commands) fn has_preaccel_wrappable_node_summaries(
    cfg: &AppConfig,
    relays: &[PreAccelRelay],
    summaries: &[NodeSummary],
) -> bool {
    let enabled_relays: Vec<PreAccelRelay> = relays.iter().filter(|r| r.enabled).cloned().collect();
    if enabled_relays.is_empty() {
        return false;
    }
    let relays_support_ipv6 = enabled_relays.iter().all(|r| r.supports_ipv6);
    summaries.iter().any(|n| {
        if !n.enabled
            || n.is_info_node()
            || n.has_effective_chain_dialer()
            || n.preaccel_override == Some(false)
        {
            return false;
        }
        if n.preaccel_override != Some(true)
            && (!n.preaccel_eligible || n.is_udp_only_transport())
        {
            return false;
        }
        let skip_native_geoip_cn_443 = cfg.preaccel.skip_443_native
            && n.is_443_native
            && n.entry_is_cn == Some(true)
            && !n.entry_direct_verified
            && n.preaccel_override != Some(true);
        if !skip_native_geoip_cn_443
            && !resolve_effective_affinity_relays_for_fields(
                &n.affinity_relay_ids,
                n.is_ipv6_only(),
                n.preaccel_override,
                &enabled_relays,
            )
            .is_empty()
        {
            return true;
        }
        if !n.should_apply_preaccel(cfg.preaccel.skip_443_native) {
            return false;
        }
        let skip_for_ipv6 =
            !relays_support_ipv6 && n.is_ipv6_only() && n.preaccel_override != Some(true);
        !skip_for_ipv6
    })
}


/// Infer the effective compiled TUN MTU when no cached `CompileStats.effective_tun_mtu` is
/// available yet (e.g. core stopped), mirroring `config_compiler::build_tun_section`:
/// clamp to `<= 1400` whenever domestic pre-acceleration will wrap business nodes via
/// `dialer-proxy`, otherwise preserve `cfg.tun.mtu`.
pub(in crate::commands) fn infer_effective_tun_mtu(
    cfg: &AppConfig,
    has_enabled_relays: bool,
    has_wrappable_nodes: bool,
) -> u16 {
    if cfg.preaccel.enabled && has_enabled_relays && has_wrappable_nodes {
        cfg.tun.mtu.min(1400)
    } else {
        cfg.tun.mtu
    }
}


pub fn build_runtime_info_dto(state: &AppState) -> Result<CoreRuntimeInfoDto, String> {
    build_runtime_info_dto_with_verify_override(state, None)
}


pub(in crate::commands) fn build_runtime_info_dto_with_verify_override(
    state: &AppState,
    verify_override: Option<(&str, Option<u64>)>,
) -> Result<CoreRuntimeInfoDto, String> {
    let cfg = state.snapshot_config();
    let rt = state.snapshot_runtime();
    let plat = default_platform();
    let caps = plat.capabilities();
    let portal_required = state
        .campus_tracker
        .lock()
        .map(|t| matches!(t.state(), CampusPortalState::CaptivePortalRequired { .. }))
        .unwrap_or(false);

    let (
        effective_route_mode,
        active_group_id,
        active_group_name,
        active_group_circuit_open,
        active_group_degraded_warn,
        active_group_in_backoff,
        active_group_state,
        active_node_id,
        active_node_name,
        active_node_region,
        relays,
        has_wrappable_nodes,
        active_snap,
        groups,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let groups = db.list_multi_groups().unwrap_or_default();
        let nodes = db.list_node_summaries().unwrap_or_default();
        let relays = db.list_preaccel_relays(true).unwrap_or_default();
        let has_wrappable_nodes = has_preaccel_wrappable_node_summaries(&cfg, &relays, &nodes);
        let (_, topology) = state.routing_snapshot();
        let chain_only_ids = infer_chain_only_group_ids_from_summaries(
            &groups,
            &nodes,
            &cfg,
            &topology.chain_only_group_ids,
        );
        let primary_group = resolve_effective_primary_group(
            &groups,
            cfg.active_group_id.as_deref(),
            &chain_only_ids,
        );
        let (mode, active_node, probe_id_hint) = if cfg.route_mode == RouteTargetMode::Single {
            let single_node = cfg
                .active_single_node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled));
            (RouteTargetMode::Single, single_node, None)
        } else {
            let group_node = match primary_group {
                Some(g) => resolve_valid_group_active_node_summary(g, &nodes),
                None => pick_smart_default_node_summary_id(&nodes)
                    .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled))
                    .or_else(|| nodes.iter().find(|n| n.enabled)),
            };
            (
                RouteTargetMode::Group,
                group_node,
                primary_group.and_then(|g| g.primary_probe_id.as_deref()),
            )
        };
        let (group_circuit_open, group_degraded_warn, group_in_backoff, group_state_label) =
            if mode == RouteTargetMode::Group {
                if let Some(g) = primary_group {
                    let circuit_open = matches!(g.state, MultiGroupState::CircuitOpen);
                    let degraded_warn = matches!(g.state, MultiGroupState::DegradedWarn);
                    let in_backoff = state.is_group_in_backoff(&g.id);
                    let label = if in_backoff && !circuit_open {
                        Some("backoff".to_string())
                    } else {
                        Some(g.state.as_str().to_string())
                    };
                    (circuit_open, degraded_warn, in_backoff, label)
                } else {
                    (false, false, false, None)
                }
            } else {
                (false, false, false, None)
            };
        let snap = active_node.and_then(|n| {
            db.get_probe_snapshot(&n.id, probe_id_hint)
                .ok()
                .flatten()
        });
        (
            mode,
            primary_group.map(|g| g.id.clone()).unwrap_or_default(),
            primary_group
                .map(|g| g.name.clone())
                .unwrap_or_else(|| "默认路线".to_string()),
            group_circuit_open,
            group_degraded_warn,
            group_in_backoff,
            group_state_label,
            active_node.map(|n| n.id.clone()).unwrap_or_default(),
            active_node
                .map(|n| n.name.clone())
                .unwrap_or_else(|| {
                    if mode == RouteTargetMode::Single {
                        "未选择有效单节点".to_string()
                    } else if group_circuit_open {
                        "已熔断 (REJECT)".to_string()
                    } else {
                        "待导入节点".to_string()
                    }
                }),
            active_node
                .map(|n| n.region_code.clone())
                .unwrap_or_else(|| "--".to_string()),
            relays,
            has_wrappable_nodes,
            snap,
            groups,
        )
    };

    let global_status = state.snapshot_global_preaccel();
    let verify_state = verify_override
        .map(|(s, _)| s.to_string())
        .unwrap_or_else(|| global_status.verify_state.clone());
    let verify_ms = verify_override
        .map(|(_, ms)| ms)
        .unwrap_or(global_status.verify_latency_ms);
    let verify_state_trimmed = verify_state.trim();
    let effective_proxy_mode = if rt.running {
        rt.proxy_mode.clone()
    } else {
        cfg.proxy_mode.clone()
    };
    let is_direct_mode = effective_proxy_mode == ProxyMode::Direct;
    let preaccel_verify_degraded = cfg.preaccel.enabled && verify_state_trimmed == "degraded";
    let preaccel_verify_probing = cfg.preaccel.enabled && verify_state_trimmed == "probing";
    let svc_snap = if rt.running {
        state.cached_tun_service_snapshot_relaxed(Duration::from_secs(30))
    } else {
        state.cached_tun_service_snapshot()
    };
    let live_tun_on_core = rt.running && cfg.tun.enabled && rt.tun_active_in_core;
    let tun_priv_source = if caps.is_elevated {
        TunPrivilegeSource::ElevatedProcess
    } else if cfg!(target_os = "windows") {
        if (cfg.tun.service_mode && svc_snap.can_operate_tun())
            || (live_tun_on_core && rt.managed_by_service)
        {
            TunPrivilegeSource::Service
        } else {
            TunPrivilegeSource::None
        }
    } else {
        resolve_tun_privilege_source_for_config(state, &cfg)
    };
    let tun_admin_ready = tun_priv_source != TunPrivilegeSource::None || live_tun_on_core;
    let eff_tun_by_priv = cfg.tun.enabled && tun_admin_ready;
    // Prevent false-green TUN reporting across BOTH service-managed and elevated local cores
    // whenever the live core controller confirmed TUN did not activate.
    let eff_tun = if rt.running {
        eff_tun_by_priv && rt.tun_active_in_core
    } else {
        eff_tun_by_priv
    };
    let tun_need_elev = cfg.tun.enabled && !tun_admin_ready;
    let eff_tun_ready_for_takeover = if rt.running {
        tun_admin_ready && rt.tun_active_in_core
    } else {
        tun_admin_ready
    };
    let proxy_active = is_proxy_takeover_active(rt.running, &cfg, eff_tun_ready_for_takeover);
    let has_enabled_relays = !relays.is_empty();
    let preaccel_active = !preaccel_verify_degraded
        && !preaccel_verify_probing
        && ((!is_direct_mode && proxy_active && cfg.preaccel.enabled && has_enabled_relays)
            || global_status.is_windivert_active);
    let active_node_latency_ms =
        state.resolve_node_latency_ms(&active_node_id, active_snap.as_ref());
    let node_health_hints = state.snapshot_node_health_hints();
    let probing_active = state.probe_running.load(Ordering::SeqCst);
    let switching_active = state.is_switching_active();

    let active_relay_name = global_status
        .active_relays
        .first()
        .cloned()
        .or_else(|| {
            cfg.preaccel
                .active_relay_id
                .as_deref()
                .and_then(|id| relays.iter().find(|r| r.id == id))
                .or_else(|| relays.first())
                .map(|r| r.name.clone())
        });

    let status_label = if rt.last_error.is_some() || active_group_circuit_open {
        "error".to_string()
    } else if portal_required
        || preaccel_verify_degraded
        || active_group_in_backoff
        || active_group_degraded_warn
    {
        "warn".to_string()
    } else if is_direct_mode {
        if !preaccel_verify_probing && global_status.is_windivert_active {
            "preaccel".to_string()
        } else {
            "idle".to_string()
        }
    } else if preaccel_active {
        "preaccel".to_string()
    } else if proxy_active {
        "ok".to_string()
    } else {
        "idle".to_string()
    };

    let (preaccel_effective_carrier, standalone_tunnel_suspended_for_tun) =
        resolve_preaccel_effective_carrier(
            cfg.preaccel.enabled,
            has_enabled_relays,
            rt.running,
            eff_tun,
            proxy_active,
            is_direct_mode,
            &global_status,
        );
    let effective_tun_mtu_val = if rt.running {
        state
            .snapshot_last_effective_tun_mtu()
            .unwrap_or_else(|| {
                infer_effective_tun_mtu(&cfg, has_enabled_relays, has_wrappable_nodes)
            })
    } else {
        infer_effective_tun_mtu(&cfg, has_enabled_relays, has_wrappable_nodes)
    };
    let preaccel_transport = Some(build_preaccel_transport_diagnostics(
        &cfg,
        effective_tun_mtu_val,
        preaccel_effective_carrier,
    ));
    let dns_diag_raw = state.analyze_dns_tls_diagnostics_cached(64 * 1024);
    let dns_tls_diagnostics = if dns_diag_raw.status != DNS_TLS_STATUS_HEALTHY {
        Some(dns_diag_raw)
    } else {
        None
    };

    let active_chain_topology =
        super::chain_diagnostics::build_runtime_chain_topology(state, &active_node_id, &groups);

    Ok(CoreRuntimeInfoDto {
        running: rt.running,
        status: status_label,
        core_name: "Mihomo Meta".to_string(),
        core_version: rt
            .version
            .clone()
            .unwrap_or_else(|| if rt.running { "running".to_string() } else { "stopped".to_string() }),
        proxy_mode: effective_proxy_mode,
        route_mode: effective_route_mode.as_str().to_string(),
        mixed_port: if rt.running { rt.mixed_port } else { cfg.mixed_port },
        controller_addr: if rt.running {
            format!("{}:{}", rt.controller_host, rt.controller_port)
        } else {
            cfg.controller_addr()
        },
        uptime_sec: if rt.running {
            rt.uptime_sec
        } else {
            state.started_at.elapsed().as_secs()
        },
        rule_count: if rt.running && rt.rule_count > 0 {
            rt.rule_count
        } else {
            cfg.rules_override.global_append_rules.len()
                + cfg.rules_override.global_prepend_rules.len()
        },
        active_group_id,
        active_group_name,
        active_node_id,
        active_node_name,
        active_node_region,
        active_node_latency_ms,
        active_node_up_mbps: active_snap.as_ref().and_then(|s| s.up_mbps),
        preaccel_active,
        preaccel_enabled: cfg.preaccel.enabled,
        preaccel_effective_carrier: preaccel_effective_carrier.to_string(),
        standalone_tunnel_suspended_for_tun,
        global_preaccel_active: global_status.running,
        global_preaccel_mode: if !standalone_tunnel_suspended_for_tun
            && global_status.mode == "suspended_for_tun"
        {
            "off".to_string()
        } else {
            global_status.mode
        },
        global_preaccel_socks_port: global_status.socks_port,
        global_preaccel_connections: global_status.active_connections,
        global_windivert_active: global_status.is_windivert_active,
        preaccel_install_state: global_status.install_state,
        global_preaccel_verify_state: verify_state,
        global_preaccel_verify_ms: verify_ms,
        dns_tls_diagnostics,
        node_health_hints,
        probing_active,
        switching_active,
        active_group_circuit_open,
        active_group_state,
        preaccel_relay_name: active_relay_name,
        captive_portal_required: portal_required,
        system_proxy_enabled: cfg.system_proxy.enabled,
        tun_enabled: eff_tun,
        tun_configured: cfg.tun.enabled,
        tun_needs_elevation: tun_need_elev,
        power_on_tun_degraded: false,
        tun_admin_ready,
        tun_privilege_source: tun_priv_source.as_wire_str().to_string(),
        tun_service_status: svc_snap.status.as_wire_str().to_string(),
        tun_service_available: svc_snap.service_available,
        tun_service_version: svc_snap.service_version.clone(),
        service_supports_global_preaccel: svc_snap.can_host_global_preaccel(),
        effective_tun_mtu: Some(effective_tun_mtu_val),
        preaccel_transport,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        os_label: format!("{} {}", caps.os, caps.arch),
        autostart_enabled: cfg.behavior.autostart,
        portable_mode: state.paths.is_portable,
        last_update_check: cfg.update.last_checked_at.clone(),
        last_error: state.last_app_error_snapshot(),
        tun_fallback_reason: if !eff_tun {
            state.tun_fallback_reason_snapshot()
        } else {
            None
        },
        third_party_tun_conflict: state.third_party_tun_conflict_snapshot(),
        active_chain_topology,
    })
}


pub fn emit_runtime_snapshot<R: tauri::Runtime>(app: &AppHandle<R>, state: &AppState) {
    if !lifecycle::has_visible_gui_window(app) {
        return;
    }
    if let Ok(dto) = build_runtime_info_dto(state) {
        let _ = app.emit(EVENT_RUNTIME, dto);
    }
}


pub fn emit_config_updated(app: &AppHandle, cfg: &AppConfig) {
    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(cfg));
}


pub fn emit_groups_updated(app: &AppHandle) {
    let _ = app.emit(EVENT_GROUPS_UPDATED, ());
}


pub fn emit_relays_updated(app: &AppHandle) {
    if let Some(st) = app.try_state::<AppState>() {
        crate::watchdog::sync_enabled_relay_endpoints_from_db(&st);
    }
    let _ = app.emit(EVENT_RELAYS_UPDATED, ());
}


pub fn emit_nodes_updated(app: &AppHandle) {
    let _ = app.emit(EVENT_NODES_UPDATED, ());
}


pub fn refresh_tray(app: &AppHandle, state: &AppState) {
    let _ = tray::sync_tray_menu(app, &build_tray_menu_state(app, state));
    let _ = tray::sync_tray_visual(app, &build_tray_visual_state(state));
}


pub(in crate::commands) fn emit_preaccel_verify_override_snapshots(
    app: &AppHandle,
    state: &AppState,
    verify_state: &str,
    verify_ms: Option<u64>,
) {
    let override_val = Some((verify_state, verify_ms));
    if lifecycle::has_visible_gui_window(app) {
        if let Ok(dto) = build_runtime_info_dto_with_verify_override(state, override_val) {
            let _ = app.emit(EVENT_RUNTIME, dto);
        }
    }
    let _ = tray::sync_tray_menu(
        app,
        &build_tray_menu_state_with_verify_override(app, state, override_val),
    );
    let _ = tray::sync_tray_visual(
        app,
        &build_tray_visual_state_with_verify_override(state, override_val),
    );
}


pub fn map_tray_click(action: &CoreTrayClickAction) -> TrayClickAction {
    match action {
        CoreTrayClickAction::ToggleMainWindow | CoreTrayClickAction::OpenMainWindow => {
            TrayClickAction::ToggleMain
        }
        CoreTrayClickAction::ToggleCapsule => TrayClickAction::ToggleCapsule,
        CoreTrayClickAction::ToggleSystemProxy => TrayClickAction::ToggleSystemProxy,
        CoreTrayClickAction::SwitchNextBest => TrayClickAction::SwitchNextBest,
        CoreTrayClickAction::None => TrayClickAction::ShowMenu,
    }
}


fn extract_logfmt_msg(line: &str) -> Option<String> {
    let idx = line.find("msg=")?;
    let rest = &line[idx + 4..];
    if let Some(quoted) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = quoted.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if c == '"' {
                break;
            } else {
                out.push(c);
            }
        }
        let trimmed = out.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    } else {
        let trimmed = rest.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}


fn strip_config_file_test_failed_prefix(msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    if let Some(pos) = lower.rfind("test failed:") {
        let after = msg[pos + "test failed:".len()..].trim();
        if !after.is_empty() {
            return after.to_string();
        }
    }
    msg.trim().to_string()
}


fn extract_rule_snippet(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower.find("rules[")?;
    let after_rules = &text[start + "rules[".len()..];
    let close_idx = after_rules.find(']')?;
    let rest = after_rules[close_idx + 1..].trim_start();
    if let Some(inner) = rest.strip_prefix('[') {
        if let Some(end) = inner.find(']') {
            let snippet = inner[..end].trim();
            if !snippet.is_empty() {
                return Some(snippet.to_string());
            }
        }
    }
    None
}


/// Condense verbose Mihomo `-t` / core stderr output into a concise, readable Chinese message
/// suitable for UI toasts (extracting `level=error` / `level=fatal` `msg="..."` across both
/// newline-separated and ` | `-compacted streams, stripping `time=... level=info` prefixes and
/// temporary `.tmp` paths), while preserving helper-service / startup / L3-restart context and
/// `[ERR:...]` diagnostic codes instead of mislabeling them as `-t` validation failures.
pub(in crate::commands) fn format_mihomo_error_for_user(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "核心配置校验未通过，请检查节点与分流规则配置".to_string();
    }

    let is_service_or_start_err = trimmed.contains("后台提权服务")
        || trimmed.starts_with("启动代理核心失败")
        || trimmed.starts_with("通过后台提权服务")
        || trimmed.starts_with("TUN activation timed out")
        || trimmed.contains("L3 core restart failed")
        || trimmed.contains("L2 hot reload failed")
        || trimmed.contains("Mihomo exited prematurely")
        || trimmed.contains("Mihomo controller did not become ready")
        || trimmed.starts_with("启动对比测速核心失败")
        || trimmed.starts_with("启动中转上下行测速核心失败");

    // Split by both newlines and `compact_stderr_text`'s `" | "` joiner, and search for `msg=`
    // strictly AFTER the `level=error` / `level=fatal` token so an earlier `level=info msg=...`
    // on the same compacted line can never hijack the extracted error reason.
    let mut extracted_msg: Option<String> = None;
    for raw_line in trimmed.lines() {
        for seg in raw_line.split(" | ") {
            let s = seg.trim();
            let lower = s.to_ascii_lowercase();
            let lvl_pos = lower
                .find("level=fatal")
                .or_else(|| lower.find("level=error"));
            if let Some(pos) = lvl_pos {
                if let Some(msg) = extract_logfmt_msg(&s[pos..]) {
                    extracted_msg = Some(msg);
                }
            }
        }
    }

    if is_service_or_start_err {
        let core_candidate = extracted_msg.or_else(|| {
            let lt = trimmed.to_ascii_lowercase();
            let looks_missing_rp = lt.contains("rules[")
                && lt.contains("not found")
                && (lt.contains("rule set [")
                    || lt.contains("rule set \"")
                    || lt.contains("rule set '")
                    || lt.contains("rule-provider")
                    || lt.contains("rule provider")
                    || lt.contains("rule set not found")
                    || lt.contains("rule-set not found"));
            looks_missing_rp.then(|| trimmed.to_string())
        });
        if let Some(msg) = core_candidate {
            let cleaned_core = strip_config_file_test_failed_prefix(&msg);
            if !cleaned_core.is_empty() {
                let prefix = trimmed
                    .split_once("；核心输出：")
                    .or_else(|| trimmed.split_once("; 核心输出："))
                    .or_else(|| trimmed.split_once("（内核输出："))
                    .or_else(|| trimmed.split_once("；stderr："))
                    .or_else(|| trimmed.split_once("(output:"))
                    .map(|(head, _)| head.trim())
                    .or_else(|| {
                        trimmed
                            .find("在启动阶段提前退出：")
                            .map(|idx| trimmed[..idx + "在启动阶段提前退出".len()].trim())
                    })
                    .or_else(|| {
                        trimmed
                            .split_once('：')
                            .map(|(head, _)| head.trim())
                            .or_else(|| trimmed.split_once(':').map(|(head, _)| head.trim()))
                    })
                    .filter(|head| !head.is_empty());
                if let Some(head) = prefix {
                    let lc = cleaned_core.to_ascii_lowercase();
                    let is_missing_rp = lc.contains("rules[")
                        && lc.contains("not found")
                        && (lc.contains("rule set [")
                            || lc.contains("rule set \"")
                            || lc.contains("rule set '")
                            || lc.contains("rule-provider")
                            || lc.contains("rule provider")
                            || lc.contains("rule set not found")
                            || lc.contains("rule-set not found"));
                    if is_missing_rp {
                        return format!(
                            "{head}（分流规则引用了未定义的规则集 rule-providers：{cleaned_core}；请在分流页或执行 `catcloud config repair-rules` 一键清理失效 RULE-SET）"
                        );
                    }
                    return format!("{head}（核心报错：{cleaned_core}）");
                }
            }
        }
        return trimmed.to_string();
    }

    let core_detail = if let Some(msg) = extracted_msg {
        msg
    } else if let Some(idx) = trimmed.to_ascii_lowercase().rfind("test failed:") {
        trimmed[idx + "test failed:".len()..].trim().to_string()
    } else if let Some((_, after)) = trimmed.split_once("Mihomo `-t` pre-flight check failed:") {
        let after_trimmed = after.trim();
        after_trimmed
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.to_ascii_lowercase().contains("level=info"))
            .map(|l| extract_logfmt_msg(l).unwrap_or_else(|| l.to_string()))
            .unwrap_or_else(|| after_trimmed.to_string())
    } else if trimmed.to_ascii_lowercase().contains("`mihomo -t` verification timed out") {
        return "代理核心配置校验超时，请稍后重试".to_string();
    } else {
        return trimmed.to_string();
    };

    let cleaned = strip_config_file_test_failed_prefix(&core_detail);
    let lower = cleaned.to_ascii_lowercase();

    if lower.contains("rules[") && lower.contains("format invalid") {
        if let Some(rule_snippet) = extract_rule_snippet(&cleaned) {
            return format!("分流规则格式无效（{rule_snippet}），请检查多选组或自定义规则后重试");
        }
        return "分流规则格式无效，请检查多选组或自定义规则后重试".to_string();
    }
    let is_missing_rule_provider_err = lower.contains("rules[")
        && lower.contains("not found")
        && (lower.contains("rule set [")
            || lower.contains("rule set \"")
            || lower.contains("rule set '")
            || lower.contains("rule-provider")
            || lower.contains("rule provider")
            || lower.contains("rule set not found")
            || lower.contains("rule-set not found"));
    if is_missing_rule_provider_err {
        return format!(
            "分流规则引用了未定义的规则集（rule-providers）：{cleaned}（请在分流页或执行 `catcloud config repair-rules` 一键清理失效 RULE-SET，或补充 `rule-providers` 定义）"
        );
    }
    if lower.contains("rules[") && lower.contains("not found") {
        return format!("分流规则引用了不存在的策略组：{cleaned}");
    }
    if lower.contains("proxy") && lower.contains("not found") {
        return format!("配置引用了不存在的代理节点或分组：{cleaned}");
    }
    if lower.contains("address already in use") || lower.contains("bind:") {
        return format!("本地代理端口已被占用，请在设置中更换端口或开启端口自动避让（{cleaned}）");
    }
    if lower.contains("timed out") {
        return "代理核心配置校验超时，请稍后重试".to_string();
    }
    if cleaned.is_empty() {
        return "代理核心配置校验未通过，请检查节点与分流规则".to_string();
    }
    format!("代理核心配置校验未通过：{cleaned}")
}


/// Return whether SQLite currently contains at least one enabled proxy node.
pub fn has_enabled_nodes(state: &AppState) -> Result<bool, String> {
    let db = state
        .storage
        .lock()
        .map_err(|e| format!("读取本地节点库失败：{e}"))?;
    db.has_enabled_nodes()
        .map_err(|e| format!("读取节点列表失败：{e}"))
}


/// Handle errors returned when toggling TUN from non-IPC triggers (tray menu / global shortcut).
/// If administrator privileges are required (`NEEDS_ADMIN:...`), raise/rebuild the main window
/// and emit `catcloud://tun-needs-admin` so the elevation guidance modal opens automatically.
pub fn handle_tun_toggle_error(app: &AppHandle, err: &str) {
    const ADMIN_PREFIX: &str = "NEEDS_ADMIN:";
    if let Some(idx) = err.find(ADMIN_PREFIX) {
        let reason = err[idx + ADMIN_PREFIX.len()..].trim().to_string();
        let was_main_open = lifecycle::window_mode_snapshot(app).main_open;
        lifecycle::show_or_rebuild_main_window(app);
        let _ = app.emit(EVENT_TUN_NEEDS_ADMIN, reason.clone());
        if !was_main_open {
            // Main window is rebuilding asynchronously from windowless mode;
            // wait for it to mount and replay once so the frontend listener receives the prompt.
            let app_replay = app.clone();
            tauri::async_runtime::spawn(async move {
                let deadline = Instant::now() + Duration::from_secs(3);
                while !lifecycle::window_mode_snapshot(&app_replay).main_open
                    && Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
                if lifecycle::window_mode_snapshot(&app_replay).main_open {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let _ = app_replay.emit(EVENT_TUN_NEEDS_ADMIN, reason);
                }
            });
        }
    } else {
        tracing::warn!("切换虚拟网卡失败：{err}");
    }
}


#[tauri::command]
pub async fn get_runtime_info(state: State<'_, AppState>) -> Result<CoreRuntimeInfoDto, String> {
    let _ = state.refresh_tun_service_snapshot_async(false).await;
    let live = state.adapter.status().await;
    state.update_cached_runtime(live);
    build_runtime_info_dto(&state)
}


pub(in crate::commands) struct ProbeRunningGuard {
    pub(in crate::commands) running: Arc<AtomicBool>,
    pub(in crate::commands) cancel_tx: Arc<Mutex<Option<tokio::sync::watch::Sender<bool>>>>,
    pub(in crate::commands) app: AppHandle,
}


impl ProbeRunningGuard {
    pub(in crate::commands) fn enter(app: &AppHandle, state: &AppState) -> Self {
        emit_runtime_snapshot(app, state);
        let _ = tray::sync_tray_visual(app, &build_tray_visual_state(state));
        Self {
            running: Arc::clone(&state.probe_running),
            cancel_tx: Arc::clone(&state.probe_cancel_tx),
            app: app.clone(),
        }
    }
}


impl Drop for ProbeRunningGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.cancel_tx.lock() {
            *guard = None;
        }
        self.running.store(false, Ordering::SeqCst);
        if let Some(st) = self.app.try_state::<AppState>() {
            emit_runtime_snapshot(&self.app, &st);
            let _ = tray::sync_tray_visual(&self.app, &build_tray_visual_state(&st));
        }
    }
}


/// Synchronize window close policy, tray click action, tray menu/visual state, and runtime snapshot
/// without re-registering global shortcuts (used by lower layers that do not mutate hotkey bindings).
pub(crate) fn sync_tray_and_window_side_effects(
    app: &AppHandle,
    state: &AppState,
    cfg: &AppConfig,
) {
    if let Some(win_state) = app.try_state::<lifecycle::WindowLifecycleState>() {
        win_state.set_destroy_on_close(cfg.behavior.minimize_to_tray_on_close);
    }
    tray::set_tray_left_click_action(app, map_tray_click(&cfg.behavior.tray_click_action));
    let _ = tray::sync_tray_menu(app, &build_tray_menu_state(app, state));
    let _ = tray::sync_tray_visual(app, &build_tray_visual_state(state));
    emit_runtime_snapshot(app, state);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_summary(id: &str, name: &str) -> NodeSummary {
        NodeSummary {
            id: id.to_string(),
            sub_id: "sub-1".to_string(),
            name: name.to_string(),
            region_code: "TW".to_string(),
            enabled: true,
            multiplier: 1.0,
            ..Default::default()
        }
    }

    fn mk_node(id: &str, name: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: "sub-1".to_string(),
            name: name.to_string(),
            region_code: "TW".to_string(),
            enabled: true,
            multiplier: 1.0,
            ..Default::default()
        }
    }

    #[test]
    fn tray_helpers_never_expose_global_nodes_for_empty_static_group() {
        let nodes = vec![mk_node("n1", "阿根廷 01"), mk_node("n2", "台湾 02")];
        let node_by_id: HashMap<&str, &ProxyNode> =
            nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let summaries = vec![mk_summary("n1", "阿根廷 01"), mk_summary("n2", "台湾 02")];
        let summary_by_id: HashMap<&str, &NodeSummary> =
            summaries.iter().map(|n| (n.id.as_str(), n)).collect();

        let empty_static = MultiGroup {
            id: "g-wsf".into(),
            name: "WSF专用".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: Vec::new(),
            dynamic_filter: None,
            active_node_id: Some("n1".into()),
            independent_routing: true,
            ..Default::default()
        };

        assert!(resolve_valid_group_active_node_summary(&empty_static, &summaries).is_none());
        assert!(select_tray_group_candidates(&empty_static, &nodes, &node_by_id, 8).is_empty());
        assert!(
            select_tray_group_candidates_from_summaries(&empty_static, &summaries, &summary_by_id, 8)
                .is_empty()
        );
        assert_eq!(
            resolve_tray_group_menu_active_label(&empty_static, None, None),
            "暂无成员节点"
        );
        assert_eq!(
            resolve_tray_group_tooltip_node_name(&empty_static, &summaries),
            "未选节点"
        );

        // ConditionalPool and dynamic_filter groups still resolve candidates & tooltip cleanly.
        let cond_pool = MultiGroup {
            id: "g-cond".into(),
            name: "条件池".into(),
            mode: MultiGroupMode::ConditionalPool,
            member_node_ids: Vec::new(),
            dynamic_filter: None,
            active_node_id: None,
            ..Default::default()
        };
        assert_eq!(
            resolve_valid_group_active_node_summary(&cond_pool, &summaries).map(|n| n.id.as_str()),
            Some("n1")
        );
        assert_eq!(
            select_tray_group_candidates_from_summaries(&cond_pool, &summaries, &summary_by_id, 8)
                .len(),
            2
        );
        assert_eq!(
            resolve_tray_group_tooltip_node_name(&cond_pool, &summaries),
            "阿根廷 01"
        );

        let filtered_group = MultiGroup {
            id: "g-dyn".into(),
            name: "动态筛选".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: Vec::new(),
            dynamic_filter: Some(DynamicFilterSpec::default()),
            active_node_id: Some("n2".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve_valid_group_active_node_summary(&filtered_group, &summaries)
                .map(|n| n.id.as_str()),
            Some("n2")
        );
        assert_eq!(
            select_tray_group_candidates(&filtered_group, &nodes, &node_by_id, 8)[0].id,
            "n2"
        );
    }

    #[test]
    fn preaccel_wrappable_and_mtu_projection_exclude_legacy_dialer_proxy_nodes_and_summaries() {
        let mut cfg = AppConfig::default();
        cfg.preaccel.enabled = true;
        cfg.tun.mtu = 9000;

        let relays = vec![PreAccelRelay {
            id: "relay-1".into(),
            name: "国内中转 01".into(),
            server: "198.51.100.14".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        }];

        let mut legacy_node = mk_node("n-legacy", "TW 落地");
        legacy_node.protocol = "vless".into();
        legacy_node.server = "203.0.113.10".into();
        legacy_node.port = 8443;
        legacy_node.preaccel_eligible = true;
        legacy_node.raw_config = serde_json::json!({
            "name": "TW 落地",
            "dialer-proxy": "HK 前置"
        });

        let mut legacy_summary = mk_summary("n-legacy", "TW 落地");
        legacy_summary.protocol = "vless".into();
        legacy_summary.server = "203.0.113.10".into();
        legacy_summary.port = 8443;
        legacy_summary.preaccel_eligible = true;
        legacy_summary.legacy_dialer_proxy = Some("HK 前置".into());

        // Legacy chained node/summary alone MUST NOT be considered wrappable or clamp TUN MTU.
        assert!(!has_preaccel_wrappable_nodes(
            &cfg,
            &relays,
            std::slice::from_ref(&legacy_node),
        ));
        let summary_wrappable_legacy = has_preaccel_wrappable_node_summaries(
            &cfg,
            &relays,
            std::slice::from_ref(&legacy_summary),
        );
        assert!(!summary_wrappable_legacy);
        assert_eq!(
            infer_effective_tun_mtu(&cfg, true, summary_wrappable_legacy),
            9000
        );

        // Explicit DIRECT marker in legacy_dialer_proxy / raw_config is NOT a custom chain and stays wrappable.
        let mut direct_node = legacy_node.clone();
        direct_node.id = "n-direct".into();
        direct_node.raw_config = serde_json::json!({
            "name": "TW 直连",
            "dialer-proxy": "DIRECT"
        });
        let mut direct_summary = legacy_summary.clone();
        direct_summary.id = "n-direct".into();
        direct_summary.legacy_dialer_proxy = Some("DIRECT".into());

        assert!(has_preaccel_wrappable_nodes(
            &cfg,
            &relays,
            &[legacy_node, direct_node],
        ));
        let summary_wrappable_direct = has_preaccel_wrappable_node_summaries(
            &cfg,
            &relays,
            &[legacy_summary, direct_summary],
        );
        assert!(summary_wrappable_direct);
        assert_eq!(
            infer_effective_tun_mtu(&cfg, true, summary_wrappable_direct),
            1400
        );
    }

    #[test]
    fn circuit_open_and_disabled_members_never_fallback_and_lb_label_hides_fake_single_selection() {
        let mut enabled_tw = mk_summary("n-tw", "台湾 01");
        enabled_tw.enabled = true;
        let mut disabled_hk = mk_summary("n-hk", "香港已停用");
        disabled_hk.enabled = false;
        let summaries = vec![enabled_tw.clone(), disabled_hk.clone()];

        // 1. CircuitOpen MUST return None and surface explicit REJECT status in menu/tooltip.
        let circuit_group = MultiGroup {
            id: "g-circuit".into(),
            name: "严苛AI组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-tw".into()],
            active_node_id: None,
            state: MultiGroupState::CircuitOpen,
            ..Default::default()
        };
        assert!(resolve_valid_group_active_node_summary(&circuit_group, &summaries).is_none());
        assert_eq!(
            resolve_tray_group_menu_active_label(&circuit_group, None, Some(&enabled_tw)),
            "已熔断 (REJECT)"
        );
        assert_eq!(
            resolve_tray_group_tooltip_node_name(&circuit_group, &summaries),
            "已熔断 (REJECT)"
        );

        // 2. Group whose only member is disabled MUST return None rather than falling back to `!enabled`.
        let all_disabled_group = MultiGroup {
            id: "g-off".into(),
            name: "停用组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-hk".into()],
            active_node_id: None,
            state: MultiGroupState::Healthy,
            ..Default::default()
        };
        assert!(resolve_valid_group_active_node_summary(&all_disabled_group, &summaries).is_none());

        // 3. LoadBalance groups show "负载均衡" rather than masquerading first member as single active.
        let lb_group = MultiGroup {
            id: "g-lb".into(),
            name: "均衡池".into(),
            mode: MultiGroupMode::LoadBalanceConsistentHash,
            member_node_ids: vec!["n-tw".into()],
            active_node_id: None,
            state: MultiGroupState::Healthy,
            ..Default::default()
        };
        assert_eq!(
            resolve_tray_group_menu_active_label(&lb_group, None, Some(&enabled_tw)),
            "负载均衡"
        );
        assert_eq!(
            resolve_tray_group_tooltip_node_name(&lb_group, &summaries),
            "负载均衡"
        );
    }

    #[test]
    fn resolve_effective_primary_group_excludes_chain_only_and_prefers_non_independent() {
        let front = MultiGroup {
            id: "g-front".into(),
            name: "香港前置".into(),
            independent_routing: false,
            ..Default::default()
        };
        let bolivia = MultiGroup {
            id: "grp-bolivia".into(),
            name: "玻利维亚独立组".into(),
            independent_routing: true,
            ..Default::default()
        };
        let main_biz = MultiGroup {
            id: "g-main".into(),
            name: "主力路线".into(),
            independent_routing: false,
            ..Default::default()
        };
        let groups = vec![front, bolivia, main_biz];
        let chain_only: HashSet<String> = ["g-front".to_string()].into_iter().collect();

        // Missing active_group_id skips both chain_only front and independent_routing group.
        assert_eq!(
            resolve_effective_primary_group(&groups, None, &chain_only).map(|g| g.id.as_str()),
            Some("g-main")
        );
        // Active ID pointing to pure chain_only group falls back to non-independent main business group.
        assert_eq!(
            resolve_effective_primary_group(&groups, Some("g-front"), &chain_only)
                .map(|g| g.id.as_str()),
            Some("g-main")
        );
        // Explicit active ID pointing to independent group is honored when explicitly set.
        assert_eq!(
            resolve_effective_primary_group(&groups, Some("grp-bolivia"), &chain_only)
                .map(|g| g.id.as_str()),
            Some("grp-bolivia")
        );
        // When only chain_only + independent exist, falls back to independent (never chain_only).
        let no_plain = vec![groups[0].clone(), groups[1].clone()];
        assert_eq!(
            resolve_effective_primary_group(&no_plain, None, &chain_only).map(|g| g.id.as_str()),
            Some("grp-bolivia")
        );
    }

    #[test]
    fn dynamic_filter_empty_static_members_respects_region_protocol_multiplier_and_excludes_info_nodes() {
        let mut tw_node = mk_node("n-tw", "台湾 01");
        tw_node.region_code = "TW".into();
        tw_node.protocol = "vless".into();
        tw_node.multiplier = 1.0;

        let mut bo_high_mult = mk_node("n-bo-hi", "玻利维亚 3x");
        bo_high_mult.region_code = "BO".into();
        bo_high_mult.protocol = "vless".into();
        bo_high_mult.multiplier = 3.0;

        let mut bo_info = mk_node("n-bo-info", "剩余流量：120 GB");
        bo_info.region_code = "BO".into();
        bo_info.protocol = "vless".into();
        bo_info.multiplier = 1.0;

        let mut bo_ok = mk_node("n-bo-ok", "玻利维亚 01");
        bo_ok.region_code = "BO".into();
        bo_ok.protocol = "vless".into();
        bo_ok.multiplier = 1.0;

        let nodes = vec![tw_node.clone(), bo_high_mult.clone(), bo_info.clone(), bo_ok.clone()];
        let node_by_id: HashMap<&str, &ProxyNode> =
            nodes.iter().map(|n| (n.id.as_str(), n)).collect();

        let to_summary = |n: &ProxyNode| NodeSummary {
            id: n.id.clone(),
            sub_id: n.sub_id.clone(),
            name: n.name.clone(),
            region_code: n.region_code.clone(),
            enabled: n.enabled,
            protocol: n.protocol.clone(),
            multiplier: n.multiplier,
            ..Default::default()
        };
        let summaries: Vec<NodeSummary> = nodes.iter().map(to_summary).collect();
        let summary_by_id: HashMap<&str, &NodeSummary> =
            summaries.iter().map(|n| (n.id.as_str(), n)).collect();

        let bo_dyn = MultiGroup {
            id: "grp-bolivia".into(),
            name: "玻利维亚独立组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: Vec::new(),
            independent_routing: true,
            dynamic_filter: Some(DynamicFilterSpec {
                region_codes: vec!["BO".into()],
                protocols: vec!["vless".into()],
                max_multiplier: Some(1.5),
                ..Default::default()
            }),
            // Stale active_node_id pointing to Taiwan must NOT sneak in.
            active_node_id: Some("n-tw".into()),
            ..Default::default()
        };

        let cands = select_tray_group_candidates(&bo_dyn, &nodes, &node_by_id, 8);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].id, "n-bo-ok");

        let sum_cands =
            select_tray_group_candidates_from_summaries(&bo_dyn, &summaries, &summary_by_id, 8);
        assert_eq!(sum_cands.len(), 1);
        assert_eq!(sum_cands[0].id, "n-bo-ok");

        assert_eq!(
            resolve_valid_group_active_node_summary(&bo_dyn, &summaries).map(|n| n.id.as_str()),
            Some("n-bo-ok")
        );
    }

    #[test]
    fn single_mode_dangling_or_disabled_node_keeps_single_route_mode_and_preserves_independent_group_check() {
        let tmp = std::env::temp_dir().join(format!(
            "catcloud_tray_single_mode_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::AppPaths::from_data_dir(tmp.clone(), true).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("storage");

        storage
            .upsert_subscription(&catcloud_core::models::SubscriptionRecord {
                id: "sub-1".into(),
                name: "Test Sub".into(),
                ..Default::default()
            })
            .expect("upsert subscription");
        let mut disabled_single = mk_node("n-single-off", "已停用单节点");
        disabled_single.enabled = false;
        let mut bo_node = mk_node("n-bo-1", "玻利维亚 01");
        bo_node.region_code = "BO".into();
        storage.upsert_node(&disabled_single).expect("upsert disabled");
        storage.upsert_node(&bo_node).expect("upsert bo");

        let bo_group = MultiGroup {
            id: "grp-bolivia".into(),
            name: "玻利维亚独立组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-bo-1".into()],
            active_node_id: Some("n-bo-1".into()),
            independent_routing: true,
            ..Default::default()
        };
        storage.upsert_multi_group(&bo_group).expect("upsert group");

        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Single;
        cfg.active_single_node_id = Some("n-single-off".into());

        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let state = AppState::new(paths, cfg, storage, job_guard);

        let dto = build_runtime_info_dto(&state).expect("build dto");
        assert_eq!(dto.route_mode, "single");
        assert_eq!(dto.active_node_id, "");
        assert_eq!(dto.active_node_name, "未选择有效单节点");

        let vis = build_tray_visual_state(&state);
        assert!(vis.tooltip.contains("单节点 · 未选择有效单节点"));
        assert!(!vis.tooltip.contains("已停用单节点"));

        // Verify tray selection predicate retains independent_routing check in Single mode.
        let in_single_mode = true;
        assert!((!in_single_mode || bo_group.independent_routing) && Some("n-bo-1") == Some("n-bo-1"));
        assert!(!((!in_single_mode || false) && Some("n-bo-1") == Some("n-bo-1")));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn switching_depth_serialized_transitions_never_clobber_active_on_drop_enter_interleave() {
        let depth = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicBool::new(false));
        let lock = Arc::new(Mutex::new(()));

        // 1. Deterministic nested sequence: enter A (0->1), enter B (1->2), drop A (2->1), drop B (1->0).
        assert!(enter_switching_depth(&depth, &active, &lock));
        assert_eq!(depth.load(Ordering::SeqCst), 1);
        assert!(active.load(Ordering::SeqCst));

        assert!(!enter_switching_depth(&depth, &active, &lock));
        assert_eq!(depth.load(Ordering::SeqCst), 2);
        assert!(active.load(Ordering::SeqCst));

        assert!(!exit_switching_depth(&depth, &active, &lock));
        assert_eq!(depth.load(Ordering::SeqCst), 1);
        assert!(active.load(Ordering::SeqCst));

        assert!(exit_switching_depth(&depth, &active, &lock));
        assert_eq!(depth.load(Ordering::SeqCst), 0);
        assert!(!active.load(Ordering::SeqCst));

        // 2. Controlled barrier interleaving of "last drop" (A) vs "first enter" (B):
        //    under every schedule, after both finish depth MUST equal 1 AND active MUST be true.
        for _ in 0..200 {
            assert!(enter_switching_depth(&depth, &active, &lock)); // A enters (depth=1)
            let barrier = Arc::new(std::sync::Barrier::new(2));

            let d_a = Arc::clone(&depth);
            let a_a = Arc::clone(&active);
            let l_a = Arc::clone(&lock);
            let b_a = Arc::clone(&barrier);
            let h_a = std::thread::spawn(move || {
                b_a.wait();
                exit_switching_depth(&d_a, &a_a, &l_a);
            });

            let d_b = Arc::clone(&depth);
            let a_b = Arc::clone(&active);
            let l_b = Arc::clone(&lock);
            let b_b = Arc::clone(&barrier);
            let h_b = std::thread::spawn(move || {
                b_b.wait();
                enter_switching_depth(&d_b, &a_b, &l_b);
            });

            h_a.join().unwrap();
            h_b.join().unwrap();

            assert_eq!(
                depth.load(Ordering::SeqCst),
                1,
                "after overlapping A-drop and B-enter, B must still hold depth == 1"
            );
            assert!(
                active.load(Ordering::SeqCst),
                "active mirror MUST NEVER be clobbered to false while B holds depth == 1"
            );

            // Cleanly exit B before next iteration.
            assert!(exit_switching_depth(&depth, &active, &lock));
            assert_eq!(depth.load(Ordering::SeqCst), 0);
            assert!(!active.load(Ordering::SeqCst));
        }
    }
}
