//! Stage 46 Chunk B: Thin Tauri IPC commands and DTO projections for three-tier chain
//! fault attribution, active chain topology snapshots, and cross-ocean protocol advisories.

use std::collections::HashMap;

use catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology;
use catcloud_core::models::{
    AppConfig, MultiGroup, NodeSummary, RouteTargetMode, detect_chain_protocol_advisory,
};
use catcloud_core::strategy::health_pool::{
    WatchdogDecisionEvent, WatchdogStateSnapshot, read_watchdog_state_snapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

use super::AppState;

/// Persisted and projected three-tier chain attribution record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChainAttributionRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_id: Option<String>,
    pub sampled_at: String,
    pub version: Value,
    pub summary: Value,
    pub action: String,
    pub recovered: Option<bool>,
}

/// Combined read-only diagnostics payload for the overview watchdog decision strip
/// and three-tier attribution drawer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogDiagnosticsSnapshotDto {
    pub watchdog_state: Option<WatchdogStateSnapshot>,
    #[serde(default)]
    pub chain_attributions: Vec<Value>,
    #[serde(default)]
    pub preaccel_live_health: Option<Value>,
    #[serde(default)]
    pub primary_group_id: Option<String>,
    #[serde(default)]
    pub primary_latest_attribution: Option<ChainAttributionRecord>,
    #[serde(default)]
    pub primary_latest_decision: Option<WatchdogDecisionEvent>,
    #[serde(default)]
    pub latest_attribution_by_group: HashMap<String, ChainAttributionRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedPrimaryRouteTarget {
    primary_group_id: Option<String>,
    active_node_id: Option<String>,
}

/// Canonical verified primary-group resolution shared across diagnostics and topology endpoints:
/// delegates strictly to [`super::resolve_verified_primary_group_id`] so missing, deleted,
/// chain-only, or uncompiled `cfg.active_group_id` returns `None` rather than fabricating a
/// primary group from DB enumeration order.
fn resolve_primary_group_from_snapshot<'a>(
    cfg: &AppConfig,
    groups: &'a [MultiGroup],
    topology: &CompiledRoutingTopology,
) -> Option<&'a MultiGroup> {
    let verified_gid =
        super::resolve_verified_primary_group_id(cfg, groups, &[], Some(topology))?;
    groups.iter().find(|g| g.id == verified_gid)
}

fn resolve_primary_route_target_from_snapshot(
    cfg: &AppConfig,
    groups: &[MultiGroup],
    nodes: &[NodeSummary],
    topology: &CompiledRoutingTopology,
) -> ResolvedPrimaryRouteTarget {
    if cfg.route_mode == RouteTargetMode::Single {
        let configured = cfg
            .active_single_node_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty());
        let active_node_id = if nodes.is_empty() {
            configured.map(str::to_owned)
        } else {
            configured
                .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled))
                .or_else(|| nodes.iter().find(|n| n.enabled))
                .map(|n| n.id.clone())
        };
        return ResolvedPrimaryRouteTarget {
            primary_group_id: None,
            active_node_id,
        };
    }
    let Some(grp) = resolve_primary_group_from_snapshot(cfg, groups, topology) else {
        return ResolvedPrimaryRouteTarget {
            primary_group_id: None,
            active_node_id: None,
        };
    };
    let active_node_id = if nodes.is_empty() {
        grp.active_node_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
    } else {
        super::resolve_valid_group_active_node_summary(grp, nodes).map(|n| n.id.clone())
    };
    ResolvedPrimaryRouteTarget {
        primary_group_id: Some(grp.id.clone()),
        active_node_id,
    }
}

/// Capture a single generation-consistent `(cfg, primary_target)` snapshot so concurrent
/// `Group <-> Single` switches cannot mix one mode's `cfg` with another mode's resolved target.
fn resolve_primary_route_target_consistent(
    state: &AppState,
) -> (AppConfig, ResolvedPrimaryRouteTarget) {
    for attempt in 0..2 {
        let cfg_gen_before = state.config_generation();
        let (ver_before, topology) = state.routing_snapshot();
        let cfg = state.snapshot_config();
        let (groups, nodes) = match state.storage.lock() {
            Ok(db) => (
                db.list_multi_groups().unwrap_or_default(),
                db.list_node_summaries().unwrap_or_default(),
            ),
            Err(_) => (Vec::new(), Vec::new()),
        };
        let (ver_after, _) = state.routing_snapshot();
        let cfg_gen_after = state.config_generation();
        if attempt == 0
            && (cfg_gen_before != cfg_gen_after
                || ver_before.core_session_id != ver_after.core_session_id
                || ver_before.topology_gen != ver_after.topology_gen)
        {
            continue;
        }
        let target = resolve_primary_route_target_from_snapshot(&cfg, &groups, &nodes, &topology);
        return ((*cfg).clone(), target);
    }
    unreachable!("bounded 2-attempt snapshot loop always returns")
}

fn resolve_primary_route_target(state: &AppState) -> ResolvedPrimaryRouteTarget {
    resolve_primary_route_target_consistent(state).1
}

/// Resolve the currently configured active node ID from config + storage when callers omit `node_id`.
fn resolve_current_active_node_id(state: &AppState) -> Option<String> {
    resolve_primary_route_target(state).active_node_id
}

/// Lightweight runtime projection embedded into `CoreRuntimeInfoDto`.
/// Returns `None` for non-chained plain exits so ordinary runtime snapshots incur zero overhead.
pub(crate) fn build_runtime_chain_topology(
    state: &AppState,
    active_node_id: &str,
    groups_hint: &[catcloud_core::models::MultiGroup],
) -> Option<Value> {
    let trimmed = active_node_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut snapshot = state.snapshot_active_chain_topology(trimmed)?;
    let is_chained_or_unresolved = snapshot.get("front_id").and_then(Value::as_str).is_some()
        || snapshot.get("relay_group_id").and_then(Value::as_str).is_some()
        || snapshot
            .get("unresolved")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    if !is_chained_or_unresolved {
        return None;
    }
    // Backfill `configured_front_id` from already-loaded `groups_hint` when concurrent SQLite
    // writes caused `try_lock` inside `snapshot_active_chain_topology` to fall back to `unknown`.
    if snapshot
        .get("is_select_group")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && snapshot
            .get("configured_front_id")
            .and_then(Value::as_str)
            .is_none()
        && snapshot.get("selection_source").and_then(Value::as_str) == Some("unknown")
    {
        if let Some(relay_gid) = snapshot.get("relay_group_id").and_then(Value::as_str) {
            if let Some(active_fid) = groups_hint
                .iter()
                .find(|g| g.id == relay_gid)
                .and_then(|g| g.active_node_id.as_deref())
            {
                let in_members = snapshot
                    .get("front_member_ids")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(active_fid)));
                if in_members {
                    snapshot["configured_front_id"] = Value::String(active_fid.to_owned());
                    snapshot["selection_source"] = Value::String("saved_db_selection".to_owned());
                }
            }
        }
    }
    Some(snapshot)
}

pub(crate) fn build_watchdog_diagnostics_snapshot(
    state: &AppState,
) -> WatchdogDiagnosticsSnapshotDto {
    let watchdog_state = if let Ok(mut slot) = state.watchdog_snapshot.lock() {
        if slot.is_none() {
            if let Some(disk_snap) = read_watchdog_state_snapshot(&state.paths.root_data_dir) {
                *slot = Some(disk_snap);
            }
        }
        slot.clone()
    } else {
        read_watchdog_state_snapshot(&state.paths.root_data_dir)
    };
    let chain_attributions = state.snapshot_chain_attributions();
    let latest_attribution_by_group = state.snapshot_latest_chain_attributions_by_group();
    let preaccel_live_health = state.snapshot_preaccel_live_health();
    let (cfg, primary_target) = resolve_primary_route_target_consistent(state);
    let primary_group_id = primary_target.primary_group_id.clone();

    let primary_latest_attribution = if cfg.route_mode == RouteTargetMode::Single {
        primary_target
            .active_node_id
            .as_deref()
            .and_then(|nid| state.snapshot_single_latest_chain_attribution(nid))
    } else {
        primary_group_id
            .as_deref()
            .and_then(|gid| latest_attribution_by_group.get(gid).cloned())
    };

    let primary_latest_decision = watchdog_state.as_ref().and_then(|snap| {
        if cfg.route_mode == RouteTargetMode::Single {
            let active_nid = primary_target.active_node_id.as_deref()?;
            snap.recent_events
                .iter()
                .rev()
                .find(|ev| {
                    ev.group_id.trim().is_empty()
                        && (ev.from_node_id.as_deref() == Some(active_nid)
                            || ev.to_node_id.as_deref() == Some(active_nid))
                })
                .cloned()
        } else {
            let primary_gid = primary_group_id.as_deref()?;
            snap.recent_events
                .iter()
                .rev()
                .find(|ev| ev.group_id == primary_gid)
                .cloned()
        }
    });

    WatchdogDiagnosticsSnapshotDto {
        watchdog_state,
        chain_attributions,
        preaccel_live_health,
        primary_group_id,
        primary_latest_attribution,
        primary_latest_decision,
        latest_attribution_by_group,
    }
}

#[tauri::command]
pub fn get_watchdog_diagnostics_snapshot(
    state: State<'_, AppState>,
) -> Result<WatchdogDiagnosticsSnapshotDto, String> {
    Ok(build_watchdog_diagnostics_snapshot(&state))
}

#[tauri::command]
pub fn get_active_chain_topology(
    state: State<'_, AppState>,
    node_id: Option<String>,
) -> Result<Option<Value>, String> {
    let resolved = node_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .or_else(|| resolve_current_active_node_id(&state));
    let Some(target_id) = resolved else {
        return Ok(None);
    };
    Ok(state.snapshot_active_chain_topology(&target_id))
}

#[tauri::command]
pub async fn diagnose_chain_three_tier(
    state: State<'_, AppState>,
    node_id: String,
) -> Result<Value, String> {
    state.diagnose_chain_three_tier_core(&node_id).await
}

pub(crate) fn evaluate_chain_protocol_advisory(
    state: &AppState,
    landing_node_id: &str,
    front_node_ids: &[String],
    front_group_id: Option<&str>,
) -> Result<Option<String>, String> {
    let landing_id = landing_node_id.trim();
    if landing_id.is_empty() {
        return Ok(None);
    }
    let db = state
        .storage
        .lock()
        .map_err(|e| format!("读取节点数据库失败：{e}"))?;
    let Some(mut landing) = db.get_node(landing_id).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    if landing.region_code.trim().is_empty() {
        let inferred = catcloud_core::subscription::detect_region_code(&landing.name);
        if !inferred.is_empty() && inferred != "UNK" {
            landing.region_code = inferred;
        }
    }
    let mut candidate_ids: Vec<String> = front_node_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(gid) = front_group_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(group) = db.get_multi_group(gid).map_err(|e| e.to_string())? {
            for mid in group.member_node_ids {
                if !candidate_ids.contains(&mid) {
                    candidate_ids.push(mid);
                }
            }
        }
    }
    let mut fronts = Vec::with_capacity(candidate_ids.len());
    for fid in candidate_ids {
        if let Some(node) = db.get_node(&fid).map_err(|e| e.to_string())? {
            fronts.push(node);
        }
    }
    Ok(detect_chain_protocol_advisory(&landing, &fronts).map(str::to_owned))
}

#[tauri::command]
pub fn check_chain_protocol_advisory(
    state: State<'_, AppState>,
    landing_node_id: String,
    front_node_ids: Vec<String>,
    front_group_id: Option<String>,
) -> Result<Option<String>, String> {
    evaluate_chain_protocol_advisory(
        &state,
        &landing_node_id,
        &front_node_ids,
        front_group_id.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::{AppConfig, MultiGroup, ProxyNode};
    use catcloud_core::paths::AppPaths;
    use catcloud_core::process_guard::JobGuard;
    use catcloud_core::storage::Storage;
    use std::sync::Arc;

    fn make_test_state() -> (AppState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-chain-diag-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let storage = Storage::open(&paths.db_path).unwrap();
        let cfg = AppConfig::default();
        let state = AppState::new(paths, cfg, storage, Arc::new(JobGuard::new().unwrap()));
        (state, dir)
    }

    #[test]
    fn runtime_chain_topology_omits_plain_exits_and_keeps_unverified_saved_selection_honest() {
        let (state, dir) = make_test_state();
        let mut front_group = MultiGroup::default();
        front_group.id = "grp-front".into();
        front_group.name = "香港前置池".into();
        front_group.member_node_ids = vec!["front-a".into(), "front-b".into()];
        front_group.active_node_id = Some("front-a".into());
        {
            let db = state.storage.lock().unwrap();
            db.upsert_multi_group(&front_group).unwrap();
        }

        let mut topology = CompiledRoutingTopology::default();
        topology.node_names.insert("plain-1".into(), "Plain TW".into());
        topology.node_names.insert("front-a".into(), "HK Front A".into());
        topology.node_names.insert("front-b".into(), "HK Front B".into());
        topology.node_names.insert("landing-1".into(), "US Home".into());
        topology.group_names.insert("grp-front".into(), "香港前置池".into());
        topology.select_group_ids.insert("grp-front".into());
        topology.group_members.insert(
            "grp-front".into(),
            vec!["front-a".into(), "front-b".into()],
        );
        topology
            .bindings
            .insert("plain-1".into(), CompiledDialerBinding::GlobalPreAccel);
        topology
            .bindings
            .insert("front-a".into(), CompiledDialerBinding::GlobalPreAccel);
        topology
            .bindings
            .insert("front-b".into(), CompiledDialerBinding::Direct);
        topology.bindings.insert(
            "landing-1".into(),
            CompiledDialerBinding::ChainGroup {
                group_id: "grp-front".into(),
                group_name: "香港前置池".into(),
                is_select_group: true,
            },
        );
        state.publish_test_topology(topology);

        // Plain non-chained node must be omitted from CoreRuntimeInfoDto to avoid bloat.
        assert!(build_runtime_chain_topology(&state, "plain-1", &[]).is_none());

        // Chained node is projected with honest `selection_verified_live = false` and `saved_db_selection`.
        let topo = build_runtime_chain_topology(&state, "landing-1", std::slice::from_ref(&front_group))
            .expect("chained topology");
        assert_eq!(topo["relay_group_id"], "grp-front");
        assert_eq!(topo["configured_front_id"], "front-a");
        assert_eq!(topo["selection_source"], "saved_db_selection");
        assert_eq!(topo["selection_verified_live"], false);
        assert_eq!(topo["shared_landing_count"], 1);

        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn protocol_advisory_flags_cross_ocean_udp_front_and_spares_asia_and_tcp() {
        let (state, dir) = make_test_state();
        let sub = catcloud_core::models::SubscriptionRecord {
            id: "sub-test".into(),
            name: "Test Sub".into(),
            kind: catcloud_core::models::SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/sub.yaml".into(),
            enabled: true,
            ..Default::default()
        };
        let us_landing = ProxyNode {
            id: "us-home".into(),
            sub_id: "sub-test".into(),
            name: "US Home".into(),
            region_code: "US".into(),
            protocol: "shadowsocks".into(),
            server: "198.51.100.11".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let jp_landing = ProxyNode {
            id: "jp-home".into(),
            sub_id: "sub-test".into(),
            name: "JP Home".into(),
            region_code: "JP".into(),
            protocol: "shadowsocks".into(),
            server: "198.51.100.12".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let hk_hy2 = ProxyNode {
            id: "hk-hy2".into(),
            sub_id: "sub-test".into(),
            name: "HK Hy2".into(),
            region_code: "HK".into(),
            protocol: "hysteria2".into(),
            server: "198.51.100.13".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let hk_tcp = ProxyNode {
            id: "hk-tcp".into(),
            sub_id: "sub-test".into(),
            name: "HK AnyTLS".into(),
            region_code: "HK".into(),
            protocol: "anytls".into(),
            server: "198.51.100.14".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let mut mixed_group = MultiGroup::default();
        mixed_group.id = "grp-mixed".into();
        mixed_group.name = "Mixed HK".into();
        mixed_group.member_node_ids = vec!["hk-tcp".into(), "hk-hy2".into()];
        {
            let db = state.storage.lock().unwrap();
            db.upsert_subscription(&sub).unwrap();
            db.upsert_node(&us_landing).unwrap();
            db.upsert_node(&jp_landing).unwrap();
            db.upsert_node(&hk_hy2).unwrap();
            db.upsert_node(&hk_tcp).unwrap();
            db.upsert_multi_group(&mixed_group).unwrap();
        }

        // Cross-ocean US + Hy2 front -> advisory returned.
        let adv_us_hy2 =
            evaluate_chain_protocol_advisory(&state, "us-home", &["hk-hy2".into()], None).unwrap();
        assert!(adv_us_hy2.is_some());

        // Cross-ocean US + group containing Hy2 -> advisory returned.
        let adv_us_grp =
            evaluate_chain_protocol_advisory(&state, "us-home", &[], Some("grp-mixed")).unwrap();
        assert!(adv_us_grp.is_some());

        // Cross-ocean US + TCP-only front -> no advisory.
        let adv_us_tcp =
            evaluate_chain_protocol_advisory(&state, "us-home", &["hk-tcp".into()], None).unwrap();
        assert!(adv_us_tcp.is_none());

        // Near-Asia JP + Hy2 front -> no advisory.
        let adv_jp_hy2 =
            evaluate_chain_protocol_advisory(&state, "jp-home", &["hk-hy2".into()], None).unwrap();
        assert!(adv_jp_hy2.is_none());

        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn watchdog_diagnostics_snapshot_serializes_cleanly_even_when_empty() {
        let (state, dir) = make_test_state();
        let dto = build_watchdog_diagnostics_snapshot(&state);
        let json = serde_json::to_value(&dto).unwrap();
        assert!(json["chain_attributions"].is_array());
        assert!(json["preaccel_live_health"].is_null());
        assert!(json["primary_group_id"].is_null());
        assert!(json["primary_latest_attribution"].is_null());
        assert!(json["primary_latest_decision"].is_null());
        assert!(json["latest_attribution_by_group"].is_object());
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn primary_group_resolution_enforces_verified_contract_and_order_invariance() {
        let (state, dir) = make_test_state();
        let sub = catcloud_core::models::SubscriptionRecord {
            id: "sub-f10".into(),
            name: "Sub F10".into(),
            kind: catcloud_core::models::SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/f10.yaml".into(),
            enabled: true,
            ..Default::default()
        };
        let n_front = ProxyNode {
            id: "front-1".into(),
            sub_id: "sub-f10".into(),
            name: "Front 1".into(),
            protocol: "anytls".into(),
            server: "198.51.100.1".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_biz = ProxyNode {
            id: "biz-1".into(),
            sub_id: "sub-f10".into(),
            name: "Biz 1".into(),
            protocol: "vless".into(),
            server: "198.51.100.2".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_indep = ProxyNode {
            id: "indep-1".into(),
            sub_id: "sub-f10".into(),
            name: "Indep 1".into(),
            protocol: "vless".into(),
            server: "198.51.100.3".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let mut grp_chain_only = MultiGroup::default();
        grp_chain_only.id = "grp-00-front".into();
        grp_chain_only.name = "纯前置池".into();
        grp_chain_only.member_node_ids = vec!["front-1".into()];
        grp_chain_only.active_node_id = Some("front-1".into());

        let mut grp_indep = MultiGroup::default();
        grp_indep.id = "grp-00-indep".into();
        grp_indep.name = "独立单成员组".into();
        grp_indep.independent_routing = true;
        grp_indep.match_rules = vec!["DOMAIN-SUFFIX,example.invalid".into()];
        grp_indep.member_node_ids = vec!["indep-1".into()];
        grp_indep.active_node_id = Some("indep-1".into());

        let mut grp_biz = MultiGroup::default();
        grp_biz.id = "grp-01-tw".into();
        grp_biz.name = "台湾主力".into();
        grp_biz.member_node_ids = vec!["biz-1".into()];
        grp_biz.active_node_id = Some("biz-1".into());

        let mut grp_uncompiled = MultiGroup::default();
        grp_uncompiled.id = "grp-02-uncompiled".into();
        grp_uncompiled.name = "未编入拓扑组".into();
        grp_uncompiled.member_node_ids = vec!["biz-1".into()];
        grp_uncompiled.active_node_id = Some("biz-1".into());

        {
            let db = state.storage.lock().unwrap();
            db.upsert_subscription(&sub).unwrap();
            db.upsert_node(&n_front).unwrap();
            db.upsert_node(&n_biz).unwrap();
            db.upsert_node(&n_indep).unwrap();
            db.upsert_multi_group(&grp_chain_only).unwrap();
            db.upsert_multi_group(&grp_indep).unwrap();
            db.upsert_multi_group(&grp_biz).unwrap();
            db.upsert_multi_group(&grp_uncompiled).unwrap();
        }
        let mut topology = CompiledRoutingTopology::default();
        topology.chain_only_group_ids.insert("grp-00-front".into());
        topology
            .group_names
            .insert("grp-00-front".into(), "纯前置池".into());
        topology
            .group_names
            .insert("grp-00-indep".into(), "独立单成员组".into());
        topology
            .group_names
            .insert("grp-01-tw".into(), "台湾主力".into());
        state.publish_test_topology(topology.clone());

        let set_cfg =
            |mode: RouteTargetMode, active_group: Option<&str>, active_single: Option<&str>| {
                let mut next = (*state.config.read().unwrap()).as_ref().clone();
                next.route_mode = mode;
                next.active_group_id = active_group.map(str::to_owned);
                next.active_single_node_id = active_single.map(str::to_owned);
                *state.config.write().unwrap() = Arc::new(next);
            };

        // 1. Missing, deleted, chain-only, or uncompiled active_group_id MUST return None
        //    (NEVER promoting first DB row / independent group to primary).
        for bad_id in [None, Some("grp-deleted"), Some("grp-00-front"), Some("grp-02-uncompiled")] {
            set_cfg(RouteTargetMode::Group, bad_id, None);
            let resolved = resolve_primary_route_target(&state);
            assert_eq!(
                resolved.primary_group_id, None,
                "unverified active_group_id {bad_id:?} must yield primary_group_id=None"
            );
            assert_eq!(resolved.active_node_id, None);
            let dto = build_watchdog_diagnostics_snapshot(&state);
            assert_eq!(dto.primary_group_id, None);
            assert!(dto.primary_latest_attribution.is_none());
            assert!(dto.primary_latest_decision.is_none());
        }

        // 2. Explicit verified primary group succeeds.
        set_cfg(RouteTargetMode::Group, Some("grp-01-tw"), None);
        let resolved_biz = resolve_primary_route_target(&state);
        assert_eq!(resolved_biz.primary_group_id.as_deref(), Some("grp-01-tw"));
        assert_eq!(resolved_biz.active_node_id.as_deref(), Some("biz-1"));

        // 3. Explicitly pinned independent group is honored as primary (rules preserved).
        set_cfg(RouteTargetMode::Group, Some("grp-00-indep"), None);
        let resolved_indep = resolve_primary_route_target(&state);
        assert_eq!(
            resolved_indep.primary_group_id.as_deref(),
            Some("grp-00-indep")
        );
        assert_eq!(resolved_indep.active_node_id.as_deref(), Some("indep-1"));

        // 4. Single mode returns primary_group_id = None.
        set_cfg(RouteTargetMode::Single, Some("grp-01-tw"), Some("biz-1"));
        let resolved_single = resolve_primary_route_target(&state);
        assert_eq!(resolved_single.primary_group_id, None);
        assert_eq!(resolved_single.active_node_id.as_deref(), Some("biz-1"));

        // 5. DB group enumeration order invariance: swapping order gives identical results across
        //    all cases.
        let forward = vec![
            grp_chain_only.clone(),
            grp_indep.clone(),
            grp_biz.clone(),
            grp_uncompiled.clone(),
        ];
        let reversed: Vec<MultiGroup> = forward.iter().rev().cloned().collect();
        for active in [
            None,
            Some("grp-deleted"),
            Some("grp-00-front"),
            Some("grp-00-indep"),
            Some("grp-01-tw"),
            Some("grp-02-uncompiled"),
        ] {
            let mut cfg = AppConfig::default();
            cfg.route_mode = RouteTargetMode::Group;
            cfg.active_group_id = active.map(str::to_owned);
            let a = resolve_primary_group_from_snapshot(&cfg, &forward, &topology)
                .map(|g| g.id.clone());
            let b = resolve_primary_group_from_snapshot(&cfg, &reversed, &topology)
                .map(|g| g.id.clone());
            assert_eq!(a, b, "primary resolution must be invariant to DB row order for {active:?}");
        }

        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn diagnostics_consistent_snapshot_keeps_single_cfg_and_target_aligned() {
        let (state, dir) = make_test_state();
        let sub = catcloud_core::models::SubscriptionRecord {
            id: "sub-p25".into(),
            name: "Sub P25".into(),
            kind: catcloud_core::models::SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/p25.yaml".into(),
            enabled: true,
            ..Default::default()
        };
        let n_single = ProxyNode {
            id: "node-single-1".into(),
            sub_id: "sub-p25".into(),
            name: "Single 1".into(),
            protocol: "vless".into(),
            server: "203.0.113.10".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        {
            let db = state.storage.lock().unwrap();
            db.upsert_subscription(&sub).unwrap();
            db.upsert_node(&n_single).unwrap();
        }
        {
            let mut next = (*state.config.read().unwrap()).as_ref().clone();
            next.route_mode = RouteTargetMode::Single;
            next.active_single_node_id = Some("node-single-1".into());
            next.active_group_id = Some("grp-stale".into());
            *state.config.write().unwrap() = Arc::new(next);
            state.bump_config_generation();
        }
        let (cfg, target) = resolve_primary_route_target_consistent(&state);
        assert_eq!(cfg.route_mode, RouteTargetMode::Single);
        assert_eq!(target.primary_group_id, None);
        assert_eq!(target.active_node_id.as_deref(), Some("node-single-1"));

        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn diagnostics_snapshot_primary_projection_survives_independent_flood_restart_and_group_switch()
    {
        let (state, dir) = make_test_state();
        let sub = catcloud_core::models::SubscriptionRecord {
            id: "sub-f3".into(),
            name: "Sub F3".into(),
            kind: catcloud_core::models::SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/f3.yaml".into(),
            enabled: true,
            ..Default::default()
        };
        let n_main = ProxyNode {
            id: "node-tw".into(),
            sub_id: "sub-f3".into(),
            name: "TW 1".into(),
            protocol: "vless".into(),
            server: "198.51.100.10".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_bo = ProxyNode {
            id: "node-bo".into(),
            sub_id: "sub-f3".into(),
            name: "BO 1".into(),
            protocol: "vless".into(),
            server: "198.51.100.20".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let mut grp_main = MultiGroup::default();
        grp_main.id = "grp-main".into();
        grp_main.name = "主力台湾".into();
        grp_main.member_node_ids = vec!["node-tw".into()];
        grp_main.active_node_id = Some("node-tw".into());

        let mut grp_bolivia = MultiGroup::default();
        grp_bolivia.id = "grp-bolivia".into();
        grp_bolivia.name = "玻利维亚".into();
        grp_bolivia.independent_routing = true;
        grp_bolivia.member_node_ids = vec!["node-bo".into()];
        grp_bolivia.active_node_id = Some("node-bo".into());

        let mut grp_empty = MultiGroup::default();
        grp_empty.id = "grp-empty".into();
        grp_empty.name = "新组".into();
        grp_empty.member_node_ids = vec!["node-tw".into()];
        grp_empty.active_node_id = Some("node-tw".into());

        {
            let db = state.storage.lock().unwrap();
            db.upsert_subscription(&sub).unwrap();
            db.upsert_node(&n_main).unwrap();
            db.upsert_node(&n_bo).unwrap();
            db.upsert_multi_group(&grp_main).unwrap();
            db.upsert_multi_group(&grp_bolivia).unwrap();
            db.upsert_multi_group(&grp_empty).unwrap();
        }
        {
            let mut next = (*state.config.read().unwrap()).as_ref().clone();
            next.route_mode = RouteTargetMode::Group;
            next.active_group_id = Some("grp-main".into());
            *state.config.write().unwrap() = Arc::new(next);
        }

        // Seed 1 primary attribution, then flood 25 independent-group records (exceeding global 20 cap).
        state.chain_runtime.append_test_record(
            &state.paths.runtime_dir,
            ChainAttributionRecord {
                attribution_id: Some("attr-main-1".into()),
                sampled_at: "2026-12-24T10:00:00Z".into(),
                version: serde_json::json!({"core_session_id": 1}),
                summary: serde_json::json!({
                    "node_id": "node-tw",
                    "origin_group_id": "grp-main",
                    "business_group_id": "grp-main",
                    "outcome": "inconclusive",
                    "evidence_note": "primary record T"
                }),
                action: "hold".into(),
                recovered: None,
            },
        );
        for i in 0..25 {
            state.chain_runtime.append_test_record(
                &state.paths.runtime_dir,
                ChainAttributionRecord {
                    attribution_id: Some(format!("attr-bo-{i}")),
                    sampled_at: format!("2026-12-24T10:01:{i:02}Z"),
                    version: serde_json::json!({"core_session_id": 1}),
                    summary: serde_json::json!({
                        "node_id": "node-bo",
                        "origin_group_id": "grp-bolivia",
                        "business_group_id": "grp-bolivia",
                        "outcome": "inconclusive",
                        "evidence_note": format!("bolivia #{i}")
                    }),
                    action: "observe_only".into(),
                    recovered: None,
                },
            );
        }

        // Seed watchdog recent_events where the newest event belongs to independent group.
        {
            let mut snap = WatchdogStateSnapshot::default();
            snap.push_event(WatchdogDecisionEvent {
                timestamp: "2026-12-24T10:00:00Z".into(),
                group_id: "grp-main".into(),
                group_name: "主力台湾".into(),
                action: "switched".into(),
                ..Default::default()
            });
            snap.push_event(WatchdogDecisionEvent {
                timestamp: "2026-12-24T10:02:00Z".into(),
                group_id: "grp-bolivia".into(),
                group_name: "玻利维亚".into(),
                action: "hold".into(),
                ..Default::default()
            });
            *state.watchdog_snapshot.lock().unwrap() = Some(snap);
        }

        let dto = build_watchdog_diagnostics_snapshot(&state);
        assert_eq!(dto.chain_attributions.len(), 20);
        assert_eq!(dto.primary_group_id.as_deref(), Some("grp-main"));
        assert_eq!(
            dto.primary_latest_attribution
                .as_ref()
                .and_then(|r| r.attribution_id.as_deref()),
            Some("attr-main-1"),
            "primary card projection MUST stay on grp-main even after 25 independent-group records evicted it from global ring"
        );
        assert_eq!(
            dto.primary_latest_decision
                .as_ref()
                .map(|d| d.group_id.as_str()),
            Some("grp-main"),
            "primary decision projection MUST filter out newer independent-group decision"
        );
        assert_eq!(
            dto.latest_attribution_by_group
                .get("grp-bolivia")
                .and_then(|r| r.attribution_id.as_deref()),
            Some("attr-bo-24")
        );

        // Switching active primary group immediately updates projection without rewriting history.
        {
            let mut next = (*state.config.read().unwrap()).as_ref().clone();
            next.active_group_id = Some("grp-empty".into());
            *state.config.write().unwrap() = Arc::new(next);
        }
        let dto_empty = build_watchdog_diagnostics_snapshot(&state);
        assert_eq!(dto_empty.primary_group_id.as_deref(), Some("grp-empty"));
        assert!(
            dto_empty.primary_latest_attribution.is_none(),
            "group with no history must return None rather than borrowing another group's record"
        );
        assert!(dto_empty.primary_latest_decision.is_none());

        // Simulated restart with fresh AppState reloads by-group projection from disk.
        let paths_restarted = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let storage_restarted = Storage::open(&paths_restarted.db_path).unwrap();
        let mut cfg_restarted = AppConfig::default();
        cfg_restarted.route_mode = RouteTargetMode::Group;
        cfg_restarted.active_group_id = Some("grp-main".into());
        let restarted = AppState::new(
            paths_restarted,
            cfg_restarted,
            storage_restarted,
            Arc::new(JobGuard::new().unwrap()),
        );
        let dto_restarted = build_watchdog_diagnostics_snapshot(&restarted);
        assert_eq!(
            dto_restarted
                .primary_latest_attribution
                .as_ref()
                .and_then(|r| r.attribution_id.as_deref()),
            Some("attr-main-1"),
            "per-group primary attribution MUST survive restart"
        );

        drop(restarted);
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }
}
