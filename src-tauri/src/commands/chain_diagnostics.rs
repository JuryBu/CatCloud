//! Stage 46 Chunk B: Thin Tauri IPC commands and DTO projections for three-tier chain
//! fault attribution, active chain topology snapshots, and cross-ocean protocol advisories.

use catcloud_core::models::{RouteTargetMode, detect_chain_protocol_advisory};
use catcloud_core::strategy::health_pool::{
    WatchdogStateSnapshot, read_watchdog_state_snapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

use super::AppState;

/// Combined read-only diagnostics payload for the overview watchdog decision strip
/// and three-tier attribution drawer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogDiagnosticsSnapshotDto {
    pub watchdog_state: Option<WatchdogStateSnapshot>,
    #[serde(default)]
    pub chain_attributions: Vec<Value>,
    #[serde(default)]
    pub preaccel_live_health: Option<Value>,
}

/// Resolve the currently configured active node ID from config + storage when callers omit `node_id`.
fn resolve_current_active_node_id(state: &AppState) -> Option<String> {
    let cfg = state.snapshot_config();
    if cfg.route_mode == RouteTargetMode::Single {
        return cfg
            .active_single_node_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_owned);
    }
    let db = state.storage.lock().ok()?;
    let grp = if let Some(group_id) = cfg
        .active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        db.get_multi_group(group_id).ok().flatten()
    } else {
        db.list_multi_groups().ok().and_then(|mut gs| {
            if gs.is_empty() {
                None
            } else {
                Some(gs.remove(0))
            }
        })
    }?;
    grp.active_node_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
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
    let preaccel_live_health = state.snapshot_preaccel_live_health();
    WatchdogDiagnosticsSnapshotDto {
        watchdog_state,
        chain_attributions,
        preaccel_live_health,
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
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }
}
