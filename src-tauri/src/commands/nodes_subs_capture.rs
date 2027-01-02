use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use catcloud_core::core_adapter::CoreAdapter;
use catcloud_core::models::ChainDialerTarget;
use catcloud_core::models::LOCAL_CHAIN_CLONES_SUB_ID;
use catcloud_core::models::LOCAL_CHAIN_CLONES_SUB_NAME;
use catcloud_core::models::LOCAL_CHAIN_CLONES_SUB_URL;
use catcloud_core::models::MultiGroup;
use catcloud_core::models::MultiGroupMode;
use catcloud_core::models::ProxyNode;
use catcloud_core::models::SubscriptionKind;
use catcloud_core::models::SubscriptionRecord;
use catcloud_core::models::SubscriptionUnavailableReason;
use catcloud_core::models::pick_smart_default_node_id;
use catcloud_core::models::strip_raw_dialer_proxy_keys;
use catcloud_core::models::validate_chain_dialer_bindings;
use catcloud_core::models::validate_group_chain_safety;
use catcloud_core::platform::SystemProxySpec;
use catcloud_core::platform::default_platform;
use catcloud_core::storage::ChainDialerRollbackSnapshot;
use catcloud_core::storage::MergeSubscriptionsResult;
use catcloud_core::storage::Storage;
use catcloud_core::storage::SubscriptionNodesUpdateResult;
use catcloud_core::storage::SubscriptionUpdateMode;
use catcloud_core::storage::is_valid_http_subscription_url;
use catcloud_core::subscription::live_capture::DesktopAppCandidate;
use catcloud_core::subscription::live_capture::LiveCaptureOutcomeDto;
use catcloud_core::subscription::live_capture::LiveCaptureStartDto;
use catcloud_core::subscription::live_capture::LiveCaptureStatusDto;
use catcloud_core::subscription::live_capture::list_desktop_app_candidates as core_list_desktop_app_candidates;
use catcloud_core::subscription::ADAPTER_REASON_MANUAL;
use catcloud_core::subscription::AdapterConfig;
use catcloud_core::subscription::AdapterRequest;
use catcloud_core::subscription::FetchOptions;
use catcloud_core::subscription::FetchedSubscriptionTraffic;
use catcloud_core::subscription::ParsedSubscription;
use catcloud_core::subscription::SubscriptionPayloadFormat;
use catcloud_core::subscription::TrafficFetchError;
use catcloud_core::subscription::apply_parsed_subscription_with_report;
use catcloud_core::subscription::fetch_subscription_traffic_only_with_fallback;
use catcloud_core::subscription::inspect_process_source as core_inspect_process_source;
use catcloud_core::subscription::invoke_external_adapter;
use catcloud_core::subscription::parse_controller_proxies_json;
use catcloud_core::subscription::parse_subscription_payload;
use catcloud_core::subscription::parser::normalize_subscription_input_url;
use catcloud_core::subscription::preview_from_text as core_preview_from_text;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use tauri::AppHandle;
use tauri::Emitter;
use tauri::State;
use crate::app_log;

use crate::commands::core_lifecycle::stop_core_for_rollback_internal;
use crate::commands::core_lifecycle::trigger_reload_if_running;
use crate::commands::groups_strategy::ensure_default_group_if_empty;
use crate::commands::preaccel::spawn_refresh_443_entry_geo;
use crate::commands::strategy_rank::active_node_unavailable_reason_zh;
use crate::commands::strategy_rank::effective_nodes_for_group_selection;
use crate::commands::strategy_rank::is_valid_group_member;
use crate::commands::strategy_rank::reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups;
use crate::commands::state::AppState;
use crate::commands::state::EVENT_SUBSCRIPTIONS_UPDATED;
use crate::commands::state::SubRefreshGuard;
use crate::commands::state::prune_node_health_pool_from_db;
use crate::commands::system_proxy::clear_system_proxy_if_owned_with_hint;
use crate::commands::tray_runtime::emit_config_updated;
use crate::commands::tray_runtime::emit_groups_updated;
use crate::commands::tray_runtime::emit_nodes_updated;
use crate::commands::tray_runtime::emit_runtime_snapshot;
use crate::commands::tray_runtime::format_mihomo_error_for_user;
use crate::commands::tray_runtime::has_enabled_nodes;
use crate::commands::tray_runtime::refresh_tray;
use crate::commands::tray_runtime::sync_tray_and_window_side_effects;

pub(in crate::commands) const LOCKED_SUBSCRIPTION_NODES_UPDATE_ERROR: &str =
    "该订阅已锁定节点，已阻止覆盖原有节点。如需同步流量请点「刷流量」，或在「编辑订阅」中取消锁定后再更新节点";
pub(in crate::commands) const LOCAL_CHAIN_CLONES_SUB_PROTECTED_REFRESH_ERROR: &str =
    "「链式节点副本」为本地托管订阅，始终保持锁定且无远端源，不支持刷新或覆盖节点";
pub(in crate::commands) const LOCAL_CHAIN_CLONES_SUB_PROTECTED_TRAFFIC_ERROR: &str =
    "「链式节点副本」为本地托管订阅，无远端流量统计信息，不支持同步流量";
pub(in crate::commands) const LOCAL_CHAIN_CLONES_SUB_PROTECTED_UNLOCK_ERROR: &str =
    "「链式节点副本」为本地托管订阅，不允许取消节点锁定";
pub(in crate::commands) const LOCAL_CHAIN_CLONES_SUB_PROTECTED_URL_ERROR: &str =
    "「链式节点副本」为本地托管订阅，不允许修改来源地址";
pub(in crate::commands) const LOCAL_CHAIN_CLONES_SUB_PROTECTED_MERGE_ERROR: &str =
    "「链式节点副本」为本地托管订阅，不允许参与订阅合并";

pub(crate) fn is_local_chain_clones_sub(sub_id: &str) -> bool {
    sub_id.trim() == LOCAL_CHAIN_CLONES_SUB_ID
}

fn normalize_chain_dialer_target(target: Option<ChainDialerTarget>) -> Option<ChainDialerTarget> {
    target.map(|t| match t {
        ChainDialerTarget::Node { node_id } => ChainDialerTarget::Node {
            node_id: node_id.trim().to_string(),
        },
        ChainDialerTarget::Group { group_id } => ChainDialerTarget::Group {
            group_id: group_id.trim().to_string(),
        },
    })
}

fn dedup_trimmed_ids(raw_ids: &[String]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::with_capacity(raw_ids.len());
    let mut out: Vec<String> = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn format_chain_target_label(target: Option<&ChainDialerTarget>) -> String {
    match target {
        None => "清除链式前置（恢复直连/默认）".to_string(),
        Some(ChainDialerTarget::Node { node_id }) => format!("前置节点 {node_id}"),
        Some(ChainDialerTarget::Group { group_id }) => format!("前置多选组 {group_id}"),
    }
}

pub(in crate::commands) fn log_legacy_chain_backfill_warnings(
    state: &AppState,
    context: &str,
    warnings: &[String],
) {
    if warnings.is_empty() {
        return;
    }
    const MAX_INDIVIDUAL_LOGS: usize = 5;
    for warning in warnings.iter().take(MAX_INDIVIDUAL_LOGS) {
        state.log_app_event("warn", "链式代理", &format!("{context}：{warning}"));
    }
    if warnings.len() > MAX_INDIVIDUAL_LOGS {
        let remaining = warnings.len() - MAX_INDIVIDUAL_LOGS;
        state.log_app_event(
            "warn",
            "链式代理",
            &format!(
                "{context}：另有 {remaining} 条旧式链式代理未自动回填告警已省略（共 {} 条），请检查相关节点的前置名称是否唯一且有效",
                warnings.len()
            ),
        );
    }
}

pub(in crate::commands) fn set_nodes_chain_proxy_in_storage(
    db: &Storage,
    node_ids: &[String],
    chain_target: Option<&ChainDialerTarget>,
) -> Result<Vec<ChainDialerRollbackSnapshot>, String> {
    let clean_ids = dedup_trimmed_ids(node_ids);
    if clean_ids.is_empty() {
        return Ok(Vec::new());
    }
    let clean_target = normalize_chain_dialer_target(chain_target.cloned());
    let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
    let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
    validate_chain_dialer_bindings(&all_nodes, &all_groups, &clean_ids, clean_target.as_ref())?;
    let updates: Vec<(String, Option<ChainDialerTarget>)> = clean_ids
        .into_iter()
        .map(|id| (id, clean_target.clone()))
        .collect();
    db.set_nodes_chain_dialer_batch_with_rollback(&updates)
        .map_err(|e| e.to_string())
}

pub(in crate::commands) struct CloneNodeInStorageResult {
    pub cloned: ProxyNode,
    pub prev_groups: Vec<MultiGroup>,
    pub created_local_sub: bool,
}

pub(in crate::commands) fn clone_node_with_chain_in_storage(
    db: &Storage,
    source_node_id: &str,
    name: Option<&str>,
    chain_target: Option<&ChainDialerTarget>,
    add_to_group_ids: Option<&[String]>,
) -> Result<CloneNodeInStorageResult, String> {
    let src_id = source_node_id.trim();
    if src_id.is_empty() {
        return Err("源节点 ID 不能为空".to_string());
    }
    let clean_target = normalize_chain_dialer_target(chain_target.cloned());
    let target_group_ids = add_to_group_ids
        .map(dedup_trimmed_ids)
        .unwrap_or_default();

    let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
    let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;

    let src = all_nodes
        .iter()
        .find(|n| n.id == src_id)
        .ok_or_else(|| format!("未找到源节点（{src_id}）"))?;

    let existing_ids: HashSet<&str> = all_nodes.iter().map(|n| n.id.as_str()).collect();
    let src_slug: String = src
        .id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(16)
        .collect();
    let new_id = loop {
        let rand_hex = uuid::Uuid::new_v4().simple().to_string();
        let candidate = if src_slug.is_empty() {
            format!("chain-{}", &rand_hex[..12])
        } else {
            format!("chain-{src_slug}-{}", &rand_hex[..8])
        };
        if !existing_ids.contains(candidate.as_str()) {
            break candidate;
        }
    };

    let final_name = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let base = src.name.trim();
            if base.is_empty() {
                format!("{} [链式]", src.id)
            } else {
                format!("{base} [链式]")
            }
        });

    let mut cloned = src.clone();
    cloned.id = new_id;
    cloned.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
    cloned.name = final_name.clone();
    if let serde_json::Value::Object(ref mut map) = cloned.raw_config {
        map.insert(
            "name".to_string(),
            serde_json::Value::String(final_name),
        );
    }
    strip_raw_dialer_proxy_keys(&mut cloned.raw_config);
    cloned.chain_dialer = clean_target;
    cloned.preaccel_override = None;
    cloned.entry_direct_verified = false;
    cloned.affinity_relay_ids.clear();
    cloned.enabled = true;

    validate_chain_dialer_bindings(
        &all_nodes,
        &all_groups,
        std::slice::from_ref(&cloned.id),
        cloned.chain_dialer.as_ref(),
    )?;

    let mut prev_groups: Vec<MultiGroup> = Vec::with_capacity(target_group_ids.len());
    let mut updated_groups: Vec<MultiGroup> = Vec::with_capacity(target_group_ids.len());
    if !target_group_ids.is_empty() {
        let mut candidate_nodes = all_nodes.clone();
        candidate_nodes.push(cloned.clone());

        let mut candidate_groups = all_groups.clone();
        let mut modified_indices: Vec<usize> = Vec::with_capacity(target_group_ids.len());
        for gid in &target_group_ids {
            let Some(pos) = candidate_groups.iter().position(|g| g.id == *gid) else {
                return Err(format!("未找到目标分组（{gid}）"));
            };
            let target_group = &candidate_groups[pos];
            if target_group.member_node_ids.is_empty()
                && target_group.mode != MultiGroupMode::Manual
                && (target_group.mode == MultiGroupMode::ConditionalPool
                    || target_group.dynamic_filter.is_some())
            {
                return Err(format!(
                    "分组「{}」为动态全池筛选组，克隆节点会自动参与匹配，禁止手工写入静态成员列表以免将全池收缩为单节点",
                    target_group.name
                ));
            }
            prev_groups.push(candidate_groups[pos].clone());
            if !candidate_groups[pos]
                .member_node_ids
                .iter()
                .any(|m| m == &cloned.id)
            {
                candidate_groups[pos].member_node_ids.push(cloned.id.clone());
            }
            modified_indices.push(pos);
        }
        for &pos in &modified_indices {
            validate_group_chain_safety(
                &candidate_nodes,
                &candidate_groups,
                &candidate_groups[pos],
            )?;
            updated_groups.push(candidate_groups[pos].clone());
        }
    }

    let had_local_sub = db
        .get_subscription(LOCAL_CHAIN_CLONES_SUB_ID)
        .map_err(|e| e.to_string())?
        .is_some();
    db.ensure_local_chain_clones_subscription()
        .map_err(|e| e.to_string())?;
    db.upsert_node(&cloned).map_err(|e| e.to_string())?;
    for g in &updated_groups {
        db.upsert_multi_group(g).map_err(|e| e.to_string())?;
    }

    Ok(CloneNodeInStorageResult {
        cloned,
        prev_groups,
        created_local_sub: !had_local_sub,
    })
}

pub(in crate::commands) fn rename_local_clone_node_in_storage(
    db: &Storage,
    node_id: &str,
    new_name: &str,
) -> Result<(String, bool), String> {
    let id = node_id.trim();
    if id.is_empty() {
        return Err("节点 ID 不能为空".to_string());
    }
    let trimmed_name = new_name.trim();
    if trimmed_name.is_empty() {
        return Err("节点名称不能为空".to_string());
    }
    let existing = db
        .get_node(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("未找到指定节点（{id}）"))?;
    if !is_local_chain_clones_sub(&existing.sub_id) {
        return Err(
            "仅支持重命名「链式节点副本」中的本地克隆节点，上游订阅节点请通过原订阅维护"
                .to_string(),
        );
    }
    let old_name = existing.name.clone();
    if old_name == trimmed_name
        && existing
            .raw_config
            .get("name")
            .and_then(|v| v.as_str())
            == Some(trimmed_name)
    {
        return Ok((old_name, false));
    }
    let changed = db
        .rename_node(&existing.id, trimmed_name)
        .map_err(|e| e.to_string())?;
    Ok((old_name, changed))
}

pub(in crate::commands) struct DeleteLocalCloneInStorageResult {
    pub old_node: ProxyNode,
    pub prev_affected_groups: Vec<MultiGroup>,
    pub affected_chain_refs: Vec<(String, Option<ChainDialerTarget>)>,
    pub affected_chain_snapshots: Vec<ChainDialerRollbackSnapshot>,
}

pub(in crate::commands) fn delete_local_clone_node_in_storage(
    db: &Storage,
    node_id: &str,
) -> Result<DeleteLocalCloneInStorageResult, String> {
    let id = node_id.trim();
    if id.is_empty() {
        return Err("节点 ID 不能为空".to_string());
    }
    let old_node = db
        .get_node(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("未找到指定节点（{id}）"))?;
    if !is_local_chain_clones_sub(&old_node.sub_id) {
        return Err(
            "仅支持删除「链式节点副本」中的本地克隆节点，上游订阅节点请通过管理对应订阅移除"
                .to_string(),
        );
    }
    let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
    let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
    let prev_affected_groups: Vec<MultiGroup> = all_groups
        .iter()
        .filter(|g| {
            g.member_node_ids.iter().any(|m| m == &old_node.id)
                || g.active_node_id.as_deref() == Some(old_node.id.as_str())
        })
        .cloned()
        .collect();
    if !prev_affected_groups.is_empty() {
        let remaining_nodes: Vec<ProxyNode> = all_nodes
            .into_iter()
            .filter(|n| n.id != old_node.id)
            .map(|mut n| {
                if matches!(
                    n.chain_dialer.as_ref(),
                    Some(ChainDialerTarget::Node { node_id: target_id })
                        if target_id == &old_node.id
                ) {
                    n.chain_dialer = None;
                    strip_raw_dialer_proxy_keys(&mut n.raw_config);
                }
                n
            })
            .collect();
        let simulated_groups: Vec<MultiGroup> = all_groups
            .into_iter()
            .map(|mut g| {
                g.member_node_ids.retain(|m| m != &old_node.id);
                if g.active_node_id.as_deref() == Some(old_node.id.as_str()) {
                    g.active_node_id = None;
                }
                g
            })
            .collect();
        for affected in &prev_affected_groups {
            if let Some(sim_group) = simulated_groups.iter().find(|g| g.id == affected.id) {
                validate_group_chain_safety(&remaining_nodes, &simulated_groups, sim_group)
                    .map_err(|reason| {
                        format!(
                            "无法删除链式节点副本「{}」：删除后前置多选组「{}」将不满足链式安全约束（{reason}），请先为该前置组补充其他可用静态成员或解除相关节点的链式引用",
                            old_node.name, sim_group.name
                        )
                    })?;
            }
        }
    }
    let affected_chain_snapshots = db
        .delete_node_with_chain_cleanup_snapshots(&old_node.id)
        .map_err(|e| e.to_string())?;
    let affected_chain_refs: Vec<(String, Option<ChainDialerTarget>)> = affected_chain_snapshots
        .iter()
        .map(|snap| {
            let target = snap
                .prev_chain_dialer_raw
                .as_deref()
                .and_then(ChainDialerTarget::from_db_str);
            (snap.node_id.clone(), target)
        })
        .collect();
    Ok(DeleteLocalCloneInStorageResult {
        old_node,
        prev_affected_groups,
        affected_chain_refs,
        affected_chain_snapshots,
    })
}

fn rollback_delete_local_clone_in_storage(
    db: &Storage,
    deleted: &DeleteLocalCloneInStorageResult,
) {
    if let Err(rb_err) = db.rollback_delete_node_checked(
        &deleted.old_node,
        &deleted.prev_affected_groups,
        &deleted.affected_chain_snapshots,
    ) {
        tracing::warn!(
            node_id = %deleted.old_node.id,
            error = %rb_err,
            "删除链式副本失败后原子补偿回滚未通过终态图安全校验，已保留当前合法配置"
        );
    }
}

pub(in crate::commands) fn validate_subscription_settings_update_allowed(
    sub: &SubscriptionRecord,
    url_or_cmd: Option<&str>,
    nodes_locked: Option<bool>,
) -> Result<(), String> {
    if !is_local_chain_clones_sub(&sub.id) {
        return Ok(());
    }
    if nodes_locked == Some(false) {
        return Err(LOCAL_CHAIN_CLONES_SUB_PROTECTED_UNLOCK_ERROR.to_string());
    }
    if let Some(raw_url) = url_or_cmd {
        if raw_url.trim() != LOCAL_CHAIN_CLONES_SUB_URL {
            return Err(LOCAL_CHAIN_CLONES_SUB_PROTECTED_URL_ERROR.to_string());
        }
    }
    Ok(())
}

pub(in crate::commands) fn validate_merge_subscriptions_allowed(
    source_sub_id: &str,
    target_sub_id: &str,
) -> Result<(), String> {
    if is_local_chain_clones_sub(source_sub_id) || is_local_chain_clones_sub(target_sub_id) {
        return Err(LOCAL_CHAIN_CLONES_SUB_PROTECTED_MERGE_ERROR.to_string());
    }
    Ok(())
}

const SUB_TRAFFIC_REFRESH_TIMEOUT: Duration = Duration::from_secs(12);
const SUB_TRAFFIC_COLD_START_SILENCE: Duration = Duration::from_secs(30);
const SUB_TRAFFIC_LONG_BACKOFF: Duration = Duration::from_secs(12 * 3600);
const SUB_TRAFFIC_SHORT_BACKOFF: Duration = Duration::from_secs(5 * 60);
const SUB_TRAFFIC_MAX_CONCURRENCY: usize = 4;

pub(in crate::commands) fn emit_subscriptions_updated(app: &AppHandle) {
    let _ = app.emit(EVENT_SUBSCRIPTIONS_UPDATED, ());
}

fn ensure_subscription_nodes_unlocked(sub: &SubscriptionRecord) -> Result<(), String> {
    if is_local_chain_clones_sub(&sub.id) {
        return Err(LOCAL_CHAIN_CLONES_SUB_PROTECTED_REFRESH_ERROR.to_string());
    }
    if sub.nodes_locked {
        return Err(LOCKED_SUBSCRIPTION_NODES_UPDATE_ERROR.to_string());
    }
    Ok(())
}

#[tauri::command]
pub fn list_nodes(state: State<'_, AppState>) -> Result<Vec<ProxyNode>, String> {
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    db.list_nodes().map_err(|e| e.to_string())
}


#[tauri::command]
pub async fn set_nodes_preaccel_override(
    app: AppHandle,
    state: State<'_, AppState>,
    node_ids: Vec<String>,
    override_mode: String,
) -> Result<usize, String> {
    let parsed: Option<bool> = match override_mode.trim().to_ascii_lowercase().as_str() {
        "inherit" | "auto" | "default" => None,
        "force_on" | "on" | "true" => Some(true),
        "force_off" | "off" | "false" => Some(false),
        other => {
            return Err(format!(
                "不支持的提速覆写模式「{other}」（仅支持 inherit / force_on / force_off）"
            ))
        }
    };
    let prev_overrides: Vec<(String, Option<bool>)> = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let mut changed = Vec::new();
        for nid in &node_ids {
            if let Some(mut node) = db.get_node(nid).map_err(|e| e.to_string())? {
                let prev = node.preaccel_override;
                node.preaccel_override = parsed;
                db.upsert_node(&node).map_err(|e| e.to_string())?;
                changed.push((node.id, prev));
            }
        }
        changed
    };
    let count = prev_overrides.len();
    if count > 0 {
        if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
            if outcome.rejected {
                if let Ok(db) = state.storage.lock() {
                    for (nid, prev) in prev_overrides {
                        if let Ok(Some(mut node)) = db.get_node(&nid) {
                            node.preaccel_override = prev;
                            let _ = db.upsert_node(&node);
                        }
                    }
                }
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                return Err(format!("更新单节点提速策略失败，核心配置重载未通过：{detail}"));
            }
        }
        emit_nodes_updated(&app);
        let cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(&app, &state, &cfg);
    }
    Ok(count)
}


#[tauri::command]
pub async fn set_nodes_chain_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    node_ids: Vec<String>,
    chain_target: Option<ChainDialerTarget>,
) -> Result<usize, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let clean_target = normalize_chain_dialer_target(chain_target);
    let rollback_snapshots = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        set_nodes_chain_proxy_in_storage(&db, &node_ids, clean_target.as_ref())?
    };
    let updated_count = rollback_snapshots.len();
    if updated_count == 0 {
        return Ok(0);
    }
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected || (!outcome.applied && outcome.error.is_some()) {
            if let Ok(db) = state.storage.lock() {
                let _ = db.restore_nodes_chain_dialer_snapshots(&rollback_snapshots);
            }
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            return Err(format!("更新节点链式代理失败，核心配置重载未通过：{detail}"));
        }
    }
    state.log_app_event(
        "info",
        "链式代理",
        &format!(
            "已更新 {updated_count} 个节点的链式前置为：{}",
            format_chain_target_label(clean_target.as_ref())
        ),
    );
    emit_nodes_updated(&app);
    emit_runtime_snapshot(&app, &state);
    refresh_tray(&app, &state);
    Ok(updated_count)
}


#[tauri::command]
pub async fn clone_node_with_chain(
    app: AppHandle,
    state: State<'_, AppState>,
    source_node_id: String,
    name: Option<String>,
    chain_target: Option<ChainDialerTarget>,
    add_to_group_ids: Option<Vec<String>>,
) -> Result<ProxyNode, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let persisted = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        clone_node_with_chain_in_storage(
            &db,
            &source_node_id,
            name.as_deref(),
            chain_target.as_ref(),
            add_to_group_ids.as_deref(),
        )?
    };
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected || (!outcome.applied && outcome.error.is_some()) {
            if let Ok(db) = state.storage.lock() {
                let _ = db.delete_node(&persisted.cloned.id);
                for prev_group in &persisted.prev_groups {
                    if let Err(rb_err) = db.upsert_multi_group_checked_with_backfill_scope(
                        prev_group,
                        Some(&HashSet::new()),
                    ) {
                        tracing::warn!(
                            group_id = %prev_group.id,
                            error = %rb_err,
                            "克隆链式节点失败后回滚旧分组快照未通过终态图安全校验，已保留较新合法配置"
                        );
                    }
                }
                if persisted.created_local_sub {
                    let has_any_clone = db
                        .list_nodes()
                        .map(|list| list.iter().any(|n| n.sub_id == LOCAL_CHAIN_CLONES_SUB_ID))
                        .unwrap_or(true);
                    if !has_any_clone {
                        let _ = db.delete_subscription(LOCAL_CHAIN_CLONES_SUB_ID);
                    }
                }
            }
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            return Err(format!(
                "克隆链式节点「{}」失败，核心配置重载未通过：{detail}",
                persisted.cloned.name
            ));
        }
    }
    state.log_app_event(
        "info",
        "链式代理",
        &format!(
            "已克隆链式节点副本「{}」（{}）",
            persisted.cloned.name,
            format_chain_target_label(persisted.cloned.chain_dialer.as_ref())
        ),
    );
    emit_subscriptions_updated(&app);
    emit_nodes_updated(&app);
    emit_groups_updated(&app);
    refresh_tray(&app, &state);
    Ok(persisted.cloned)
}


#[tauri::command]
pub async fn rename_node(
    app: AppHandle,
    state: State<'_, AppState>,
    node_id: String,
    new_name: String,
) -> Result<bool, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let trimmed_id = node_id.trim().to_string();
    let trimmed_name = new_name.trim().to_string();
    let (old_name, changed) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        rename_local_clone_node_in_storage(&db, &trimmed_id, &trimmed_name)?
    };
    if changed {
        if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
            if outcome.rejected || (!outcome.applied && outcome.error.is_some()) {
                if let Ok(db) = state.storage.lock() {
                    let _ = db.rename_node(&trimmed_id, &old_name);
                }
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                return Err(format!("重命名节点失败，核心配置重载未通过：{detail}"));
            }
        }
        state.log_app_event(
            "info",
            "链式代理",
            &format!("已将链式节点副本「{old_name}」重命名为「{trimmed_name}」"),
        );
        emit_nodes_updated(&app);
        refresh_tray(&app, &state);
    }
    Ok(true)
}


#[tauri::command]
pub async fn delete_node(
    app: AppHandle,
    state: State<'_, AppState>,
    node_id: String,
) -> Result<usize, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();
    let deleted = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        delete_local_clone_node_in_storage(&db, &node_id)?
    };
    let active_single_remapped =
        match remap_active_single_node_id_if_needed(&state, &HashMap::new()) {
            Ok(remapped) => remapped,
            Err(err) => {
                if let Ok(db) = state.storage.lock() {
                    rollback_delete_local_clone_in_storage(&db, &deleted);
                }
                return Err(err);
            }
        };
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected || (!outcome.applied && outcome.error.is_some()) {
            if let Ok(db) = state.storage.lock() {
                rollback_delete_local_clone_in_storage(&db, &deleted);
            }
            if active_single_remapped {
                let _ = state.persist_non_preaccel_config(&prev_cfg);
                state.bump_config_generation();
            }
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            return Err(format!(
                "删除链式节点副本「{}」失败，核心配置重载未通过：{detail}",
                deleted.old_node.name
            ));
        }
    }
    let cleaned_count = deleted.affected_chain_refs.len();
    for prev_group in &deleted.prev_affected_groups {
        if prev_group.active_node_id.as_deref() == Some(deleted.old_node.id.as_str()) {
            state.clear_group_selection_origin(&prev_group.id);
            state.clear_group_auto_switch_into(&prev_group.id);
        }
    }
    prune_node_health_pool_from_db(&state);
    state.log_app_event(
        "info",
        "链式代理",
        &format!(
            "已删除链式节点副本「{}」（同步清理 {} 处链式前置引用）",
            deleted.old_node.name, cleaned_count
        ),
    );
    emit_nodes_updated(&app);
    emit_groups_updated(&app);
    if active_single_remapped {
        emit_config_updated(&app, &state.snapshot_config());
    }
    refresh_tray(&app, &state);
    Ok(cleaned_count)
}


#[tauri::command]
pub fn list_subscriptions(state: State<'_, AppState>) -> Result<Vec<SubscriptionRecord>, String> {
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    db.list_subscriptions().map_err(|e| e.to_string())
}


fn unwrap_clash_subscription_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "clash" | "clashmeta" | "mihomo") {
        return None;
    }
    for (k, v) in parsed.query_pairs() {
        if k.eq_ignore_ascii_case("url") {
            let candidate = v.trim();
            let lower = candidate.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                return Some(candidate.to_string());
            }
        }
    }
    None
}


fn normalize_subscription_url_for_dedup(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let effective = unwrap_clash_subscription_url(trimmed).unwrap_or_else(|| trimmed.to_string());
    let eff_trimmed = effective.trim();
    if let Ok(mut parsed) = reqwest::Url::parse(eff_trimmed) {
        parsed.set_fragment(None);
        return Some(parsed.to_string());
    }
    if let Some((scheme, rest)) = eff_trimmed.split_once("://") {
        let (host_port, tail) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let tail_no_frag = tail.split('#').next().unwrap_or(tail);
        return Some(format!(
            "{}://{}{}",
            scheme.to_ascii_lowercase(),
            host_port.to_ascii_lowercase(),
            tail_no_frag
        ));
    }
    Some(eff_trimmed.to_string())
}


pub(in crate::commands) fn upsert_subscription_in_storage(
    db: &Storage,
    mut record: SubscriptionRecord,
) -> Result<SubscriptionRecord, String> {
    let requested_id = record.id.trim().to_string();
    if record.kind == SubscriptionKind::Url {
        let trimmed_url = record.url_or_cmd.trim().to_string();
        record.url_or_cmd = unwrap_clash_subscription_url(&trimmed_url).unwrap_or(trimmed_url);
    }

    let existing_by_id = if requested_id.is_empty() {
        None
    } else {
        db.get_subscription(&requested_id)
            .map_err(|e| e.to_string())?
    };

    if let Some(existing) = existing_by_id {
        // Explicit update of an existing subscription ID: update in place without cross-ID merging,
        // defensively preserving lock protection and traffic metadata when omitted by callers.
        record.id = requested_id;
        if is_local_chain_clones_sub(&record.id) {
            if record.name.trim().is_empty() {
                record.name = LOCAL_CHAIN_CLONES_SUB_NAME.to_string();
            }
            record.kind = SubscriptionKind::Migrated;
            record.url_or_cmd = LOCAL_CHAIN_CLONES_SUB_URL.to_string();
            record.nodes_locked = true;
            record.enabled = true;
        } else {
            record.nodes_locked = existing.nodes_locked || record.nodes_locked;
        }
        if record.traffic_updated_at.is_none() {
            record.traffic_updated_at = existing.traffic_updated_at;
        }
        if record.traffic_error.is_none() {
            record.traffic_error = existing.traffic_error;
        }
        db.upsert_subscription(&record).map_err(|e| e.to_string())?;
        return Ok(record);
    }

    // New or empty ID for a URL subscription: deduplicate by normalized URL to prevent duplicate
    // subscriptions and doubled nodes.
    if record.kind == SubscriptionKind::Url {
        if let Some(target_key) = normalize_subscription_url_for_dedup(&record.url_or_cmd) {
            let existing_subs = db.list_subscriptions().map_err(|e| e.to_string())?;
            if let Some(matched) = existing_subs.into_iter().find(|s| {
                s.kind == SubscriptionKind::Url
                    && normalize_subscription_url_for_dedup(&s.url_or_cmd).as_deref()
                        == Some(target_key.as_str())
            }) {
                record.id = matched.id;
                if record.name.trim().is_empty() {
                    record.name = matched.name;
                }
                if record.traffic_total_bytes == 0 && record.traffic_used_bytes == 0 {
                    record.traffic_used_bytes = matched.traffic_used_bytes;
                    record.traffic_total_bytes = matched.traffic_total_bytes;
                }
                if record.expires_at.is_none() {
                    record.expires_at = matched.expires_at;
                }
                if record.etag.is_none() {
                    record.etag = matched.etag;
                }
                if record.last_ok_at.is_none() {
                    record.last_ok_at = matched.last_ok_at;
                }
                if record.last_error.is_none() {
                    record.last_error = matched.last_error;
                }
                // Force-inherit locked state and traffic metadata so URL deduplication never
                // clears node lock protection or traffic sync timestamps.
                record.nodes_locked = matched.nodes_locked || record.nodes_locked;
                if record.traffic_updated_at.is_none() {
                    record.traffic_updated_at = matched.traffic_updated_at;
                }
                if record.traffic_error.is_none() {
                    record.traffic_error = matched.traffic_error;
                }
                db.upsert_subscription(&record).map_err(|e| e.to_string())?;
                return Ok(record);
            }
        }
    }

    if requested_id.is_empty() {
        record.id = format!("sub-{}", uuid::Uuid::new_v4().simple());
    } else {
        record.id = requested_id;
        if is_local_chain_clones_sub(&record.id) {
            if record.name.trim().is_empty() {
                record.name = LOCAL_CHAIN_CLONES_SUB_NAME.to_string();
            }
            record.kind = SubscriptionKind::Migrated;
            record.url_or_cmd = LOCAL_CHAIN_CLONES_SUB_URL.to_string();
            record.nodes_locked = true;
            record.enabled = true;
        }
    }
    db.upsert_subscription(&record).map_err(|e| e.to_string())?;
    Ok(record)
}


#[tauri::command]
pub fn upsert_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    record: SubscriptionRecord,
) -> Result<SubscriptionRecord, String> {
    let saved = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        upsert_subscription_in_storage(&db, record)?
    };
    let created_default_group = ensure_default_group_if_empty(&state);
    let cfg = state.snapshot_config();
    if created_default_group {
        emit_config_updated(&app, &cfg);
    }
    emit_subscriptions_updated(&app);
    sync_tray_and_window_side_effects(&app, &state, &cfg);
    Ok(saved)
}


#[tauri::command]
pub async fn delete_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    sub_id: String,
) -> Result<bool, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let deleted = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        db.delete_subscription(&sub_id).map_err(|e| e.to_string())?
    };
    if deleted {
        state.clear_sub_traffic_backoff_for_sub(&sub_id);
        let removed_migrated_rules = {
            let mut cfg = state.clone_config();
            let removed = catcloud_core::subscription::remove_subscription_migrated_rules(
                &mut cfg,
                &sub_id,
            );
            if removed > 0 {
                let _ = state.persist_non_preaccel_config(&cfg);
            }
            removed
        };
        if removed_migrated_rules > 0 {
            state.log_app_event(
                "info",
                "订阅",
                &format!("删除订阅时已自动清理其带入的 {removed_migrated_rules} 条分流规则"),
            );
        }
        let _ = remap_active_single_node_id_if_needed(&state, &HashMap::new())?;
        prune_node_health_pool_from_db(&state);

        let has_remaining_enabled = has_enabled_nodes(&state).unwrap_or(false);
        let core_running =
            state.snapshot_runtime().running || state.adapter.has_live_controller().await;

        if !has_remaining_enabled {
            if core_running {
                if let Err(err) = stop_core_for_rollback_internal(&app, &state, true).await {
                    state.log_app_event(
                        "warning",
                        "订阅",
                        &format!("删除订阅后已无可用节点，安全停止代理核心失败：{err}"),
                    );
                } else {
                    state.log_app_event(
                        "info",
                        "订阅",
                        "删除订阅后已无可用节点，已自动清除系统代理并安全停止核心",
                    );
                }
            } else {
                let mut cfg = state.clone_config();
                if cfg.system_proxy.enabled || cfg.tun.enabled {
                    if cfg.system_proxy.enabled {
                        let _ = clear_system_proxy_if_owned_with_hint(&state, true);
                        cfg.system_proxy.enabled = false;
                    }
                    if cfg.tun.enabled {
                        cfg.tun.enabled = false;
                        state.clear_power_off_takeover_memory();
                    }
                    let _ = state.persist_non_preaccel_config(&cfg);
                }
            }
        } else if core_running {
            let _ = trigger_reload_if_running(&app, &state, false).await;
        }

        let cfg = state.snapshot_config();
        emit_groups_updated(&app);
        emit_nodes_updated(&app);
        emit_subscriptions_updated(&app);
        emit_config_updated(&app, &cfg);
        sync_tray_and_window_side_effects(&app, &state, &cfg);
    }
    Ok(deleted)
}


pub(in crate::commands) fn parse_subscription_update_mode(raw: &str) -> Result<SubscriptionUpdateMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "replace_latest" => Ok(SubscriptionUpdateMode::ReplaceLatest),
        "merge_dedup" => Ok(SubscriptionUpdateMode::MergeDedup),
        other => Err(format!(
            "不支持的节点更新方式 `{other}`，仅支持 `replace_latest` 或 `merge_dedup`"
        )),
    }
}


/// Synchronize `AppConfig.active_single_node_id` whenever subscription node updates, deletions, or
/// merges remap deduplicated node IDs or remove stale nodes (falling back strictly to an existing
/// enabled node, or clearing to `None` when no enabled nodes remain).
pub(in crate::commands) fn remap_active_single_node_id_if_needed(
    state: &AppState,
    id_remap: &HashMap<String, String>,
) -> Result<bool, String> {
    let mut cfg = state.clone_config();
    let Some(current_id) = cfg
        .active_single_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return Ok(false);
    };

    let next_id = if let Some(remapped) = id_remap.get(&current_id) {
        Some(remapped.clone())
    } else {
        let still_exists = state
            .storage
            .lock()
            .ok()
            .and_then(|db| db.get_node(&current_id).ok())
            .flatten()
            .is_some_and(|n| n.enabled);
        if still_exists {
            return Ok(false);
        }
        state
            .storage
            .lock()
            .ok()
            .and_then(|db| {
                let nodes = db.list_nodes().ok()?;
                let enabled_nodes: Vec<ProxyNode> =
                    nodes.iter().filter(|n| n.enabled).cloned().collect();
                if enabled_nodes.is_empty() {
                    return None;
                }
                let ids: Vec<String> = enabled_nodes.iter().map(|n| n.id.clone()).collect();
                let snaps = db
                    .get_probe_snapshots_batch(&ids, None)
                    .unwrap_or_default();
                pick_smart_default_node_id(&enabled_nodes, Some(&snaps))
                    .or_else(|| enabled_nodes.first().map(|n| n.id.clone()))
            })
    };

    if cfg.active_single_node_id == next_id {
        return Ok(false);
    }
    cfg.active_single_node_id = next_id;
    state
        .persist_non_preaccel_config(&cfg)
        .map_err(|e| format!("保存配置失败：{e}"))?;
    state.bump_config_generation();
    Ok(true)
}


#[tauri::command]
pub async fn rename_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    sub_id: String,
    new_name: String,
) -> Result<SubscriptionRecord, String> {
    if is_local_chain_clones_sub(&sub_id) {
        return Err("本地链式副本集由系统托管，不支持重命名".to_string());
    }
    let updated = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        db.rename_subscription(&sub_id, &new_name)
            .map_err(|e| e.to_string())?
    };
    state.log_app_event(
        "info",
        "订阅",
        &format!("已将订阅组重命名为「{}」", updated.name),
    );
    let cfg = state.snapshot_config();
    emit_subscriptions_updated(&app);
    sync_tray_and_window_side_effects(&app, &state, &cfg);
    emit_config_updated(&app, &cfg);
    Ok(updated)
}


#[tauri::command]
pub async fn update_subscription_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    sub_id: String,
    name: Option<String>,
    url_or_cmd: Option<String>,
    nodes_locked: Option<bool>,
) -> Result<SubscriptionRecord, String> {
    let trimmed_id = sub_id.trim();
    if trimmed_id.is_empty() {
        return Err("订阅 ID 不能为空".to_string());
    }
    let existing = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        db.get_subscription(trimmed_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定订阅（{trimmed_id}）"))?
    };
    validate_subscription_settings_update_allowed(
        &existing,
        url_or_cmd.as_deref(),
        nodes_locked,
    )?;

    let normalized_url: Option<String> = match url_or_cmd {
        Some(raw) => {
            let trimmed_raw = raw.trim();
            let lower_raw = trimmed_raw.to_ascii_lowercase();
            let wants_http_url = existing.kind == SubscriptionKind::Url
                || (matches!(
                    existing.kind,
                    SubscriptionKind::Migrated | SubscriptionKind::File
                ) && (lower_raw.starts_with("http://")
                    || lower_raw.starts_with("https://")
                    || lower_raw.starts_with("clash://")
                    || lower_raw.starts_with("clashmeta://")
                    || lower_raw.starts_with("mihomo://")));
            if wants_http_url {
                let unwrapped = normalize_subscription_input_url(&raw);
                let trimmed = unwrapped.trim();
                if trimmed.is_empty() {
                    return Err(
                        "订阅链接不能为空，请填写有效的 http:// 或 https:// 订阅地址".to_string(),
                    );
                }
                if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err(
                        "订阅链接不能包含空格或换行等控制字符，请检查后重试".to_string(),
                    );
                }
                let parsed = reqwest::Url::parse(trimmed).map_err(|_| {
                    "订阅链接格式不正确，请确认完整复制了 http:// 或 https:// 订阅地址"
                        .to_string()
                })?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err(format!(
                        "不支持的订阅链接协议「{}」，请使用 http:// 或 https:// 开头的订阅地址",
                        parsed.scheme()
                    ));
                }
                if parsed
                    .host_str()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err("订阅链接缺少有效域名或服务器地址，请检查后重试".to_string());
                }
                Some(trimmed.to_string())
            } else {
                if trimmed_raw.is_empty() {
                    return Err("订阅来源路径或命令不能为空".to_string());
                }
                Some(trimmed_raw.to_string())
            }
        }
        None => None,
    };

    let (updated, url_changed) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        db.update_subscription_settings(
            &existing.id,
            name.as_deref(),
            normalized_url.as_deref(),
            nodes_locked,
        )
        .map_err(|e| e.to_string())?
    };
    let kind_upgraded = existing.kind != updated.kind;

    if url_changed || kind_upgraded {
        state.clear_sub_traffic_backoff_for_sub(&updated.id);
        // When nodes are unlocked, suppress background/on-page-visit auto traffic probes for the
        // new URL until the user explicitly triggers "Update Nodes" or manual "Refresh Traffic",
        // protecting single-use / burn-after-reading URLs. When locked, clear suppression and let
        // the caller's single explicit traffic check run cleanly without double-probe contention.
        if updated.nodes_locked {
            state.clear_pending_manual_node_refresh(&updated.id);
        } else {
            state.mark_pending_manual_node_refresh(&updated.id, &updated.url_or_cmd);
        }
    } else if updated.nodes_locked {
        state.clear_pending_manual_node_refresh(&updated.id);
    }

    state.log_app_event(
        "info",
        "订阅",
        &format!(
            "已更新订阅「{}」设置（链接变更：{}，{}节点锁定：{}）",
            updated.name,
            if url_changed { "是" } else { "否" },
            if kind_upgraded { "已升级为远程订阅，" } else { "" },
            if updated.nodes_locked { "已锁定" } else { "未锁定" }
        ),
    );
    emit_subscriptions_updated(&app);
    refresh_tray(&app, &state);
    Ok(updated)
}


pub(in crate::commands) fn apply_nodes_to_existing_subscription_in_storage(
    db: &Storage,
    target_sub_id: &str,
    nodes: &[ProxyNode],
    mode: &str,
) -> Result<SubscriptionNodesUpdateResult, String> {
    let update_mode = parse_subscription_update_mode(mode)?;
    let trimmed_id = target_sub_id.trim();
    if trimmed_id.is_empty() {
        return Err("目标订阅 ID 不能为空".to_string());
    }
    let existing = db
        .get_subscription(trimmed_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("未找到目标订阅：{trimmed_id}"))?;
    ensure_subscription_nodes_unlocked(&existing)?;
    db.update_subscription_nodes_with_mode(&existing.id, nodes, update_mode)
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub async fn apply_nodes_to_existing_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    target_sub_id: String,
    nodes: Vec<ProxyNode>,
    mode: String,
) -> Result<SubscriptionNodesUpdateResult, String> {
    let outcome = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        apply_nodes_to_existing_subscription_in_storage(&db, &target_sub_id, &nodes, &mode)?
    };
    let _ = remap_active_single_node_id_if_needed(&state, &outcome.id_remap)?;
    prune_node_health_pool_from_db(&state);
    let _ = ensure_default_group_if_empty(&state);
    let _ = trigger_reload_if_running(&app, &state, false).await;
    state.log_app_event(
        "info",
        "订阅",
        &format!(
            "已按 {} 模式更新已有订阅组：保留 {} 个，新增 {} 个，替换/更新 {} 个，当前共 {} 个节点",
            mode.trim(),
            outcome.kept_count,
            outcome.added_count,
            outcome.replaced_count,
            outcome.total_count
        ),
    );
    log_legacy_chain_backfill_warnings(&state, "更新订阅节点", &outcome.backfill_warnings);
    let cfg = state.snapshot_config();
    emit_groups_updated(&app);
    emit_nodes_updated(&app);
    emit_subscriptions_updated(&app);
    emit_config_updated(&app, &cfg);
    sync_tray_and_window_side_effects(&app, &state, &cfg);
    spawn_refresh_443_entry_geo(&app, false);
    Ok(outcome)
}


#[tauri::command]
pub async fn merge_subscriptions(
    app: AppHandle,
    state: State<'_, AppState>,
    source_sub_id: String,
    target_sub_id: String,
    new_target_name: Option<String>,
    deduplicate: Option<bool>,
    convert_target_to_migrated: Option<bool>,
    traffic_policy: Option<String>,
) -> Result<MergeSubscriptionsResult, String> {
    validate_merge_subscriptions_allowed(&source_sub_id, &target_sub_id)?;
    let clean_name = new_target_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let parsed_traffic_policy =
        catcloud_core::storage::MergeTrafficPolicy::parse_opt(traffic_policy.as_deref())
            .map_err(|e| e.to_string())?;
    let outcome = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        db.merge_subscriptions_with_policy(
            &source_sub_id,
            &target_sub_id,
            clean_name.as_deref(),
            deduplicate.unwrap_or(true),
            convert_target_to_migrated.unwrap_or(false),
            parsed_traffic_policy,
        )
        .map_err(|e| e.to_string())?
    };
    {
        let mut cfg = state.clone_config();
        if catcloud_core::subscription::merge_subscription_migrated_rules(
            &mut cfg,
            &source_sub_id,
            &target_sub_id,
        ) {
            let _ = state.persist_non_preaccel_config(&cfg);
        }
    }
    let _ = remap_active_single_node_id_if_needed(&state, &outcome.id_remap)?;
    prune_node_health_pool_from_db(&state);
    let _ = trigger_reload_if_running(&app, &state, false).await;
    state.log_app_event(
        "info",
        "订阅",
        &format!(
            "已整合合并订阅组：迁入 {} 个节点，去重 {} 个，合并后目标组共 {} 个节点",
            outcome.moved_count, outcome.deduplicated_count, outcome.total_count
        ),
    );
    let cfg = state.snapshot_config();
    emit_groups_updated(&app);
    emit_nodes_updated(&app);
    emit_subscriptions_updated(&app);
    emit_config_updated(&app, &cfg);
    sync_tray_and_window_side_effects(&app, &state, &cfg);
    spawn_refresh_443_entry_geo(&app, false);
    Ok(outcome)
}


pub(in crate::commands) fn parse_controller_endpoint_and_secret(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    let (url_part, pipe_secret) = if let Some((left, right)) = trimmed.split_once("|secret=") {
        let sec = right.trim();
        (
            left.trim().to_string(),
            (!sec.is_empty()).then(|| sec.to_string()),
        )
    } else {
        (trimmed.to_string(), None)
    };

    let (clean_url, query_secret) = if let Some((base, query)) = url_part.split_once('?') {
        let mut kept_pairs = Vec::new();
        let mut found_secret = None;
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("secret") {
                    let val = v.trim();
                    if !val.is_empty() {
                        found_secret = Some(val.to_string());
                    }
                    continue;
                }
            }
            kept_pairs.push(pair);
        }
        let rebuilt = if kept_pairs.is_empty() {
            base.to_string()
        } else {
            format!("{base}?{}", kept_pairs.join("&"))
        };
        (rebuilt, found_secret)
    } else {
        (url_part, None)
    };

    let base_no_slash = clean_url.trim_end_matches('/');
    let endpoint = if let Some((path_only, query)) = base_no_slash.split_once('?') {
        let p = path_only.trim_end_matches('/');
        if p.ends_with("/proxies") {
            format!("{p}?{query}")
        } else {
            format!("{p}/proxies?{query}")
        }
    } else if base_no_slash.ends_with("/proxies") {
        base_no_slash.to_string()
    } else {
        format!("{base_no_slash}/proxies")
    };

    (endpoint, pipe_secret.or(query_secret))
}


async fn refresh_process_adapter_subscription(
    state: &AppState,
    sub: &SubscriptionRecord,
) -> Result<ParsedSubscription, String> {
    let raw = sub.url_or_cmd.trim();
    if raw.is_empty() {
        return Err("来源地址或外部脚本命令不能为空，请先填写公开控制接口地址或适配器命令".to_string());
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let (endpoint, secret) = parse_controller_endpoint_and_secret(raw);
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| {
                tracing::warn!(
                    sub_id = %sub.id,
                    error = %app_log::sanitize_log_line(&e.to_string()),
                    "初始化控制接口请求客户端失败"
                );
                "初始化控制接口请求客户端失败，请稍后重试".to_string()
            })?;
        let mut req = client.get(&endpoint);
        if let Some(ref sec) = secret {
            req = req.bearer_auth(sec);
        }
        let mut resp = req.send().await.map_err(|e| {
            tracing::warn!(
                sub_id = %sub.id,
                endpoint = %app_log::sanitize_log_line(&endpoint),
                error = %app_log::sanitize_log_line(&e.to_string()),
                "连接代理控制接口失败"
            );
            if e.is_timeout() {
                "连接控制接口超时，请确认目标代理软件正在运行".to_string()
            } else {
                "无法连接到控制接口，请确认地址端口正确且目标代理软件已启动".to_string()
            }
        })?;
        let status = resp.status();
        if status.as_u16() == 401 || status.as_u16() == 403 {
            return Err(format!(
                "控制接口需要口令认证（HTTP {}），请在地址末尾附加 |secret=你的口令 后重试",
                status.as_u16()
            ));
        }
        if !status.is_success() {
            return Err(format!(
                "控制接口返回异常状态（HTTP {}），请确认该地址为有效的代理控制接口",
                status.as_u16()
            ));
        }
        const MAX_CTRL_BYTES: usize = 16 * 1024 * 1024;
        if let Some(len) = resp.content_length() {
            if len > MAX_CTRL_BYTES as u64 {
                return Err("控制接口返回数据超过 16 MiB 上限，已安全终止读取".to_string());
            }
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            tracing::warn!(
                sub_id = %sub.id,
                error = %app_log::sanitize_log_line(&e.to_string()),
                "读取控制接口响应失败"
            );
            "读取控制接口响应失败，请确认目标代理软件运行正常后重试".to_string()
        })? {
            if body.len().saturating_add(chunk.len()) > MAX_CTRL_BYTES {
                return Err("控制接口返回数据超过 16 MiB 上限，已安全终止读取".to_string());
            }
            body.extend_from_slice(&chunk);
        }

        let (nodes, meta_only_count, total_entries, mut warnings) =
            parse_controller_proxies_json(&sub.id, &body)
                .map_err(|e| format_subscription_error_zh(&e.to_string()))?;
        if nodes.is_empty() {
            if meta_only_count > 0 {
                return Err(format!(
                    "已连通控制接口并识别到 {meta_only_count} 个节点名称，但该接口未公开服务器地址与端口（缺少 server/port），无法直接抓取可连接节点；请改用目标软件的本地 YAML 配置文件或外挂脚本适配器导入"
                ));
            }
            return Err(format!(
                "已连通控制接口，但未发现可用代理节点（共 {total_entries} 项均为内置项或分组）"
            ));
        }
        if meta_only_count > 0 {
            warnings.push(format!(
                "另有 {meta_only_count} 个节点因控制接口未公开 server/port 已跳过"
            ));
        }
        return Ok(ParsedSubscription {
            format: SubscriptionPayloadFormat::ClashYaml,
            nodes,
            userinfo: None,
            etag: None,
            warnings,
        });
    }

    let adapter_cfg = AdapterConfig::from_command_line(raw).map_err(|e| {
        tracing::warn!(
            sub_id = %sub.id,
            error = %app_log::sanitize_log_line(&e.to_string()),
            "外部适配器命令格式不正确"
        );
        "外部适配器命令格式不正确，请检查路径与引号配对".to_string()
    })?;
    let req = AdapterRequest::new(ADAPTER_REASON_MANUAL, sub.id.clone(), Vec::new());
    let nodes = invoke_external_adapter(&adapter_cfg, &req, Some(&state.adapter_cooldown))
        .await
        .map_err(|e| {
            let msg = e.to_string();
            tracing::warn!(
                sub_id = %sub.id,
                program = %app_log::sanitize_log_line(&adapter_cfg.program),
                error = %app_log::sanitize_log_line(&msg),
                "外部适配器执行失败"
            );
            if !msg.contains("cooldown") {
                state.adapter_cooldown.reset(&sub.id);
            }
            if msg.contains("cooldown") {
                "外部适配器刷新过于频繁，请稍候片刻再试".to_string()
            } else if msg.contains("failed to spawn") {
                "无法启动外部适配器程序，请确认命令路径正确且具有可执行权限".to_string()
            } else if msg.contains("timed out") {
                format!(
                    "外部适配器执行超时（超过 {} 秒），请检查脚本是否卡住",
                    adapter_cfg.timeout_sec
                )
            } else {
                "外部适配器未能返回有效节点，请确认脚本输出格式符合要求".to_string()
            }
        })?;
    Ok(ParsedSubscription {
        format: SubscriptionPayloadFormat::ClashYaml,
        nodes,
        userinfo: None,
        etag: None,
        warnings: Vec::new(),
    })
}


fn extract_local_system_proxy_url(spec: &SystemProxySpec) -> Option<String> {
    if !spec.enabled || spec.port == 0 {
        return None;
    }
    if spec
        .pac_url
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        return None;
    }
    let host_raw = spec.host.trim();
    if host_raw.is_empty() {
        return None;
    }
    if host_raw.contains("://") {
        let parsed = reqwest::Url::parse(host_raw).ok()?;
        let scheme = match parsed.scheme().to_ascii_lowercase().as_str() {
            "http" => "http",
            "https" => "https",
            "socks5" => "socks5",
            "socks5h" => "socks5h",
            _ => return None,
        };
        let port = parsed.port().unwrap_or(spec.port);
        if port == 0 {
            return None;
        }
        let host = parsed.host_str()?.trim();
        if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" {
            return Some(format!("{scheme}://127.0.0.1:{port}"));
        }
        if host == "::1" || host == "[::1]" {
            return Some(format!("{scheme}://[::1]:{port}"));
        }
        return None;
    }
    let bare = host_raw.trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" {
        Some(format!("http://127.0.0.1:{}", spec.port))
    } else if bare == "::1" {
        Some(format!("http://[::1]:{}", spec.port))
    } else {
        None
    }
}


/// Build deduplicated proxy fallback candidates for subscription fetching:
/// 1. Direct (`None`) first so domestic-accessible feeds refresh at full speed without detour.
/// 2. CatCloud main core local mixed port (`http://127.0.0.1:<mixed_port>`) when running.
/// 3. Active OS local loopback system proxy (`127.0.0.1` / `localhost` / `[::1]`) when distinct.
pub(in crate::commands) fn build_subscription_proxy_candidates_from(
    catcloud_mixed_port: Option<u16>,
    sys_proxy: Option<&SystemProxySpec>,
) -> Vec<Option<String>> {
    let mut out: Vec<Option<String>> = Vec::with_capacity(3);
    let mut seen: HashSet<String> = HashSet::new();

    // Always try direct first.
    out.push(None);

    let mut push_unique = |url: String| {
        let key = url.trim().trim_end_matches('/').to_ascii_lowercase();
        if !key.is_empty() && seen.insert(key) {
            out.push(Some(url));
        }
    };

    if let Some(port) = catcloud_mixed_port.filter(|&p| p > 0) {
        push_unique(format!("http://127.0.0.1:{port}"));
    }

    if let Some(spec) = sys_proxy {
        if let Some(local_proxy) = extract_local_system_proxy_url(spec) {
            push_unique(local_proxy);
        }
    }

    out
}


fn contains_cjk_char(text: &str) -> bool {
    text.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
}


const SAFE_SUBSCRIPTION_ZH_ASCII_TOKENS: &[&str] = &[
    "http",
    "https",
    "tls",
    "utf-8",
    "utf8",
    "yaml",
    "json",
    "mib",
    "kb",
    "mb",
    "gb",
    "base64",
    "uri",
    "url",
    "proxies",
    "outbounds",
    "sing-box",
    "clash",
    "mihomo",
    "server",
    "port",
    "secret",
    "4xx",
    "5xx",
];


fn has_embedded_http_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for pat in ["http://", "https://"] {
        let mut rest = lower.as_str();
        while let Some(pos) = rest.find(pat) {
            let after = &rest[pos + pat.len()..];
            if after
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'[')
            {
                return true;
            }
            rest = after;
        }
    }
    false
}


/// Detect whether an error string still contains raw English exception tails (e.g. `（invalid ...）`,
/// `expected ...`, `dns error`, `connection refused`, `timed out`, `status 4xx/5xx`, OS errors, or
/// embedded URLs) so they are never leaked into user-facing prompts or SQLite `last_error`.
pub(in crate::commands) fn contains_english_error_residue(text: &str) -> bool {
    if has_embedded_http_url(text) {
        return true;
    }
    for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
        let trimmed = token.trim_matches('-');
        let alpha_count = trimmed.bytes().filter(u8::is_ascii_alphabetic).count();
        if alpha_count < 2 {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !SAFE_SUBSCRIPTION_ZH_ASCII_TOKENS.contains(&lower.as_str()) {
            return true;
        }
    }
    false
}


fn contains_http_status_code(text: &str, code: &str) -> bool {
    let bytes = text.as_bytes();
    let code_len = code.len();
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find(code) {
        let idx = offset + rel;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_digit();
        let next_idx = idx + code_len;
        let next_ok = next_idx == bytes.len() || !bytes[next_idx].is_ascii_digit();
        if prev_ok && next_ok {
            return true;
        }
        offset = idx + 1;
    }
    false
}


/// Ensure subscription fetch/parse error strings persisted to SQLite and surfaced to users are
/// strictly clean, actionable plain Chinese. Any raw English error or mixed-language exception tail
/// is logged (sanitized) via `tracing::warn!` and mapped to a pure-Chinese category message.
pub(in crate::commands) fn format_subscription_error_zh(raw: &str) -> String {
    let cleaned = raw.replace(['\r', '\n'], " ").trim().to_string();
    if cleaned.is_empty() {
        return "拉取或解析订阅失败，请检查订阅链接是否有效".to_string();
    }
    if contains_cjk_char(&cleaned) && !contains_english_error_residue(&cleaned) {
        return cleaned;
    }

    tracing::warn!(
        raw_error = %app_log::sanitize_log_line(&cleaned),
        "订阅错误包含原始英文或未归类异常详情，已转为纯中文提示"
    );

    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") || cleaned.contains("超时") {
        "拉取订阅超时：直连与本机代理均未在规定时间内响应，请检查网络连接或开启代理后重试"
            .to_string()
    } else if lower.contains("dns")
        || lower.contains("failed to lookup")
        || lower.contains("no such host")
        || lower.contains("name or service not known")
        || cleaned.contains("域名无法解析")
    {
        "订阅域名解析失败：无法解析该订阅地址，请检查网络或开启代理后重试".to_string()
    } else if lower.contains("connection refused")
        || lower.contains("actively refused")
        || cleaned.contains("拒绝连接")
    {
        "连接订阅服务器或本地代理被拒绝，请确认订阅链接可用且本地代理正常运行".to_string()
    } else if lower.contains("connection reset")
        || lower.contains("forcibly closed")
        || lower.contains("unexpected eof")
        || lower.contains("broken pipe")
        || cleaned.contains("被对方重置")
        || cleaned.contains("意外中断")
    {
        "拉取订阅时连接被远端中断，可能需要通过代理访问该订阅链接".to_string()
    } else if lower.contains("certificate")
        || lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("handshake")
        || lower.contains("rustls")
        || lower.contains("openssl")
    {
        "拉取订阅时安全连接（TLS）握手失败，请检查系统时间或网络环境后重试".to_string()
    } else if lower.contains("too many redirects")
        || lower.contains("redirect")
        || cleaned.contains("重定向")
    {
        "订阅链接重定向次数过多，可能存在循环跳转，请检查订阅地址".to_string()
    } else if lower.contains("relative url")
        || lower.contains("empty host")
        || lower.contains("invalid url")
        || lower.contains("invalid port")
        || lower.contains("invalid domain")
        || lower.contains("invalid ipv")
        || lower.contains("invalid proxy")
        || cleaned.contains("链接格式不正确")
        || cleaned.contains("代理地址")
    {
        "订阅链接或代理地址格式不正确，请确认完整复制了 http:// 或 https:// 订阅地址".to_string()
    } else if contains_http_status_code(&lower, "401") || lower.contains("unauthorized") {
        "订阅认证失败（HTTP 401），链接里的访问令牌可能已失效或被重置".to_string()
    } else if contains_http_status_code(&lower, "403") || lower.contains("forbidden") {
        "订阅服务器拒绝访问（HTTP 403），可能被防火墙拦截、需要通过代理拉取或链接已失效"
            .to_string()
    } else if contains_http_status_code(&lower, "404") || lower.contains("not found") {
        "订阅地址不存在（HTTP 404），请确认复制了完整的订阅链接".to_string()
    } else if contains_http_status_code(&lower, "410") {
        "该订阅链接已被服务商下线（HTTP 410），请重新获取最新订阅地址".to_string()
    } else if contains_http_status_code(&lower, "429") || lower.contains("too many requests") {
        "订阅请求过于频繁（HTTP 429），请稍候片刻再试".to_string()
    } else if contains_http_status_code(&lower, "500")
        || contains_http_status_code(&lower, "502")
        || contains_http_status_code(&lower, "503")
        || contains_http_status_code(&lower, "504")
        || lower.contains("status 5")
        || lower.contains("5xx")
    {
        "订阅服务器暂时异常（HTTP 5xx），请稍后再试".to_string()
    } else if contains_http_status_code(&lower, "400")
        || lower.contains("status 4")
        || lower.contains("4xx")
    {
        "订阅服务器拒绝了本次请求（HTTP 4xx），请确认订阅链接有效且未失效".to_string()
    } else if lower.contains("no such file")
        || lower.contains("cannot find the file")
        || lower.contains("os error 2")
    {
        "未找到本地订阅文件，请确认文件未被移动或删除".to_string()
    } else if lower.contains("permission denied")
        || lower.contains("access is denied")
        || lower.contains("os error 5")
        || lower.contains("os error 13")
    {
        "无权限读取订阅来源，请检查文件或程序访问权限".to_string()
    } else if lower.contains("cooldown") {
        "订阅刷新过于频繁，请稍候片刻再试".to_string()
    } else if cleaned.contains("proxies 为空")
        || cleaned.contains("未找到任何可用节点")
        || cleaned.contains("未找到任何可用的代理节点")
        || cleaned.contains("未解析到任何有效节点")
        || cleaned.contains("缺少 proxies")
    {
        "订阅链接可访问，但返回的节点列表为空（请确认套餐未到期，或该订阅仅返回兼容客户端格式）"
            .to_string()
    } else if lower.contains("expected ")
        || lower.contains("invalid ")
        || lower.contains("missing field")
        || lower.contains("unknown variant")
        || lower.contains("yaml")
        || lower.contains("json")
        || lower.contains("base64")
        || lower.contains("utf-8")
        || lower.contains("decode")
        || lower.contains("parse")
        || cleaned.contains("解析")
    {
        "订阅内容格式无法解析，请确认该链接返回的是有效的节点订阅配置".to_string()
    } else if lower.contains("error sending request") || lower.contains("connect") {
        "无法连接到订阅服务器，请检查网络连接或开启代理后重试".to_string()
    } else {
        "拉取或解析订阅失败，请检查订阅链接是否有效或稍后重试".to_string()
    }
}


async fn build_live_subscription_proxy_candidates(state: &AppState) -> Vec<Option<String>> {
    let live_rt = state.adapter.status().await;
    let catcloud_mixed_port = if live_rt.running && live_rt.mixed_port > 0 {
        Some(live_rt.mixed_port)
    } else {
        None
    };
    let sys_proxy = tokio::task::spawn_blocking(|| {
        default_platform().read_system_proxy().ok()
    })
    .await
    .ok()
    .flatten();
    build_subscription_proxy_candidates_from(catcloud_mixed_port, sys_proxy.as_ref())
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshAllResult {
    pub refreshed: usize,
    pub total_nodes: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub traffic_only_locked: usize,
    #[serde(default)]
    pub broken_chain_count: usize,
    #[serde(default)]
    pub broken_chain_node_names: Vec<String>,
    pub errors: Vec<String>,
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshSubTrafficResult {
    pub sub_id: String,
    pub updated: bool,
    pub traffic_used_bytes: u64,
    pub traffic_total_bytes: u64,
    pub expires_at: Option<String>,
    pub traffic_updated_at: Option<String>,
    pub traffic_error: Option<String>,
    pub used_proxy: Option<String>,
    pub used_get_fallback: bool,
    pub skipped_reason: Option<String>,
}


impl RefreshSubTrafficResult {
    fn skipped_from_sub(sub: &SubscriptionRecord, reason: &str) -> Self {
        Self {
            sub_id: sub.id.clone(),
            updated: false,
            traffic_used_bytes: sub.traffic_used_bytes,
            traffic_total_bytes: sub.traffic_total_bytes,
            expires_at: sub.expires_at.clone(),
            traffic_updated_at: sub.traffic_updated_at.clone(),
            traffic_error: sub.traffic_error.clone(),
            used_proxy: None,
            used_get_fallback: false,
            skipped_reason: Some(reason.to_string()),
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshAllSubTrafficResult {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped: usize,
    pub skipped_cooldown: bool,
    pub results: Vec<RefreshSubTrafficResult>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficApplyKind {
    Updated,
    Skipped,
    Failed,
}


fn strip_local_proxy_urls_for_traffic_msg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    const PREFIX: &str = "经代理 ";
    while let Some(pos) = rest.find(PREFIX) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + PREFIX.len()..];
        let lower_after = after.to_ascii_lowercase();
        if lower_after.starts_with("http://")
            || lower_after.starts_with("https://")
            || lower_after.starts_with("socks5://")
            || lower_after.starts_with("socks5h://")
        {
            out.push_str("经本地代理");
            let end = after
                .find(['：', '；', '）', ')', ' ', '\t', '\r', '\n'])
                .unwrap_or(after.len());
            rest = &after[end..];
        } else {
            out.push_str(PREFIX);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}


pub(in crate::commands) fn format_traffic_fetch_error_zh(err: &TrafficFetchError) -> String {
    match err {
        TrafficFetchError::NoUserInfo { .. } => {
            "该订阅未提供流量与到期信息（无流量统计响应头）".to_string()
        }
        TrafficFetchError::InvalidInput { message } => format_subscription_error_zh(message),
        TrafficFetchError::PermanentAuthOrGone { status, message } => {
            let cleaned = message.replace(['\r', '\n'], " ").trim().to_string();
            if contains_cjk_char(&cleaned) && !contains_english_error_residue(&cleaned) {
                return cleaned;
            }
            match *status {
                401 => "订阅认证失败（HTTP 401），链接里的访问令牌可能已失效或被重置".to_string(),
                404 => "订阅链接不存在或已失效（HTTP 404），请重新获取最新订阅地址".to_string(),
                410 => "该订阅链接已被服务商下线（HTTP 410），请重新获取最新订阅地址".to_string(),
                _ => format_subscription_error_zh(message),
            }
        }
        TrafficFetchError::Transient { message, .. } => {
            let cleaned = strip_local_proxy_urls_for_traffic_msg(
                &message.replace(['\r', '\n'], " "),
            )
            .trim()
            .to_string();
            if !cleaned.is_empty()
                && contains_cjk_char(&cleaned)
                && !contains_english_error_residue(&cleaned)
            {
                return cleaned;
            }
            format_subscription_error_zh(&cleaned)
        }
    }
}


fn is_subscription_traffic_fresh(
    sub: &SubscriptionRecord,
    min_age_sec: u64,
    now: chrono::DateTime<Utc>,
) -> bool {
    if min_age_sec == 0 {
        return false;
    }
    let Some(raw_ts) = sub
        .traffic_updated_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(raw_ts) else {
        return false;
    };
    let elapsed = now.signed_duration_since(parsed.with_timezone(&Utc));
    let min_age_i64 = min_age_sec.min(i64::MAX as u64) as i64;
    elapsed < chrono::Duration::seconds(min_age_i64)
}


fn apply_subscription_traffic_fetch_outcome(
    state: &AppState,
    sub: &SubscriptionRecord,
    outcome: Result<FetchedSubscriptionTraffic, TrafficFetchError>,
    manual: bool,
) -> (RefreshSubTrafficResult, TrafficApplyKind, bool) {
    let normalized_outcome = match outcome {
        Ok(fetched) if fetched.userinfo.is_some() => Ok(fetched),
        Ok(fetched) => Err(TrafficFetchError::NoUserInfo {
            message: "该订阅未提供流量与到期信息".to_string(),
            used_proxy: fetched.used_proxy,
        }),
        Err(err) => Err(err),
    };

    match normalized_outcome {
        Ok(fetched) => {
            let userinfo = fetched
                .userinfo
                .expect("checked Some(userinfo) immediately above");
            let now = Utc::now().to_rfc3339();
            let used = userinfo.used_bytes();
            let total_opt = (userinfo.total_bytes > 0).then_some(userinfo.total_bytes);
            let expires_opt = userinfo
                .has_expire_field
                .then_some(userinfo.expires_at.as_deref());

            let db_res: Result<(bool, Option<SubscriptionRecord>), String> = match state.storage.lock() {
                Ok(db) => match db.update_subscription_traffic_only(
                    &sub.id,
                    Some(&sub.url_or_cmd),
                    Some(used),
                    total_opt,
                    expires_opt,
                    Some(now.as_str()),
                    None,
                ) {
                    Ok(true) => {
                        let persisted = db.get_subscription(&sub.id).ok().flatten();
                        Ok((true, persisted))
                    }
                    Ok(false) => Ok((false, None)),
                    Err(e) => Err(e.to_string()),
                },
                Err(e) => Err(e.to_string()),
            };

            match db_res {
                Ok((true, persisted)) => {
                    state.clear_sub_traffic_backoff_for_sub(&sub.id);
                    // Only evaluate unavailable -> available or available -> unavailable
                    // transitions when the persisted row was actually read back; never mistake a
                    // transient read-back `None` for quota recovery.
                    if let Some(ref persisted_sub) = persisted {
                        let now_utc = Utc::now();
                        let prev_unavail = sub.unavailable_reason_at(now_utc);
                        let next_unavail = persisted_sub.unavailable_reason_at(now_utc);
                        if prev_unavail != next_unavail {
                            match next_unavail {
                                Some(SubscriptionUnavailableReason::Exhausted) => {
                                    state.log_app_event(
                                        "warn",
                                        "订阅守护",
                                        &format!(
                                            "检测到订阅「{}」流量已耗尽，已通知守护引擎优先避开该订阅节点并平滑切换健康备线（保留原订阅与多选组成员）",
                                            sub.name
                                        ),
                                    );
                                    state.request_watchdog_subscription_reconcile();
                                }
                                Some(SubscriptionUnavailableReason::Expired) => {
                                    state.log_app_event(
                                        "warn",
                                        "订阅守护",
                                        &format!(
                                            "检测到订阅「{}」已到期，已通知守护引擎优先避开该订阅节点并平滑切换健康备线（保留原订阅与多选组成员）",
                                            sub.name
                                        ),
                                    );
                                    state.request_watchdog_subscription_reconcile();
                                }
                                None if prev_unavail.is_some() => {
                                    state.log_app_event(
                                        "info",
                                        "订阅守护",
                                        &format!(
                                            "订阅「{}」流量/有效期已恢复正常，其节点已自动重新纳入健康选池",
                                            sub.name
                                        ),
                                    );
                                    state.request_watchdog_subscription_reconcile();
                                }
                                None => {}
                            }
                        }
                    } else {
                        tracing::debug!(
                            sub_id = %sub.id,
                            "subscription traffic persisted but readback returned None; deferring transition reconcile"
                        );
                    }
                    let res = RefreshSubTrafficResult {
                        sub_id: sub.id.clone(),
                        updated: true,
                        traffic_used_bytes: persisted
                            .as_ref()
                            .map(|s| s.traffic_used_bytes)
                            .unwrap_or(used),
                        traffic_total_bytes: persisted
                            .as_ref()
                            .map(|s| s.traffic_total_bytes)
                            .unwrap_or_else(|| total_opt.unwrap_or(sub.traffic_total_bytes)),
                        expires_at: persisted
                            .as_ref()
                            .map(|s| s.expires_at.clone())
                            .unwrap_or_else(|| {
                                if userinfo.has_expire_field {
                                    userinfo.expires_at.clone()
                                } else {
                                    sub.expires_at.clone()
                                }
                            }),
                        traffic_updated_at: persisted
                            .as_ref()
                            .and_then(|s| s.traffic_updated_at.clone())
                            .or(Some(now)),
                        traffic_error: None,
                        used_proxy: fetched.used_proxy,
                        used_get_fallback: fetched.used_get_fallback,
                        skipped_reason: None,
                    };
                    (res, TrafficApplyKind::Updated, true)
                }
                Ok((false, _)) => (
                    RefreshSubTrafficResult::skipped_from_sub(sub, "url_changed_or_deleted"),
                    TrafficApplyKind::Skipped,
                    false,
                ),
                Err(err) => {
                    tracing::warn!(
                        sub_id = %sub.id,
                        error = %app_log::sanitize_log_line(&err),
                        "保存订阅流量同步结果失败"
                    );
                    let res = RefreshSubTrafficResult {
                        sub_id: sub.id.clone(),
                        updated: false,
                        traffic_used_bytes: sub.traffic_used_bytes,
                        traffic_total_bytes: sub.traffic_total_bytes,
                        expires_at: sub.expires_at.clone(),
                        traffic_updated_at: sub.traffic_updated_at.clone(),
                        traffic_error: Some("保存流量统计失败，请稍后重试".to_string()),
                        used_proxy: fetched.used_proxy,
                        used_get_fallback: fetched.used_get_fallback,
                        skipped_reason: None,
                    };
                    (res, TrafficApplyKind::Failed, false)
                }
            }
        }
        Err(err) => {
            if err.should_long_backoff() {
                let direct_only_no_userinfo = matches!(
                    &err,
                    TrafficFetchError::NoUserInfo {
                        used_proxy: None,
                        ..
                    }
                ) && !state.snapshot_runtime().running;
                state.record_sub_traffic_backoff(
                    &sub.id,
                    &sub.url_or_cmd,
                    if direct_only_no_userinfo {
                        SUB_TRAFFIC_SHORT_BACKOFF
                    } else {
                        SUB_TRAFFIC_LONG_BACKOFF
                    },
                    direct_only_no_userinfo,
                );
            } else if err.is_direct_only_transient() {
                state.record_sub_traffic_backoff(
                    &sub.id,
                    &sub.url_or_cmd,
                    SUB_TRAFFIC_SHORT_BACKOFF,
                    true,
                );
            } else {
                state.record_sub_traffic_backoff(
                    &sub.id,
                    &sub.url_or_cmd,
                    SUB_TRAFFIC_SHORT_BACKOFF,
                    false,
                );
            }

            let err_zh = app_log::sanitize_log_line(&format_traffic_fetch_error_zh(&err));
            match &err {
                TrafficFetchError::NoUserInfo { used_proxy, .. } => {
                    // Do not overwrite existing traffic data or paint normal headerless feeds with
                    // persistent error banners; return `traffic_error: None` + `skipped_reason`
                    // so desktop UI shows a gentle info notice instead of a failure warning.
                    let res = RefreshSubTrafficResult {
                        sub_id: sub.id.clone(),
                        updated: false,
                        traffic_used_bytes: sub.traffic_used_bytes,
                        traffic_total_bytes: sub.traffic_total_bytes,
                        expires_at: sub.expires_at.clone(),
                        traffic_updated_at: sub.traffic_updated_at.clone(),
                        traffic_error: None,
                        used_proxy: used_proxy.clone(),
                        used_get_fallback: false,
                        skipped_reason: Some("no_userinfo".to_string()),
                    };
                    (res, TrafficApplyKind::Skipped, false)
                }
                TrafficFetchError::PermanentAuthOrGone { .. } => {
                    let changed = state
                        .storage
                        .lock()
                        .ok()
                        .and_then(|db| {
                            db.update_subscription_traffic_only(
                                &sub.id,
                                Some(&sub.url_or_cmd),
                                None,
                                None,
                                None,
                                None,
                                Some(err_zh.as_str()),
                            )
                            .ok()
                        })
                        .unwrap_or(false);
                    if !changed {
                        return (
                            RefreshSubTrafficResult::skipped_from_sub(
                                sub,
                                "url_changed_or_deleted",
                            ),
                            TrafficApplyKind::Skipped,
                            false,
                        );
                    }
                    let res = RefreshSubTrafficResult {
                        sub_id: sub.id.clone(),
                        updated: false,
                        traffic_used_bytes: sub.traffic_used_bytes,
                        traffic_total_bytes: sub.traffic_total_bytes,
                        expires_at: sub.expires_at.clone(),
                        traffic_updated_at: sub.traffic_updated_at.clone(),
                        traffic_error: Some(err_zh),
                        used_proxy: None,
                        used_get_fallback: false,
                        skipped_reason: None,
                    };
                    (res, TrafficApplyKind::Failed, true)
                }
                TrafficFetchError::Transient { .. } | TrafficFetchError::InvalidInput { .. } => {
                    let mut db_mutated = false;
                    if manual {
                        let changed = state
                            .storage
                            .lock()
                            .ok()
                            .and_then(|db| {
                                db.update_subscription_traffic_only(
                                    &sub.id,
                                    Some(&sub.url_or_cmd),
                                    None,
                                    None,
                                    None,
                                    None,
                                    Some(err_zh.as_str()),
                                )
                                .ok()
                            })
                            .unwrap_or(false);
                        if !changed {
                            return (
                                RefreshSubTrafficResult::skipped_from_sub(
                                    sub,
                                    "url_changed_or_deleted",
                                ),
                                TrafficApplyKind::Skipped,
                                false,
                            );
                        }
                        db_mutated = true;
                    }
                    let res = RefreshSubTrafficResult {
                        sub_id: sub.id.clone(),
                        updated: false,
                        traffic_used_bytes: sub.traffic_used_bytes,
                        traffic_total_bytes: sub.traffic_total_bytes,
                        expires_at: sub.expires_at.clone(),
                        traffic_updated_at: sub.traffic_updated_at.clone(),
                        traffic_error: Some(err_zh),
                        used_proxy: None,
                        used_get_fallback: false,
                        skipped_reason: None,
                    };
                    (res, TrafficApplyKind::Failed, db_mutated)
                }
            }
        }
    }
}


/// Process a single event-driven expedited subscription traffic metadata check on the dedicated
/// concurrency-1 background worker:
/// - Enforces 30s cold-start silence, `auto_refresh_traffic`, per-`sub_id` monotonic 90s cooldown
///   (bounded map without evicting active keys), `refreshing_sub_ids` + `refreshing_traffic_sub_ids`
///   RAII guards, pending manual refresh check, and existing 5m/12h/Retry-After backoff;
/// - Releases all mutex locks BEFORE executing a single conservative `HEAD` request over one
///   authorized route (zero GET fallback, zero multi-route retries);
/// - Re-verifies enabled & URL identity before applying via `apply_subscription_traffic_fetch_outcome`,
///   which triggers `request_watchdog_subscription_reconcile()` (Step 0) strictly on a confirmed
///   available -> exhausted/expired transition.
pub async fn process_expedited_sub_traffic_hint(
    app: &AppHandle,
    state: &AppState,
    sub_id: &str,
    last_attempt: &mut HashMap<String, Instant>,
) {
    const EXPEDITED_COLD_START_SILENCE: Duration = Duration::from_secs(30);
    const EXPEDITED_PER_SUB_COOLDOWN: Duration = Duration::from_secs(90);
    const EXPEDITED_TRACKED_SUBS_CAP: usize = 256;

    let sid = sub_id.trim();
    if sid.is_empty()
        || is_local_chain_clones_sub(sid)
        || state.shutting_down.load(Ordering::SeqCst)
        || state.app_started_at.elapsed() < EXPEDITED_COLD_START_SILENCE
    {
        return;
    }

    let mut sub_cfg = state.snapshot_config().subscription.clone();
    sub_cfg.normalize();
    if !sub_cfg.auto_refresh_traffic {
        return;
    }

    let now = Instant::now();
    last_attempt.retain(|_, ts| now.saturating_duration_since(*ts) < EXPEDITED_PER_SUB_COOLDOWN);
    if last_attempt.contains_key(sid) {
        return;
    }
    if last_attempt.len() >= EXPEDITED_TRACKED_SUBS_CAP {
        return;
    }

    let Some(_refresh_guard) = SubRefreshGuard::try_acquire(&state.refreshing_sub_ids, sid.to_string())
    else {
        return;
    };
    let Some(_traffic_guard) =
        SubRefreshGuard::try_acquire(&state.refreshing_traffic_sub_ids, sid.to_string())
    else {
        return;
    };

    let sub = {
        let Ok(db) = state.storage.lock() else {
            return;
        };
        let Ok(Some(found)) = db.get_subscription(sid) else {
            return;
        };
        found
    };

    let now_utc = Utc::now();
    let has_quota_or_expiry = sub.traffic_total_bytes > 0
        || sub
            .expires_at
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
    if !sub.enabled
        || sub.kind != SubscriptionKind::Url
        || !is_valid_http_subscription_url(&sub.url_or_cmd)
        || !has_quota_or_expiry
        || sub.unavailable_reason_at(now_utc).is_some()
    {
        return;
    }

    if let Some(ref updated_raw) = sub.traffic_updated_at
        && let Ok(parsed_dt) = chrono::DateTime::parse_from_rfc3339(updated_raw.trim())
    {
        let age_secs = now_utc
            .signed_duration_since(parsed_dt.with_timezone(&Utc))
            .num_seconds();
        if (0..90).contains(&age_secs) {
            return;
        }
    }

    if state.shutting_down.load(Ordering::SeqCst)
        || state.is_pending_manual_node_refresh(&sub.id, &sub.url_or_cmd)
        || state.is_sub_traffic_backed_off(&sub.id, &sub.url_or_cmd)
    {
        return;
    }

    let mut sub_cfg_recheck = state.snapshot_config().subscription.clone();
    sub_cfg_recheck.normalize();
    if !sub_cfg_recheck.auto_refresh_traffic {
        return;
    }

    // Record monotonic dispatch time BEFORE network I/O so failed/rate-limited attempts still
    // consume the 90s per-subscription cooldown.
    last_attempt.insert(sid.to_string(), Instant::now());

    // Pick at most ONE authorized route with a tight 4s timeout (never blocking UI node updates):
    // when the live core's active outbound belongs to THIS same `sub_id`, skip the self-looping
    // `127.0.0.1:<mixed_port>` proxy so we never hang against the dead subscription or poison it
    // with a 5-minute non-direct backoff before failover completes.
    const EXPEDITED_HEAD_TIMEOUT: Duration = Duration::from_secs(4);
    let active_core_uses_this_sub = {
        let cfg = state.snapshot_config();
        state
            .storage
            .lock()
            .ok()
            .and_then(|db| {
                let nodes = db.list_node_summaries().ok()?;
                if cfg.route_mode == catcloud_core::models::RouteTargetMode::Single {
                    let active = cfg
                        .active_single_node_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled))
                        .or_else(|| nodes.iter().find(|n| n.enabled))?;
                    Some(active.sub_id.as_str() == sid)
                } else {
                    let groups = db.list_multi_groups().ok()?;
                    let primary = cfg
                        .active_group_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|gid| groups.iter().find(|g| g.id == gid))
                        .or_else(|| groups.first())?;
                    let active = crate::commands::resolve_valid_group_active_node_summary(
                        primary, &nodes,
                    )?;
                    Some(active.sub_id.as_str() == sid)
                }
            })
            .unwrap_or(false)
    };
    let live_mixed_port = state.adapter.runtime_status().await.mixed_port;
    let self_mixed_prefix = format!("http://127.0.0.1:{live_mixed_port}");
    let candidates = build_live_subscription_proxy_candidates(state).await;
    let chosen_proxy = candidates
        .iter()
        .filter_map(|c| c.as_deref())
        .find(|p| !(active_core_uses_this_sub && *p == self_mixed_prefix));

    let (outcome, retry_after_secs) =
        catcloud_core::subscription::fetch_subscription_traffic_single_head_conservative(
            &sub.url_or_cmd,
            EXPEDITED_HEAD_TIMEOUT,
            chosen_proxy,
            &FetchOptions::default(),
        )
        .await;

    if state.shutting_down.load(Ordering::SeqCst) {
        return;
    }

    // Re-verify subscription still exists, remains enabled, and kept the same URL before writing.
    let still_matching = state
        .storage
        .lock()
        .ok()
        .and_then(|db| db.get_subscription(&sub.id).ok().flatten())
        .is_some_and(|latest| {
            latest.enabled
                && latest.kind == SubscriptionKind::Url
                && latest.url_or_cmd == sub.url_or_cmd
        });
    if !still_matching {
        return;
    }

    if let Some(secs) = retry_after_secs {
        let dur = Duration::from_secs(secs.max(90));
        state.record_sub_traffic_backoff(&sub.id, &sub.url_or_cmd, dur, false);
    }

    let (_res, _kind, db_mutated) =
        apply_subscription_traffic_fetch_outcome(state, &sub, outcome, false);
    if db_mutated && !state.shutting_down.load(Ordering::SeqCst) {
        emit_subscriptions_updated(app);
        refresh_tray(app, state);
    }
}

/// Probe traffic/expiry headers for a single URL subscription while the caller already holds both
/// `refreshing_sub_ids` and `refreshing_traffic_sub_ids` guards for `sub.id`.
async fn refresh_single_subscription_traffic_locked(
    state: &AppState,
    sub: &SubscriptionRecord,
    shared_proxy_candidates: Option<&[Option<String>]>,
    manual: bool,
) -> (RefreshSubTrafficResult, TrafficApplyKind, bool) {
    if manual {
        state.clear_sub_traffic_backoff_for_sub(&sub.id);
        state.clear_pending_manual_node_refresh(&sub.id);
    }
    let owned_candidates = match shared_proxy_candidates {
        Some(_) => None,
        None => Some(build_live_subscription_proxy_candidates(state).await),
    };
    let proxy_candidates: &[Option<String>] = match shared_proxy_candidates {
        Some(candidates) => candidates,
        None => owned_candidates.as_deref().unwrap_or(&[]),
    };
    let outcome = fetch_subscription_traffic_only_with_fallback(
        &sub.url_or_cmd,
        SUB_TRAFFIC_REFRESH_TIMEOUT,
        proxy_candidates,
        &FetchOptions::default(),
    )
    .await;
    apply_subscription_traffic_fetch_outcome(state, sub, outcome, manual)
}


#[tauri::command]
pub async fn refresh_subscription_traffic(
    app: AppHandle,
    state: State<'_, AppState>,
    sub_id: String,
) -> Result<RefreshSubTrafficResult, String> {
    let trimmed_id = sub_id.trim().to_string();
    if trimmed_id.is_empty() {
        return Err("订阅 ID 不能为空".to_string());
    }
    if is_local_chain_clones_sub(&trimmed_id) {
        return Err(LOCAL_CHAIN_CLONES_SUB_PROTECTED_TRAFFIC_ERROR.to_string());
    }
    let Some(_refresh_guard) =
        SubRefreshGuard::try_acquire(&state.refreshing_sub_ids, trimmed_id.clone())
    else {
        return Err("该订阅正在刷新节点中，请稍候完成后再同步流量".to_string());
    };
    let Some(_traffic_guard) =
        SubRefreshGuard::try_acquire(&state.refreshing_traffic_sub_ids, trimmed_id.clone())
    else {
        return Err("该订阅正在同步流量中，请稍候完成后再试".to_string());
    };

    let (sub, promoted) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let mut found = db
            .get_subscription(&trimmed_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定订阅（{trimmed_id}）"))?;
        let mut promoted = false;
        if found.kind == SubscriptionKind::Migrated
            && is_valid_http_subscription_url(&found.url_or_cmd)
            && let Ok(Some(upgraded)) = db.promote_migrated_subscription_to_url_if_http(&found.id)
        {
            found = upgraded;
            promoted = true;
        }
        (found, promoted)
    };
    if sub.kind != SubscriptionKind::Url {
        return Err("仅支持对网络链接订阅同步流量与到期信息".to_string());
    }

    let (result, kind, db_mutated) =
        refresh_single_subscription_traffic_locked(&state, &sub, None, true).await;

    match kind {
        TrafficApplyKind::Updated => {
            state.log_app_event(
                "info",
                "订阅",
                &format!("已同步订阅「{}」的流量与到期信息（不断流）", sub.name),
            );
        }
        TrafficApplyKind::Skipped => {
            if let Some(ref msg) = result.traffic_error {
                state.log_app_event(
                    "info",
                    "订阅",
                    &format!("订阅「{}」流量同步已跳过：{msg}", sub.name),
                );
            }
        }
        TrafficApplyKind::Failed => {
            let detail = result
                .traffic_error
                .as_deref()
                .unwrap_or("网络异常，请稍后重试");
            state.log_app_event(
                "warning",
                "订阅",
                &format!("同步订阅「{}」流量失败：{detail}", sub.name),
            );
        }
    }

    if db_mutated || promoted {
        emit_subscriptions_updated(&app);
        refresh_tray(&app, &state);
    }

    Ok(result)
}


/// Unified batch traffic-only sync entry point shared by IPC (`refresh_all_subscription_traffic`),
/// the background auto-refresh loop, and the system tray action.
///
/// Strictly NEVER touches proxy nodes, NEVER broadcasts `EVENT_NODES_UPDATED`, and NEVER reloads
/// the Mihomo core.
pub async fn refresh_all_subscription_traffic_internal(
    app: &AppHandle,
    state: &AppState,
    only_with_quota: bool,
    force: bool,
    min_age_sec: Option<u64>,
    log_summary: bool,
) -> Result<RefreshAllSubTrafficResult, String> {
    if state.shutting_down.load(Ordering::SeqCst) {
        return Ok(RefreshAllSubTrafficResult {
            total: 0,
            succeeded: 0,
            failed: 0,
            skipped: 0,
            skipped_cooldown: true,
            results: Vec::new(),
        });
    }

    if !force {
        if state.app_started_at.elapsed() < SUB_TRAFFIC_COLD_START_SILENCE {
            return Ok(RefreshAllSubTrafficResult {
                total: 0,
                succeeded: 0,
                failed: 0,
                skipped: 0,
                skipped_cooldown: true,
                results: Vec::new(),
            });
        }
        let cfg = state.snapshot_config();
        if !cfg.subscription.auto_refresh_traffic {
            return Ok(RefreshAllSubTrafficResult {
                total: 0,
                succeeded: 0,
                failed: 0,
                skipped: 0,
                skipped_cooldown: true,
                results: Vec::new(),
            });
        }
    }

    let (subs, mut any_db_mutated) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let mut list = db.list_subscriptions().map_err(|e| e.to_string())?;
        let mut promoted_any = false;
        for s in &mut list {
            if s.enabled
                && !is_local_chain_clones_sub(&s.id)
                && s.kind == SubscriptionKind::Migrated
                && is_valid_http_subscription_url(&s.url_or_cmd)
                && let Ok(Some(promoted)) = db.promote_migrated_subscription_to_url_if_http(&s.id)
            {
                *s = promoted;
                promoted_any = true;
            }
        }
        (list, promoted_any)
    };
    let candidates: Vec<SubscriptionRecord> = subs
        .into_iter()
        .filter(|s| {
            s.enabled
                && !is_local_chain_clones_sub(&s.id)
                && s.kind == SubscriptionKind::Url
        })
        .filter(|s| {
            if only_with_quota && !force {
                s.has_traffic_quota_or_expiry() || s.traffic_updated_at.is_none()
            } else {
                true
            }
        })
        .collect();

    let total = candidates.len();
    if total == 0 {
        if any_db_mutated && !state.shutting_down.load(Ordering::SeqCst) {
            emit_subscriptions_updated(app);
            refresh_tray(app, state);
        }
        if log_summary {
            state.log_app_event(
                "info",
                "订阅",
                "暂无可同步流量的启用网络订阅（不断流）",
            );
        }
        return Ok(RefreshAllSubTrafficResult {
            total: 0,
            succeeded: 0,
            failed: 0,
            skipped: 0,
            skipped_cooldown: false,
            results: Vec::new(),
        });
    }

    let now_utc = Utc::now();
    let effective_min_age = min_age_sec.filter(|&v| v > 0);
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut results = Vec::with_capacity(total);
    let mut active_jobs: HashMap<
        String,
        (SubscriptionRecord, SubRefreshGuard<'_>, SubRefreshGuard<'_>),
    > = HashMap::new();
    let mut queued_subs: Vec<(String, String)> = Vec::new();

    for sub in candidates {
        if !force {
            if state.is_pending_manual_node_refresh(&sub.id, &sub.url_or_cmd) {
                skipped += 1;
                results.push(RefreshSubTrafficResult::skipped_from_sub(
                    &sub,
                    "awaiting_manual_refresh",
                ));
                continue;
            }
            if let Some(min_age) = effective_min_age {
                if is_subscription_traffic_fresh(&sub, min_age, now_utc) {
                    skipped += 1;
                    results.push(RefreshSubTrafficResult::skipped_from_sub(&sub, "fresh"));
                    continue;
                }
            }
            if state.is_sub_traffic_backed_off(&sub.id, &sub.url_or_cmd) {
                skipped += 1;
                results.push(RefreshSubTrafficResult::skipped_from_sub(
                    &sub,
                    "backed_off",
                ));
                continue;
            }
        }

        let Some(refresh_guard) =
            SubRefreshGuard::try_acquire(&state.refreshing_sub_ids, sub.id.clone())
        else {
            skipped += 1;
            results.push(RefreshSubTrafficResult::skipped_from_sub(
                &sub,
                "in_progress",
            ));
            continue;
        };
        let Some(traffic_guard) =
            SubRefreshGuard::try_acquire(&state.refreshing_traffic_sub_ids, sub.id.clone())
        else {
            drop(refresh_guard);
            skipped += 1;
            results.push(RefreshSubTrafficResult::skipped_from_sub(
                &sub,
                "in_progress",
            ));
            continue;
        };

        if force {
            state.clear_sub_traffic_backoff_for_sub(&sub.id);
            state.clear_pending_manual_node_refresh(&sub.id);
        }
        queued_subs.push((sub.id.clone(), sub.url_or_cmd.clone()));
        active_jobs.insert(sub.id.clone(), (sub, refresh_guard, traffic_guard));
    }

    if !queued_subs.is_empty() {
        let proxy_candidates = Arc::new(build_live_subscription_proxy_candidates(state).await);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(SUB_TRAFFIC_MAX_CONCURRENCY));
        let mut join_set = tokio::task::JoinSet::new();

        for (sub_id, url) in queued_subs {
            let sem = Arc::clone(&semaphore);
            let candidates_ref = Arc::clone(&proxy_candidates);
            join_set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return (
                        sub_id,
                        Err(TrafficFetchError::Transient {
                            message: "订阅流量同步任务已中止".to_string(),
                            direct_only: false,
                        }),
                    );
                };
                let outcome = fetch_subscription_traffic_only_with_fallback(
                    &url,
                    SUB_TRAFFIC_REFRESH_TIMEOUT,
                    candidates_ref.as_ref(),
                    &FetchOptions::default(),
                )
                .await;
                (sub_id, outcome)
            });
        }

        while let Some(joined) = join_set.join_next().await {
            if state.shutting_down.load(Ordering::SeqCst) {
                join_set.abort_all();
                break;
            }
            match joined {
                Ok((sub_id, outcome)) => {
                    if let Some((sub, _refresh_guard, _traffic_guard)) =
                        active_jobs.remove(&sub_id)
                    {
                        let (res, kind, db_mutated) =
                            apply_subscription_traffic_fetch_outcome(state, &sub, outcome, force);
                        if db_mutated {
                            any_db_mutated = true;
                        }
                        match kind {
                            TrafficApplyKind::Updated => succeeded += 1,
                            TrafficApplyKind::Skipped => skipped += 1,
                            TrafficApplyKind::Failed => failed += 1,
                        }
                        results.push(res);
                    }
                }
                Err(join_err) => {
                    tracing::warn!(error = %join_err, "订阅流量并发同步子任务异常退出");
                    failed += 1;
                }
            }
        }
    }

    // Explicitly drop any remaining guards before emitting UI/tray updates.
    drop(active_jobs);

    if any_db_mutated && !state.shutting_down.load(Ordering::SeqCst) {
        emit_subscriptions_updated(app);
        refresh_tray(app, state);
    }

    if log_summary && !state.shutting_down.load(Ordering::SeqCst) {
        state.log_app_event(
            "info",
            "订阅",
            &format!(
                "订阅流量同步完成：共 {total} 个，更新 {succeeded} 个，跳过 {skipped} 个，失败 {failed} 个（不断流）"
            ),
        );
    }

    Ok(RefreshAllSubTrafficResult {
        total,
        succeeded,
        failed,
        skipped,
        skipped_cooldown: false,
        results,
    })
}


#[tauri::command]
pub async fn refresh_all_subscription_traffic(
    app: AppHandle,
    state: State<'_, AppState>,
    only_with_quota: Option<bool>,
    force: Option<bool>,
    min_age_sec: Option<u64>,
) -> Result<RefreshAllSubTrafficResult, String> {
    refresh_all_subscription_traffic_internal(
        &app,
        &state,
        only_with_quota.unwrap_or(false),
        force.unwrap_or(false),
        min_age_sec,
        false,
    )
    .await
}


async fn refresh_single_subscription_inner(
    state: &AppState,
    sub: &SubscriptionRecord,
) -> Result<serde_json::Value, String> {
    ensure_subscription_nodes_unlocked(sub)?;
    let parsed = match sub.kind {
        SubscriptionKind::Url => {
            let proxy_candidates = build_live_subscription_proxy_candidates(state).await;
            let (parsed, used_proxy, fallback_ua) =
                catcloud_core::subscription::parser::fetch_and_parse_subscription_with_fallback_meta(
                    sub,
                    catcloud_core::subscription::DEFAULT_SUBSCRIPTION_TIMEOUT,
                    &proxy_candidates,
                    &FetchOptions::default(),
                )
                .await
                .map_err(|e| format_subscription_error_zh(&e.to_string()))?;

            if let Some(ref used_proxy) = used_proxy {
                state.log_app_event(
                    "info",
                    "订阅",
                    &format!(
                        "订阅「{}」直连未通，已自动通过本地代理（{used_proxy}）拉取成功",
                        sub.name
                    ),
                );
            }
            if let Some(ref ua) = fallback_ua {
                state.log_app_event(
                    "info",
                    "订阅",
                    &format!(
                        "订阅「{}」已自动切换兼容客户端标识（{ua}）拉取并解析成功",
                        sub.name
                    ),
                );
            }
            parsed
        }
        SubscriptionKind::File => {
            let raw = std::fs::read(&sub.url_or_cmd).map_err(|e| {
                tracing::warn!(
                    sub_id = %sub.id,
                    path = %app_log::sanitize_log_line(&sub.url_or_cmd),
                    error = %app_log::sanitize_log_line(&e.to_string()),
                    "读取本地订阅文件失败"
                );
                match e.kind() {
                    std::io::ErrorKind::NotFound => {
                        "未找到本地订阅文件，请确认文件未被移动或删除".to_string()
                    }
                    std::io::ErrorKind::PermissionDenied => {
                        "无权限读取本地订阅文件，请检查文件访问权限".to_string()
                    }
                    _ => "无法读取本地订阅文件，请确认文件路径有效且未被其它程序占用".to_string(),
                }
            })?;
            parse_subscription_payload(&sub.id, &raw, None)
                .map_err(|e| format_subscription_error_zh(&e.to_string()))?
        }
        SubscriptionKind::Migrated => {
            let src = sub.url_or_cmd.trim();
            if src.is_empty()
                || src.eq_ignore_ascii_case("local://migrated")
                || src.starts_with("local://")
                || src.starts_with("clipboard://")
            {
                return Err(
                    "只读迁移快照不含远端订阅链接，请先绑定订阅地址后再刷新".to_string(),
                );
            }
            let path = std::path::Path::new(src);
            if !path.is_file() {
                return Err(
                    "只读迁移快照不含远端订阅链接，且原配置文件已不可用；请先绑定订阅地址后再刷新"
                        .to_string(),
                );
            }
            let raw = std::fs::read(path).map_err(|e| {
                tracing::warn!(
                    sub_id = %sub.id,
                    path = %app_log::sanitize_log_line(src),
                    error = %app_log::sanitize_log_line(&e.to_string()),
                    "读取迁移快照原文件失败"
                );
                "只读迁移快照原文件暂不可读取，请先绑定远端订阅地址后再刷新".to_string()
            })?;
            parse_subscription_payload(&sub.id, &raw, None)
                .map_err(|e| format_subscription_error_zh(&e.to_string()))?
        }
        SubscriptionKind::ProcessAdapter => {
            refresh_process_adapter_subscription(state, sub).await?
        }
    };

    let has_userinfo = parsed.userinfo.is_some();
    let (node_count, broken_chain_node_names, backfill_warnings) = {
        let mut db = state.storage.lock().map_err(|e| {
            tracing::warn!(error = %app_log::sanitize_log_line(&e.to_string()), "锁定订阅数据库失败");
            "本地数据库繁忙，请稍后重试".to_string()
        })?;
        let report = apply_parsed_subscription_with_report(&mut db, sub, &parsed)
            .map_err(|e| format_subscription_error_zh(&e.to_string()))?;
        let broken_names: Vec<String> = if report.preserved_broken_chain_landing_ids.is_empty() {
            Vec::new()
        } else {
            let all_nodes = db.list_nodes().unwrap_or_default();
            let by_id: HashMap<&str, &str> = all_nodes
                .iter()
                .map(|n| (n.id.as_str(), n.name.as_str()))
                .collect();
            report
                .preserved_broken_chain_landing_ids
                .iter()
                .map(|id| {
                    by_id
                        .get(id.as_str())
                        .copied()
                        .unwrap_or(id.as_str())
                        .to_string()
                })
                .collect()
        };
        (report.node_count, broken_names, report.backfill_warnings)
    };
    log_legacy_chain_backfill_warnings(
        state,
        &format!("刷新订阅「{}」", sub.name),
        &backfill_warnings,
    );
    let mut warnings = parsed.warnings;
    warnings.extend(backfill_warnings);
    if has_userinfo {
        state.clear_sub_traffic_backoff_for_sub(&sub.id);
    }
    let _ = ensure_default_group_if_empty(state);
    Ok(serde_json::json!({
        "sub_id": sub.id,
        "node_count": node_count,
        "updated_at": Utc::now().to_rfc3339(),
        "warnings": warnings,
        "broken_chain_count": broken_chain_node_names.len(),
        "broken_chain_node_names": broken_chain_node_names,
    }))
}


#[tauri::command]
pub async fn refresh_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    sub_id: String,
) -> Result<serde_json::Value, String> {
    let Some(_refresh_guard) = SubRefreshGuard::try_acquire(&state.refreshing_sub_ids, sub_id.clone())
    else {
        return Err("该订阅正在刷新中，请稍候完成后再试".to_string());
    };
    let Some(_traffic_guard) =
        SubRefreshGuard::try_acquire(&state.refreshing_traffic_sub_ids, sub_id.clone())
    else {
        return Err("该订阅正在同步流量中，请稍候完成后再试".to_string());
    };
    let (sub, prev_node_count, promoted) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let mut found = db
            .get_subscription(&sub_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定订阅（{sub_id}）"))?;
        let mut promoted = false;
        if found.kind == SubscriptionKind::Migrated
            && is_valid_http_subscription_url(&found.url_or_cmd)
            && let Ok(Some(upgraded)) = db.promote_migrated_subscription_to_url_if_http(&found.id)
        {
            found = upgraded;
            promoted = true;
        }
        let prev_cnt = db
            .list_nodes()
            .map(|list| list.iter().filter(|n| n.sub_id == found.id).count())
            .unwrap_or(0);
        (found, prev_cnt, promoted)
    };
    if let Err(err) = ensure_subscription_nodes_unlocked(&sub) {
        if promoted {
            emit_subscriptions_updated(&app);
            refresh_tray(&app, &state);
        }
        return Err(err);
    }
    state.clear_pending_manual_node_refresh(&sub.id);
    let result = refresh_single_subscription_inner(&state, &sub).await;
    match result {
        Err(err) => {
            let sanitized_err = app_log::sanitize_log_line(&format_subscription_error_zh(&err));
            if let Ok(db) = state.storage.lock() {
                let _ = db.update_subscription_refresh_status(
                    &sub.id,
                    None,
                    None,
                    Some(sanitized_err.as_str()),
                    None,
                    None,
                    None,
                );
            }
            state.log_app_event(
                "warn",
                "订阅",
                &format!("刷新订阅「{}」失败：{sanitized_err}", sub.name),
            );
            emit_subscriptions_updated(&app);
            if promoted {
                refresh_tray(&app, &state);
            }
            Err(sanitized_err)
        }
        Ok(val) => {
            let new_count = val
                .get("node_count")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize)
                .unwrap_or(0);
            let change_desc = if prev_node_count == new_count {
                "节点数无变动".to_string()
            } else {
                format!("原 {prev_node_count} → 现 {new_count}")
            };
            state.log_app_event(
                "info",
                "订阅",
                &format!(
                    "刷新订阅「{}」成功：当前共 {} 个节点（{}）",
                    sub.name, new_count, change_desc
                ),
            );
            let broken_chain_count = val
                .get("broken_chain_count")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize)
                .unwrap_or(0);
            if broken_chain_count > 0 {
                let names_preview = val
                    .get("broken_chain_node_names")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .take(5)
                            .collect::<Vec<_>>()
                            .join("、")
                    })
                    .unwrap_or_default();
                state.log_app_event(
                    "warn",
                    "订阅保护",
                    &format!(
                        "刷新订阅「{}」时有 {} 个链式落地节点的原前置已下线，已保留链式意图并自动避让直连（{}），请重新绑定前置节点",
                        sub.name, broken_chain_count, names_preview
                    ),
                );
            }
            let _ = remap_active_single_node_id_if_needed(&state, &HashMap::new());
            reconcile_groups_off_unavailable_active_before_reload(&state);
            prune_node_health_pool_from_db(&state);
            let _ = trigger_reload_if_running(&app, &state, false).await;
            state.request_watchdog_subscription_reconcile();
            let cfg = state.snapshot_config();
            emit_groups_updated(&app);
            emit_nodes_updated(&app);
            emit_subscriptions_updated(&app);
            emit_config_updated(&app, &cfg);
            sync_tray_and_window_side_effects(&app, &state, &cfg);
            spawn_refresh_443_entry_geo(&app, false);
            Ok(val)
        }
    }
}


#[tauri::command]
pub async fn refresh_all_subscriptions(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<RefreshAllResult, String> {
    let (subs, mut any_sub_meta_mutated) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let mut list = db.list_subscriptions().map_err(|e| e.to_string())?;
        let mut promoted_any = false;
        for s in &mut list {
            if s.enabled
                && !is_local_chain_clones_sub(&s.id)
                && s.kind == SubscriptionKind::Migrated
                && is_valid_http_subscription_url(&s.url_or_cmd)
                && let Ok(Some(promoted)) = db.promote_migrated_subscription_to_url_if_http(&s.id)
            {
                *s = promoted;
                promoted_any = true;
            }
        }
        (list, promoted_any)
    };
    let mut refreshed = 0usize;
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut traffic_only_locked = 0usize;
    let mut nodes_updated_subs = 0usize;
    let mut total_nodes = 0usize;
    let mut broken_chain_names_seen: HashSet<String> = HashSet::new();
    let mut broken_chain_node_names: Vec<String> = Vec::new();
    let mut errors = Vec::new();
    for sub in subs.into_iter().filter(|s| s.enabled) {
        if is_local_chain_clones_sub(&sub.id) || sub.kind == SubscriptionKind::Migrated {
            // 本地链式节点副本订阅与纯离线迁移快照（无远端 URL）在批量刷新时静默跳过，绝不计入失败。
            continue;
        }
        let Some(_refresh_guard) =
            SubRefreshGuard::try_acquire(&state.refreshing_sub_ids, sub.id.clone())
        else {
            continue;
        };
        let Some(_traffic_guard) =
            SubRefreshGuard::try_acquire(&state.refreshing_traffic_sub_ids, sub.id.clone())
        else {
            continue;
        };

        if sub.nodes_locked {
            if sub.kind == SubscriptionKind::Url {
                let (traffic_res, kind, db_mutated) =
                    refresh_single_subscription_traffic_locked(&state, &sub, None, true).await;
                if db_mutated {
                    any_sub_meta_mutated = true;
                }
                match kind {
                    TrafficApplyKind::Updated => {
                        succeeded += 1;
                        traffic_only_locked += 1;
                    }
                    TrafficApplyKind::Skipped => {
                        traffic_only_locked += 1;
                    }
                    TrafficApplyKind::Failed => {
                        failed += 1;
                        let err_msg = traffic_res
                            .traffic_error
                            .unwrap_or_else(|| "同步流量失败".to_string());
                        state.log_app_event(
                            "warning",
                            "订阅",
                            &format!("批量刷新时锁定订阅「{}」同步流量失败：{err_msg}", sub.name),
                        );
                        errors.push(format!("{}: {err_msg}", sub.name));
                    }
                }
            } else {
                // Non-URL locked subscriptions are skipped without overwriting nodes.
                traffic_only_locked += 1;
            }
            continue;
        }

        match refresh_single_subscription_inner(&state, &sub).await {
            Ok(v) => {
                refreshed += 1;
                succeeded += 1;
                nodes_updated_subs += 1;
                any_sub_meta_mutated = true;
                total_nodes += v.get("node_count").and_then(|c| c.as_u64()).unwrap_or(0) as usize;
                let sub_broken = v
                    .get("broken_chain_count")
                    .and_then(|c| c.as_u64())
                    .unwrap_or(0) as usize;
                if sub_broken > 0 {
                    let sub_broken_names: Vec<String> = v
                        .get("broken_chain_node_names")
                        .and_then(|arr| arr.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|item| item.as_str())
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    for name in &sub_broken_names {
                        if broken_chain_names_seen.insert(name.clone()) {
                            broken_chain_node_names.push(name.clone());
                        }
                    }
                    let names_preview = sub_broken_names
                        .iter()
                        .take(5)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("、");
                    state.log_app_event(
                        "warn",
                        "订阅保护",
                        &format!(
                            "批量刷新订阅「{}」时有 {} 个链式落地节点的原前置已下线，已保留链式意图并自动避让直连（{}），请重新绑定前置节点",
                            sub.name, sub_broken, names_preview
                        ),
                    );
                }
            }
            Err(err) => {
                failed += 1;
                any_sub_meta_mutated = true;
                let sanitized_err = app_log::sanitize_log_line(&format_subscription_error_zh(&err));
                if let Ok(db) = state.storage.lock() {
                    let _ = db.update_subscription_refresh_status(
                        &sub.id,
                        None,
                        None,
                        Some(sanitized_err.as_str()),
                        None,
                        None,
                        None,
                    );
                }
                state.log_app_event(
                    "warn",
                    "订阅",
                    &format!("批量刷新订阅「{}」失败：{sanitized_err}", sub.name),
                );
                errors.push(format!("{}: {sanitized_err}", sub.name));
            }
        }
    }
    if nodes_updated_subs > 0 {
        let _ = remap_active_single_node_id_if_needed(&state, &HashMap::new());
        reconcile_groups_off_unavailable_active_before_reload(&state);
        prune_node_health_pool_from_db(&state);
        let _ = trigger_reload_if_running(&app, &state, false).await;
        state.request_watchdog_subscription_reconcile();
        let cfg = state.snapshot_config();
        emit_groups_updated(&app);
        emit_nodes_updated(&app);
        emit_subscriptions_updated(&app);
        emit_config_updated(&app, &cfg);
        sync_tray_and_window_side_effects(&app, &state, &cfg);
        spawn_refresh_443_entry_geo(&app, false);
    } else if any_sub_meta_mutated {
        // Locked subscriptions only updated traffic metadata or error status:
        // do NOT reload the core and do NOT emit node-list change events.
        emit_subscriptions_updated(&app);
        refresh_tray(&app, &state);
    }
    let broken_chain_count = broken_chain_node_names.len();
    Ok(RefreshAllResult {
        refreshed,
        total_nodes,
        succeeded,
        failed,
        traffic_only_locked,
        broken_chain_count,
        broken_chain_node_names,
        errors,
    })
}

/// Immediately rotate any group whose persisted `active_node_id` just became broken-chain or
/// belongs to an exhausted/expired subscription onto a healthy in-group backup BEFORE compiling
/// and reloading Mihomo, closing any reload-time direct-egress leak window.
fn reconcile_groups_off_unavailable_active_before_reload(state: &AppState) {
    let health_pool = state.snapshot_node_health_pool();
    let now_inst = std::time::Instant::now();
    let now_utc = Utc::now();
    let rotated: Vec<(String, String, String, String, Option<String>, String)> = {
        let Ok(db) = state.storage.lock() else {
            return;
        };
        let Ok(nodes) = db.list_nodes() else {
            return;
        };
        let Ok(subs) = db.list_subscriptions() else {
            return;
        };
        let Ok(mut groups) = db.list_multi_groups() else {
            return;
        };
        let mut all_groups_live = groups.clone();
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let mut rotated = Vec::new();
        for group in &mut groups {
            let Some(active_id) = group.active_node_id.clone() else {
                continue;
            };
            let Some(reason_zh) = active_node_unavailable_reason_zh(
                &active_id,
                &nodes,
                &subs,
                &all_groups_live,
                now_utc,
            ) else {
                continue;
            };
            let (mut effective_nodes, excl) = effective_nodes_for_group_selection(
                group,
                &nodes,
                &subs,
                &all_groups_live,
                now_utc,
            );
            if excl.all_excluded_fallback {
                continue;
            }
            let candidate_ids: Vec<String> = effective_nodes
                .iter()
                .filter(|n| n.enabled && is_valid_group_member(group, &n.id, &effective_nodes))
                .map(|n| n.id.clone())
                .collect();
            if !candidate_ids.is_empty() {
                let mut unsafe_ids: HashSet<String> = HashSet::new();
                let mut probe_group = group.clone();
                for cid in candidate_ids {
                    probe_group.active_node_id = Some(cid.clone());
                    if validate_group_chain_safety(&nodes, &all_groups_live, &probe_group).is_err()
                    {
                        unsafe_ids.insert(cid);
                    }
                }
                if !unsafe_ids.is_empty() {
                    for node in &mut effective_nodes {
                        if unsafe_ids.contains(&node.id) {
                            node.enabled = false;
                        }
                    }
                }
            }
            let snaps = db
                .get_probe_snapshots_batch(&node_ids, group.primary_probe_id.as_deref())
                .unwrap_or_default();
            let prev_active = group.active_node_id.clone();
            let prev_state = group.state.clone();
            let all_groups_snapshot = all_groups_live.clone();
            if let Some(dec) = reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups(
                group,
                &effective_nodes,
                &snaps,
                Some(&health_pool),
                now_inst,
                Some(&subs),
                Some(&nodes),
                Some(&all_groups_snapshot),
                now_utc,
            ) {
                if group.active_node_id != prev_active {
                    match db.update_multi_group_runtime(
                        &group.id,
                        group.active_node_id.as_deref(),
                        &group.state,
                        group.escalated_since.as_deref(),
                    ) {
                        Ok(true) => {
                            if let Some(live) =
                                all_groups_live.iter_mut().find(|g| g.id == group.id)
                            {
                                *live = group.clone();
                            }
                            rotated.push((
                                group.id.clone(),
                                group.name.clone(),
                                dec.from_node_name,
                                dec.to_node_name,
                                group.active_node_id.clone(),
                                reason_zh,
                            ));
                        }
                        Ok(false) => {
                            group.active_node_id = prev_active;
                            group.state = prev_state;
                        }
                        Err(err) => {
                            tracing::warn!(
                                group_id = %group.id,
                                group_name = %group.name,
                                candidate_active = ?group.active_node_id,
                                error = %err,
                                "订阅刷新重载前切换分组活动节点未通过链式安全校验或写库失败，已保持原值"
                            );
                            group.active_node_id = prev_active;
                            group.state = prev_state;
                        }
                    }
                }
            } else {
                group.active_node_id = prev_active;
                group.state = prev_state;
            }
        }
        rotated
    };
    for (gid, gname, from_name, to_name, next_id, reason_zh) in rotated {
        if let Some(nid) = next_id {
            state.record_group_auto_failover_node(&gid, &nid);
            state.record_group_auto_switch_into(&gid, &nid);
        } else {
            state.clear_group_selection_origin(&gid);
            state.clear_group_auto_switch_into(&gid);
        }
        state.log_app_event(
            "info",
            "订阅守护",
            &format!(
                "订阅刷新重载前，分组「{gname}」原节点「{from_name}」{reason_zh}，已提前切离至健康候选「{to_name}」（原节点保留在组内）"
            ),
        );
    }
}


#[tauri::command]
pub async fn scan_local_migrations(
) -> Result<Vec<catcloud_core::subscription::migrator::MigrationPreview>, String> {
    tauri::async_runtime::spawn_blocking(catcloud_core::subscription::migrator::scan_local_clients)
        .await
        .map_err(|e| format!("扫描本地客户端配置任务异常中止：{e}"))
}


#[tauri::command]
pub async fn scan_migration_path(
    path: String,
) -> Result<Vec<catcloud_core::subscription::migrator::MigrationPreview>, String> {
    let trimmed = path.trim().to_string();
    if trimmed.is_empty() {
        return Err("请先选择需要扫描的配置文件或目录路径".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let target = std::path::Path::new(&trimmed);
        if !target.exists() {
            return Err(format!("指定路径不存在：{trimmed}"));
        }
        Ok(catcloud_core::subscription::migrator::scan_custom_path_readonly(target))
    })
    .await
    .map_err(|e| format!("扫描指定迁移路径任务异常中止：{e}"))?
}


#[tauri::command]
pub fn preview_migration_from_text(
    name: String,
    raw_yaml: String,
) -> Result<serde_json::Value, String> {
    let preview = core_preview_from_text(&raw_yaml).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "name": name,
        "node_count": preview.nodes.len(),
        "nodes": preview.nodes,
        "prepend_rules": preview.prepend_rules,
        "append_rules": preview.append_rules,
        "warnings": preview.warnings
    }))
}


pub(in crate::commands) fn persist_migration_nodes_with_source(
    storage: &mut Storage,
    source_name: String,
    mut nodes: Vec<ProxyNode>,
    source_url: Option<&str>,
) -> Result<(String, usize), String> {
    if nodes.is_empty() {
        return Err("未解析到可导入的节点，已取消导入".to_string());
    }
    let sub_id = format!("migrated-{}", uuid::Uuid::new_v4().simple());
    catcloud_core::subscription::migrator::rebind_migration_nodes(&sub_id, &mut nodes);
    let validated_remote = source_url
        .and_then(catcloud_core::subscription::migrator::validate_migrated_remote_url);
    let (kind, url_or_cmd) = if let Some(remote) = validated_remote {
        (SubscriptionKind::Url, remote)
    } else {
        (SubscriptionKind::Migrated, "local://migrated".to_string())
    };
    let sub = SubscriptionRecord {
        id: sub_id.clone(),
        name: if source_name.trim().is_empty() {
            "迁移导入".to_string()
        } else {
            source_name
        },
        kind,
        url_or_cmd,
        last_ok_at: Some(Utc::now().to_rfc3339()),
        enabled: true,
        ..SubscriptionRecord::default()
    };
    storage.upsert_subscription(&sub).map_err(|e| e.to_string())?;
    let count = storage.upsert_nodes_batch(&nodes).map_err(|e| e.to_string())?;
    Ok((sub_id, count))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn persist_migration_nodes(
    storage: &mut Storage,
    source_name: String,
    nodes: Vec<ProxyNode>,
) -> Result<(String, usize), String> {
    persist_migration_nodes_with_source(storage, source_name, nodes, None)
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationApplyOutcome {
    pub imported_count: usize,
    pub sub_id: String,
    #[serde(default)]
    pub saved_rules_count: usize,
    #[serde(default)]
    pub dropped_dangling_rules_count: usize,
    #[serde(default)]
    pub rewritten_dangling_rules_count: usize,
    #[serde(default)]
    pub dropped_dangling_targets: Vec<(String, usize)>,
    #[serde(default)]
    pub dropped_missing_rule_provider_count: usize,
    #[serde(default)]
    pub dropped_missing_rule_providers: Vec<(String, usize)>,
}


#[allow(clippy::too_many_arguments)]
async fn apply_migration_nodes_with_meta_internal(
    app: &AppHandle,
    state: &AppState,
    source_name: String,
    nodes: Vec<ProxyNode>,
    include_rules: bool,
    prepend_rules: Vec<String>,
    append_rules: Vec<String>,
    dangling_rule_policy: Option<String>,
    source_url: Option<String>,
) -> Result<MigrationApplyOutcome, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let has_legacy_dialer = nodes.iter().any(|n| n.legacy_raw_dialer_proxy().is_some());
    let (sub_id, count, backfill_warnings) = {
        let mut db = state.storage.lock().map_err(|e| e.to_string())?;
        let (sub_id, count) =
            persist_migration_nodes_with_source(&mut db, source_name, nodes, source_url.as_deref())?;
        let mut bf_warnings = Vec::new();
        if has_legacy_dialer {
            if let Ok(sub_nodes) = db.query_nodes(&catcloud_core::models::NodeFilter {
                sub_ids: Some(vec![sub_id.clone()]),
                ..Default::default()
            }) {
                let imported_ids: HashSet<String> =
                    sub_nodes.into_iter().map(|n| n.id).collect();
                if let Ok(bf) = db.backfill_legacy_chain_dialers(Some(&imported_ids)) {
                    bf_warnings = bf.warnings;
                }
            }
        }
        (sub_id, count, bf_warnings)
    };
    log_legacy_chain_backfill_warnings(state, "迁移导入", &backfill_warnings);
    prune_node_health_pool_from_db(state);
    let created_default_group = ensure_default_group_if_empty(state);

    let mut rule_outcome = catcloud_core::subscription::MigrationRuleApplyOutcome::default();
    if include_rules && (!prepend_rules.is_empty() || !append_rules.is_empty()) {
        let (all_groups, all_nodes) = {
            let db = state.storage.lock().map_err(|e| e.to_string())?;
            let g = db.list_multi_groups().map_err(|e| e.to_string())?;
            let n = db.list_nodes().map_err(|e| e.to_string())?;
            (g, n)
        };
        let mut cfg = state.clone_config();
        let policy = match dangling_rule_policy
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("rewrite" | "rewrite_default") => {
                let fallback = catcloud_core::core_adapter::resolve_default_fallback_group_name(
                    &cfg,
                    &all_groups,
                );
                catcloud_core::subscription::MigrationDanglingRulePolicy::RewriteTo(fallback)
            }
            _ => catcloud_core::subscription::MigrationDanglingRulePolicy::Drop,
        };
        rule_outcome = catcloud_core::subscription::apply_migration_rules_for_subscription(
            &mut cfg,
            &sub_id,
            &prepend_rules,
            &append_rules,
            &all_groups,
            &all_nodes,
            policy,
        );
        if rule_outcome.added_prepend > 0 || rule_outcome.added_append > 0 {
            state
                .persist_non_preaccel_config(&cfg)
                .map_err(|e| e.to_string())?;
        }
        if rule_outcome.dropped_dangling_count > 0 {
            let target_list: Vec<String> = rule_outcome
                .dropped_targets
                .iter()
                .take(3)
                .map(|(t, c)| format!("「{t}」({c} 条)"))
                .collect();
            state.log_app_event(
                "info",
                "迁移导入",
                &format!(
                    "导入规则时已自动过滤 {} 条指向不存在分组的旧规则（{}），避免阻断核心启动",
                    rule_outcome.dropped_dangling_count,
                    target_list.join("、")
                ),
            );
        }
        if rule_outcome.dropped_missing_rule_provider_count > 0 {
            let provider_list: Vec<String> = rule_outcome
                .dropped_missing_rule_providers
                .iter()
                .take(3)
                .map(|(p, c)| format!("「{p}」({c} 条)"))
                .collect();
            state.log_app_event(
                "info",
                "迁移导入",
                &format!(
                    "导入规则时已自动过滤 {} 条引用未定义 rule-providers 的 RULE-SET 规则（{}），避免阻断核心启动",
                    rule_outcome.dropped_missing_rule_provider_count,
                    provider_list.join("、")
                ),
            );
        }
    }

    if let Some(outcome) = trigger_reload_if_running(app, state, false).await {
        if outcome.rejected {
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            state.log_app_event(
                "warning",
                "迁移导入",
                &format!("已导入 {count} 个节点，但热重载核心配置未通过：{detail}"),
            );
        }
    }
    let cfg = state.snapshot_config();
    emit_nodes_updated(app);
    emit_config_updated(app, &cfg);
    if created_default_group {
        emit_groups_updated(app);
    }
    sync_tray_and_window_side_effects(app, state, &cfg);
    spawn_refresh_443_entry_geo(app, false);
    Ok(MigrationApplyOutcome {
        imported_count: count,
        sub_id,
        saved_rules_count: rule_outcome.added_prepend + rule_outcome.added_append,
        dropped_dangling_rules_count: rule_outcome.dropped_dangling_count,
        rewritten_dangling_rules_count: rule_outcome.rewritten_dangling_count,
        dropped_dangling_targets: rule_outcome.dropped_targets,
        dropped_missing_rule_provider_count: rule_outcome.dropped_missing_rule_provider_count,
        dropped_missing_rule_providers: rule_outcome.dropped_missing_rule_providers,
    })
}


#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn apply_migration_nodes_with_meta(
    app: AppHandle,
    state: State<'_, AppState>,
    source_name: String,
    nodes: Vec<ProxyNode>,
    include_rules: Option<bool>,
    prepend_rules: Option<Vec<String>>,
    append_rules: Option<Vec<String>>,
    dangling_rule_policy: Option<String>,
    source_url: Option<String>,
) -> Result<MigrationApplyOutcome, String> {
    apply_migration_nodes_with_meta_internal(
        &app,
        &state,
        source_name,
        nodes,
        include_rules.unwrap_or(false),
        prepend_rules.unwrap_or_default(),
        append_rules.unwrap_or_default(),
        dangling_rule_policy,
        source_url,
    )
    .await
}


#[tauri::command]
pub async fn apply_migration_nodes(
    app: AppHandle,
    state: State<'_, AppState>,
    source_name: String,
    nodes: Vec<ProxyNode>,
) -> Result<usize, String> {
    apply_migration_nodes_with_meta_internal(
        &app,
        &state,
        source_name,
        nodes,
        false,
        Vec::new(),
        Vec::new(),
        None,
        None,
    )
    .await
    .map(|o| o.imported_count)
}


#[tauri::command]
pub fn list_running_processes(
    only_likely_proxy: bool,
) -> Vec<catcloud_core::subscription::process_attach::ProcessCandidate> {
    catcloud_core::subscription::process_attach::list_process_candidates(only_likely_proxy)
}


#[tauri::command]
pub async fn inspect_process_source(pid: u32) -> Result<serde_json::Value, String> {
    let candidates = catcloud_core::subscription::process_attach::list_process_candidates(false);
    let candidate = candidates
        .into_iter()
        .find(|p| p.pid == pid)
        .ok_or_else(|| format!("未找到对应进程（PID {pid}）"))?;
    let report = core_inspect_process_source(&candidate).await;
    serde_json::to_value(report).map_err(|e| e.to_string())
}


#[tauri::command]
pub async fn list_desktop_app_candidates(
    state: State<'_, AppState>,
    baseline_pids: Option<Vec<u32>>,
) -> Result<Vec<DesktopAppCandidate>, String> {
    let baseline: Option<HashSet<u32>> = baseline_pids.map(|v| v.into_iter().collect());
    let self_data_dir = state.paths.root_data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        core_list_desktop_app_candidates(baseline.as_ref(), Some(self_data_dir.as_path()))
    })
    .await
    .map_err(|e| format!("枚举桌面软件列表失败：{e}"))
}


#[tauri::command]
pub async fn start_live_capture_session(
    state: State<'_, AppState>,
    target_pid: u32,
) -> Result<LiveCaptureStartDto, String> {
    let mgr = Arc::clone(&state.live_capture);
    let self_data_dir = state.paths.root_data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || mgr.start_session(target_pid, Some(self_data_dir)))
        .await
        .map_err(|e| format!("启动实时捕捉会话失败：{e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub fn poll_live_capture_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<LiveCaptureStatusDto, String> {
    state
        .live_capture
        .poll_session(&session_id)
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub async fn finish_live_capture_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<LiveCaptureOutcomeDto, String> {
    let mgr = Arc::clone(&state.live_capture);
    tauri::async_runtime::spawn_blocking(move || mgr.finish_session(&session_id))
        .await
        .map_err(|e| format!("整理实时捕捉结果失败：{e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub async fn cancel_live_capture_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<bool, String> {
    let mgr = Arc::clone(&state.live_capture);
    tauri::async_runtime::spawn_blocking(move || mgr.cancel_session(&session_id))
        .await
        .map_err(|e| format!("取消实时捕捉失败: {e}"))
}


#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::models::AppConfig;
    use catcloud_core::process_guard::JobGuard;
    use catcloud_core::AppPaths;

    fn make_test_state() -> (AppState, std::path::PathBuf) {
        let tmp = std::env::temp_dir().join(format!(
            "catcloud_sub_traffic_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = AppPaths::from_data_dir(tmp.clone(), true).expect("create temp AppPaths");
        let storage = Storage::open(&paths.db_path).expect("open temp sqlite storage");
        let job_guard = Arc::new(JobGuard::new().expect("create JobGuard"));
        let state = AppState::new(paths, AppConfig::default(), storage, job_guard);
        (state, tmp)
    }

    fn make_test_node(id: &str, sub_id: &str, name: &str, server: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: sub_id.to_string(),
            name: name.to_string(),
            protocol: "ss".to_string(),
            server: server.to_string(),
            port: 443,
            enabled: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn locked_subscription_blocks_node_overwrite_and_preserves_existing_nodes() {
        let (state, tmp) = make_test_state();
        let locked_sub = SubscriptionRecord {
            id: "sub-locked-1".to_string(),
            name: "锁定测试订阅".to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: "https://sub.example.invalid/feed?token=demo".to_string(),
            enabled: true,
            nodes_locked: true,
            ..Default::default()
        };
        let original_node = make_test_node("node-orig-1", &locked_sub.id, "原始节点 A", "203.0.113.10");
        let incoming_nodes = vec![make_test_node(
            "node-new-1",
            &locked_sub.id,
            "新节点 B",
            "198.51.100.20",
        )];

        {
            let db = state.storage.lock().unwrap();
            db.upsert_subscription(&locked_sub).unwrap();
            db.upsert_node(&original_node).unwrap();

            // Both `replace_latest` and `merge_dedup` must be rejected while `nodes_locked == true`.
            let err_replace = apply_nodes_to_existing_subscription_in_storage(
                &db,
                &locked_sub.id,
                &incoming_nodes,
                "replace_latest",
            )
            .expect_err("locked subscription must reject replace_latest");
            assert!(err_replace.contains("已锁定节点"));

            let err_merge = apply_nodes_to_existing_subscription_in_storage(
                &db,
                &locked_sub.id,
                &incoming_nodes,
                "merge_dedup",
            )
            .expect_err("locked subscription must reject merge_dedup");
            assert!(err_merge.contains("已锁定节点"));

            // Existing node must remain completely untouched.
            let stored_nodes = db.list_nodes().unwrap();
            assert_eq!(stored_nodes.len(), 1);
            assert_eq!(stored_nodes[0].id, "node-orig-1");
            assert_eq!(stored_nodes[0].name, "原始节点 A");
        }

        // Single-subscription full refresh must also fail immediately without touching nodes.
        let refresh_err = refresh_single_subscription_inner(&state, &locked_sub)
            .await
            .expect_err("locked subscription must reject single node refresh");
        assert!(refresh_err.contains("已锁定节点"));
        {
            let db = state.storage.lock().unwrap();
            let stored_nodes = db.list_nodes().unwrap();
            assert_eq!(stored_nodes.len(), 1);
            assert_eq!(stored_nodes[0].id, "node-orig-1");

            // Once unlocked via settings, applying new nodes succeeds normally.
            let (unlocked, url_changed) = db
                .update_subscription_settings(&locked_sub.id, None, None, Some(false))
                .unwrap();
            assert!(!unlocked.nodes_locked);
            assert!(!url_changed);

            let res = apply_nodes_to_existing_subscription_in_storage(
                &db,
                &locked_sub.id,
                &incoming_nodes,
                "replace_latest",
            )
            .expect("unlocked subscription should allow node update");
            assert_eq!(res.total_count, 1);
            let stored_after = db.list_nodes().unwrap();
            assert_eq!(stored_after.len(), 1);
            assert_eq!(stored_after[0].name, "新节点 B");
        }

        drop(state);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn upsert_subscription_dedup_preserves_nodes_locked_and_traffic_metadata() {
        let db = Storage::open_in_memory().expect("open in-memory storage");

        let first = upsert_subscription_in_storage(
            &db,
            SubscriptionRecord {
                id: String::new(),
                name: "主力订阅".to_string(),
                kind: SubscriptionKind::Url,
                url_or_cmd: "https://Sub.Example.COM/api/v1/feed?token=abc".to_string(),
                traffic_used_bytes: 12 * 1024 * 1024,
                traffic_total_bytes: 100 * 1024 * 1024,
                expires_at: Some("2027-01-01T00:00:00Z".to_string()),
                traffic_updated_at: Some("2026-12-05T03:00:00Z".to_string()),
                traffic_error: Some("上次同步提示".to_string()),
                nodes_locked: true,
                enabled: true,
                ..Default::default()
            },
        )
        .expect("insert initial locked sub");
        assert!(first.nodes_locked);
        assert_eq!(
            first.traffic_updated_at.as_deref(),
            Some("2026-12-05T03:00:00Z")
        );

        // Re-importing the same normalized URL with default `nodes_locked=false` and empty traffic
        // fields must reuse the existing ID AND keep `nodes_locked`, `traffic_updated_at`, and
        // `traffic_error` intact.
        let reused = upsert_subscription_in_storage(
            &db,
            SubscriptionRecord {
                id: String::new(),
                name: String::new(),
                kind: SubscriptionKind::Url,
                url_or_cmd: "https://sub.example.com/api/v1/feed?token=abc#fragment".to_string(),
                nodes_locked: false,
                traffic_updated_at: None,
                traffic_error: None,
                enabled: true,
                ..Default::default()
            },
        )
        .expect("reuse existing sub by normalized URL");

        assert_eq!(reused.id, first.id);
        assert!(reused.nodes_locked, "dedup reuse must never clear nodes_locked");
        assert_eq!(
            reused.traffic_updated_at.as_deref(),
            Some("2026-12-05T03:00:00Z"),
            "dedup reuse must preserve traffic_updated_at"
        );
        assert_eq!(
            reused.traffic_error.as_deref(),
            Some("上次同步提示"),
            "dedup reuse must preserve traffic_error when incoming is None"
        );
        assert_eq!(db.list_subscriptions().unwrap().len(), 1);
    }

    #[test]
    fn sub_traffic_backoff_handles_permanent_url_change_and_direct_only_clear() {
        let (state, tmp) = make_test_state();

        let sub_a = "sub-perm-401";
        let url_a_old = "https://panel-a.example.invalid/sub?token=expired";
        let url_a_new = "https://panel-a.example.invalid/sub?token=renewed";
        let sub_b = "sub-direct-blocked";
        let url_b = "https://panel-b.example.invalid/sub?token=ok";

        // 1. Record 12h permanent backoff for 401 and 5m direct-only transient backoff.
        state.record_sub_traffic_backoff(sub_a, url_a_old, SUB_TRAFFIC_LONG_BACKOFF, false);
        state.record_sub_traffic_backoff(sub_b, url_b, SUB_TRAFFIC_SHORT_BACKOFF, true);

        assert!(state.is_sub_traffic_backed_off(sub_a, url_a_old));
        assert!(!state.is_sub_traffic_backed_off(sub_a, url_a_new));
        assert!(state.is_sub_traffic_backed_off(sub_b, url_b));

        // 2. Starting the proxy core clears ONLY direct-only transient backoffs,
        //    preserving the 12h permanent 401 entry.
        state.clear_direct_only_sub_traffic_backoffs();
        assert!(
            !state.is_sub_traffic_backed_off(sub_b, url_b),
            "direct-only transient backoff must be cleared once core starts"
        );
        assert!(
            state.is_sub_traffic_backed_off(sub_a, url_a_old),
            "permanent 401 backoff must NOT be cleared by direct-only reset"
        );

        // 3. Replacing the URL or manual refresh clears all entries for that sub_id.
        state.clear_sub_traffic_backoff_for_sub(sub_a);
        assert!(
            !state.is_sub_traffic_backed_off(sub_a, url_a_old),
            "clear_sub_traffic_backoff_for_sub must clear old URL backoff immediately"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn traffic_error_formatting_and_freshness_helpers_work() {
        let no_info = TrafficFetchError::NoUserInfo {
            message: "该订阅未返回流量统计头（无 Subscription-Userinfo）".to_string(),
            used_proxy: None,
        };
        let formatted_no_info = format_traffic_fetch_error_zh(&no_info);
        assert!(formatted_no_info.contains("未提供流量与到期信息"));

        let transient = TrafficFetchError::Transient {
            message: "同步流量失败，已尝试多条路径仍未成功（直连：连接超时；经代理 http://127.0.0.1:7890：目标地址拒绝连接）".to_string(),
            direct_only: false,
        };
        let formatted_transient = format_traffic_fetch_error_zh(&transient);
        assert!(formatted_transient.contains("经本地代理"));
        assert!(!formatted_transient.contains("127.0.0.1:7890"));

        let now = chrono::DateTime::parse_from_rfc3339("2026-12-05T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut sub = SubscriptionRecord {
            id: "sub-fresh".to_string(),
            traffic_updated_at: Some("2026-12-05T11:45:00Z".to_string()),
            ..Default::default()
        };
        assert!(is_subscription_traffic_fresh(&sub, 1800, now));
        assert!(!is_subscription_traffic_fresh(&sub, 600, now));
        sub.traffic_updated_at = None;
        assert!(!is_subscription_traffic_fresh(&sub, 1800, now));
    }

    #[test]
    fn chain_proxy_set_clone_rename_delete_and_local_clone_sub_guards() {
        let db = Storage::open_in_memory().expect("open in-memory storage");
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-up".to_string(),
            name: "上游订阅".to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: "https://sub.example.invalid/feed".to_string(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();

        let hk = make_test_node("hk-1", "sub-up", "香港中转 01", "203.0.113.11");
        let mut tw = make_test_node("tw-1", "sub-up", "台湾落地 01", "198.51.100.22");
        tw.preaccel_override = Some(true);
        tw.entry_direct_verified = true;
        tw.raw_config = serde_json::json!({
            "name": "台湾落地 01",
            "type": "ss",
            "server": "198.51.100.22",
            "port": 443
        });
        db.upsert_node(&hk).unwrap();
        db.upsert_node(&tw).unwrap();

        let relay_group = MultiGroup {
            id: "g-hk".to_string(),
            name: "香港前置组".to_string(),
            member_node_ids: vec!["hk-1".to_string()],
            ..Default::default()
        };
        let landing_group = MultiGroup {
            id: "g-tw".to_string(),
            name: "台湾业务组".to_string(),
            member_node_ids: vec!["tw-1".to_string()],
            ..Default::default()
        };
        db.upsert_multi_group(&relay_group).unwrap();
        db.upsert_multi_group(&landing_group).unwrap();

        // 1. set_nodes_chain_proxy_in_storage binds & rejects self-loop.
        let prev = set_nodes_chain_proxy_in_storage(
            &db,
            &["tw-1".to_string()],
            Some(&ChainDialerTarget::Node {
                node_id: "hk-1".to_string(),
            }),
        )
        .expect("bind tw-1 -> hk-1");
        assert_eq!(prev.len(), 1);
        assert_eq!(prev[0].node_id, "tw-1");
        assert_eq!(prev[0].prev_chain_dialer_raw, None);
        assert_eq!(
            db.get_node("tw-1").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "hk-1".to_string(),
            })
        );
        let self_loop_err = set_nodes_chain_proxy_in_storage(
            &db,
            &["hk-1".to_string()],
            Some(&ChainDialerTarget::Node {
                node_id: "tw-1".to_string(),
            }),
        )
        .expect_err("hk-1 -> tw-1 -> hk-1 must reject cycle");
        assert!(self_loop_err.contains("循环"));

        // 2. clone_node_with_chain_in_storage rejects adding cloned node into its own relay group.
        let cycle_clone_err = clone_node_with_chain_in_storage(
            &db,
            "tw-1",
            Some("台湾自环副本"),
            Some(&ChainDialerTarget::Group {
                group_id: "g-hk".to_string(),
            }),
            Some(&["g-hk".to_string()]),
        )
        .err()
        .expect("cloned node must not be added to its own upstream relay group");
        assert!(cycle_clone_err.contains("循环"));

        // 3. Valid clone creates locked local subscription, clears preaccel_override & entry_direct_verified,
        //    syncs raw_config["name"], and appends into requested landing group.
        let cloned_res = clone_node_with_chain_in_storage(
            &db,
            "tw-1",
            None,
            Some(&ChainDialerTarget::Group {
                group_id: "g-hk".to_string(),
            }),
            Some(&["g-tw".to_string()]),
        )
        .expect("valid chain clone");
        assert!(cloned_res.created_local_sub);
        assert_eq!(cloned_res.cloned.sub_id, LOCAL_CHAIN_CLONES_SUB_ID);
        assert_eq!(cloned_res.cloned.name, "台湾落地 01 [链式]");
        assert_eq!(
            cloned_res.cloned.raw_config.get("name").and_then(|v| v.as_str()),
            Some("台湾落地 01 [链式]")
        );
        assert_eq!(cloned_res.cloned.preaccel_override, None);
        assert!(!cloned_res.cloned.entry_direct_verified);
        assert_eq!(
            cloned_res.cloned.chain_dialer,
            Some(ChainDialerTarget::Group {
                group_id: "g-hk".to_string(),
            })
        );
        let local_sub = db
            .get_subscription(LOCAL_CHAIN_CLONES_SUB_ID)
            .unwrap()
            .expect("local chain clones sub must exist");
        assert!(local_sub.nodes_locked);
        assert_eq!(local_sub.kind, SubscriptionKind::Migrated);
        assert_eq!(local_sub.url_or_cmd, LOCAL_CHAIN_CLONES_SUB_URL);
        assert!(
            db.get_multi_group("g-tw")
                .unwrap()
                .unwrap()
                .member_node_ids
                .contains(&cloned_res.cloned.id)
        );

        // 4. Local chain clones subscription is protected against unlock, URL edit, merge, and node overwrite.
        assert!(ensure_subscription_nodes_unlocked(&local_sub).is_err());
        assert!(validate_subscription_settings_update_allowed(&local_sub, None, Some(false)).is_err());
        assert!(
            validate_subscription_settings_update_allowed(
                &local_sub,
                Some("https://evil.example/sub"),
                None
            )
            .is_err()
        );
        assert!(
            validate_subscription_settings_update_allowed(&local_sub, None, Some(true)).is_ok()
        );
        assert!(validate_merge_subscriptions_allowed(LOCAL_CHAIN_CLONES_SUB_ID, "sub-up").is_err());
        assert!(validate_merge_subscriptions_allowed("sub-up", LOCAL_CHAIN_CLONES_SUB_ID).is_err());

        // 5. Rename & delete only allow LOCAL_CHAIN_CLONES_SUB_ID nodes (protect upstream nodes).
        assert!(rename_local_clone_node_in_storage(&db, "tw-1", "改名上游").is_err());
        assert!(delete_local_clone_node_in_storage(&db, "tw-1").is_err());

        let (old_name, renamed) =
            rename_local_clone_node_in_storage(&db, &cloned_res.cloned.id, "台湾香港三跳")
                .expect("rename cloned node");
        assert_eq!(old_name, "台湾落地 01 [链式]");
        assert!(renamed);
        let reloaded = db.get_node(&cloned_res.cloned.id).unwrap().unwrap();
        assert_eq!(reloaded.name, "台湾香港三跳");
        assert_eq!(
            reloaded.raw_config.get("name").and_then(|v| v.as_str()),
            Some("台湾香港三跳")
        );

        // Bind tw-1 -> cloned node, then delete cloned node and verify reference cleanup.
        set_nodes_chain_proxy_in_storage(
            &db,
            &["tw-1".to_string()],
            Some(&ChainDialerTarget::Node {
                node_id: cloned_res.cloned.id.clone(),
            }),
        )
        .expect("rebind tw-1 -> cloned");
        let deleted = delete_local_clone_node_in_storage(&db, &cloned_res.cloned.id)
            .expect("delete cloned node");
        assert_eq!(deleted.affected_chain_refs.len(), 1);
        assert_eq!(deleted.affected_chain_refs[0].0, "tw-1");
        assert!(db.get_node(&cloned_res.cloned.id).unwrap().is_none());
        assert_eq!(db.get_node("tw-1").unwrap().unwrap().chain_dialer, None);
        assert!(
            !db.get_multi_group("g-tw")
                .unwrap()
                .unwrap()
                .member_node_ids
                .contains(&cloned_res.cloned.id)
        );

        // 6. Cloning MUST refuse appending into an empty dynamic full-pool group (would shrink pool to 1 node).
        let dyn_pool = MultiGroup {
            id: "g-dyn".to_string(),
            name: "全池动态组".to_string(),
            mode: MultiGroupMode::ConditionalPool,
            member_node_ids: Vec::new(),
            ..Default::default()
        };
        db.upsert_multi_group(&dyn_pool).unwrap();
        let dyn_err = clone_node_with_chain_in_storage(
            &db,
            "tw-1",
            Some("动态组禁加副本"),
            None,
            Some(&["g-dyn".to_string()]),
        )
        .err()
        .expect("must refuse adding cloned node to empty ConditionalPool group");
        assert!(dyn_err.contains("动态全池"));
        assert!(
            db.get_multi_group("g-dyn")
                .unwrap()
                .unwrap()
                .member_node_ids
                .is_empty()
        );

        // 7. Deleting a local clone that is the sole static member of an active chain relay group
        //    MUST be rejected by `validate_group_chain_safety` without mutating SQLite.
        let sole_relay_clone = clone_node_with_chain_in_storage(
            &db,
            "hk-1",
            Some("唯一前置副本"),
            None,
            None,
        )
        .expect("create local relay clone");
        let sole_relay_group = MultiGroup {
            id: "g-sole-relay".to_string(),
            name: "单成员前置组".to_string(),
            member_node_ids: vec![sole_relay_clone.cloned.id.clone()],
            ..Default::default()
        };
        db.upsert_multi_group(&sole_relay_group).unwrap();
        set_nodes_chain_proxy_in_storage(
            &db,
            &["tw-1".to_string()],
            Some(&ChainDialerTarget::Group {
                group_id: "g-sole-relay".to_string(),
            }),
        )
        .expect("bind tw-1 -> g-sole-relay");

        let del_sole_err = delete_local_clone_node_in_storage(&db, &sole_relay_clone.cloned.id)
            .err()
            .expect("must refuse deleting sole static member of an active chain relay group");
        assert!(del_sole_err.contains("前置多选组"));
        assert!(db.get_node(&sole_relay_clone.cloned.id).unwrap().is_some());

        // Clearing the upstream chain reference allows deleting the clone cleanly, and rollback
        // restores both the deleted node and its group membership.
        set_nodes_chain_proxy_in_storage(&db, &["tw-1".to_string()], None).unwrap();
        let deleted_sole = delete_local_clone_node_in_storage(&db, &sole_relay_clone.cloned.id)
            .expect("delete unreferenced relay clone");
        assert!(db.get_node(&sole_relay_clone.cloned.id).unwrap().is_none());
        rollback_delete_local_clone_in_storage(&db, &deleted_sole);
        assert!(db.get_node(&sole_relay_clone.cloned.id).unwrap().is_some());
        assert!(
            db.get_multi_group("g-sole-relay")
                .unwrap()
                .unwrap()
                .member_node_ids
                .contains(&sole_relay_clone.cloned.id)
        );
    }

    #[test]
    fn clone_node_with_chain_strips_legacy_raw_dialer_proxy_keys() {
        let db = Storage::open_in_memory().expect("open in-memory storage");
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-up".to_string(),
            name: "上游订阅".to_string(),
            ..Default::default()
        })
        .unwrap();
        let hk = ProxyNode {
            id: "hk-1".to_string(),
            sub_id: "sub-up".to_string(),
            name: "香港前置 01".to_string(),
            server: "hk1.example.com".to_string(),
            port: 443,
            enabled: true,
            raw_config: serde_json::json!({
                "name": "香港前置 01",
                "type": "trojan",
                "server": "hk1.example.com",
                "port": 443
            }),
            ..Default::default()
        };
        let legacy_src = ProxyNode {
            id: "tw-legacy".to_string(),
            sub_id: "sub-up".to_string(),
            name: "台湾旧链".to_string(),
            server: "tw1.example.com".to_string(),
            port: 443,
            enabled: true,
            raw_config: serde_json::json!({
                "name": "台湾旧链",
                "type": "vless",
                "server": "tw1.example.com",
                "port": 443,
                "dialer-proxy": "香港前置 01",
                "dialer_proxy": "香港前置 01"
            }),
            ..Default::default()
        };
        db.upsert_node(&hk).unwrap();
        db.upsert_node(&legacy_src).unwrap();

        let cloned_direct =
            clone_node_with_chain_in_storage(&db, "tw-legacy", Some("台湾直连副本"), None, None)
                .expect("clone without chain");
        assert!(cloned_direct.cloned.raw_config.get("dialer-proxy").is_none());
        assert!(cloned_direct.cloned.raw_config.get("dialer_proxy").is_none());
        assert!(!cloned_direct.cloned.has_effective_chain_dialer());

        let cloned_rebound = clone_node_with_chain_in_storage(
            &db,
            "tw-legacy",
            Some("台湾新链副本"),
            Some(&ChainDialerTarget::Node {
                node_id: "hk-1".to_string(),
            }),
            None,
        )
        .expect("clone with explicit chain");
        assert!(cloned_rebound.cloned.raw_config.get("dialer-proxy").is_none());
        assert!(cloned_rebound.cloned.raw_config.get("dialer_proxy").is_none());
        assert_eq!(
            cloned_rebound.cloned.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "hk-1".to_string(),
            })
        );
    }

    #[test]
    fn set_nodes_chain_proxy_rollback_restores_legacy_raw_dialer_proxy_losslessly() {
        let mut db = Storage::open_in_memory().expect("open in-memory storage");
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-legacy".to_string(),
            name: "旧式链式订阅".to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: "https://sub.example.invalid/legacy".to_string(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();

        let hk = make_test_node("hk-front", "sub-legacy", "香港前置 01", "203.0.113.10");
        let sg = make_test_node("sg-front", "sub-legacy", "新加坡前置 01", "203.0.113.20");
        let mut tw_legacy = make_test_node("tw-legacy", "sub-legacy", "台湾落地 01", "198.51.100.30");
        tw_legacy.raw_config = serde_json::json!({
            "name": "台湾落地 01",
            "type": "ss",
            "server": "198.51.100.30",
            "port": 443,
            "dialer-proxy": "香港前置 01"
        });
        db.upsert_node(&hk).unwrap();
        db.upsert_node(&sg).unwrap();
        db.upsert_node(&tw_legacy).unwrap();

        // Rebinding a legacy node strips `raw_config["dialer-proxy"]`; rollback must restore both
        // the original `raw_json` and NULL `chain_dialer_target`.
        let snapshots_rebind = set_nodes_chain_proxy_in_storage(
            &db,
            &["tw-legacy".to_string()],
            Some(&ChainDialerTarget::Node {
                node_id: "sg-front".to_string(),
            }),
        )
        .expect("rebind legacy node to sg-front");
        assert_eq!(snapshots_rebind.len(), 1);
        assert_eq!(snapshots_rebind[0].prev_chain_dialer_raw, None);
        assert!(snapshots_rebind[0].prev_raw_json.contains("香港前置 01"));

        let mid = db.get_node("tw-legacy").unwrap().unwrap();
        assert!(mid.raw_config.get("dialer-proxy").is_none());
        assert_eq!(
            mid.chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "sg-front".to_string(),
            })
        );

        db.restore_nodes_chain_dialer_snapshots(&snapshots_rebind)
            .expect("restore rebind rollback snapshot");
        let restored = db.get_node("tw-legacy").unwrap().unwrap();
        assert_eq!(restored.chain_dialer, None);
        assert_eq!(restored.legacy_raw_dialer_proxy(), Some("香港前置 01"));

        // Clearing a legacy node strips `raw_config["dialer-proxy"]` and writes the `"none"`
        // sentinel; rollback must restore the original NULL column and `raw_config["dialer-proxy"]`.
        let snapshots_clear = set_nodes_chain_proxy_in_storage(&db, &["tw-legacy".to_string()], None)
            .expect("clear legacy node chain");
        assert_eq!(snapshots_clear.len(), 1);
        assert_eq!(snapshots_clear[0].prev_chain_dialer_raw, None);
        assert!(
            db.get_node("tw-legacy")
                .unwrap()
                .unwrap()
                .raw_config
                .get("dialer-proxy")
                .is_none()
        );
        // Probe the stored sentinel via a follow-up snapshot before rolling back to the original
        // legacy state.
        let sentinel_probe =
            set_nodes_chain_proxy_in_storage(&db, &["tw-legacy".to_string()], None)
                .expect("probe stored clear sentinel");
        assert_eq!(
            sentinel_probe[0].prev_chain_dialer_raw.as_deref(),
            Some("none")
        );

        db.restore_nodes_chain_dialer_snapshots(&snapshots_clear)
            .expect("restore clear rollback snapshot");
        let restored_after_clear = db.get_node("tw-legacy").unwrap().unwrap();
        assert_eq!(restored_after_clear.chain_dialer, None);
        assert_eq!(
            restored_after_clear.legacy_raw_dialer_proxy(),
            Some("香港前置 01")
        );

        // Confirm the `"none"` sentinel was rolled back to NULL: automatic backfill can now promote
        // the restored legacy binding to `hk-front`.
        let bf = db
            .backfill_legacy_chain_dialers(None)
            .expect("backfill after rollback");
        assert_eq!(bf.backfilled_count, 1);
        assert_eq!(
            db.get_node("tw-legacy").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "hk-front".to_string(),
            })
        );
    }

    #[test]
    fn delete_local_clone_simulation_strips_legacy_raw_dialer_on_cleared_referencer() {
        let db = Storage::open_in_memory().expect("open in-memory storage");
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-up".to_string(),
            name: "上游订阅".to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: "https://sub.example.invalid/feed".to_string(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();

        let hk = make_test_node("hk-1", "sub-up", "香港节点 01", "203.0.113.41");
        db.upsert_node(&hk).unwrap();

        let sole_clone = clone_node_with_chain_in_storage(
            &db,
            "hk-1",
            Some("本地副本 01"),
            None,
            None,
        )
        .expect("create local clone");

        let relay_group = MultiGroup {
            id: "g-sole".to_string(),
            name: "单成员分组".to_string(),
            member_node_ids: vec![sole_clone.cloned.id.clone()],
            ..Default::default()
        };
        db.upsert_multi_group(&relay_group).unwrap();

        // A node whose structured `chain_dialer` targets the soon-to-be-deleted clone while still
        // carrying a stale legacy `raw_config["dialer-proxy"]` pointing at `单成员分组`: clearing
        // its structured target during delete simulation must also strip the stale legacy key so
        // `validate_group_chain_safety` does not fall back to the stale key and emit a false error.
        let mut dirty_landing = make_test_node("tw-dirty", "sub-up", "台湾节点 01", "198.51.100.42");
        dirty_landing.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: sole_clone.cloned.id.clone(),
        });
        dirty_landing.raw_config = serde_json::json!({
            "name": "台湾节点 01",
            "type": "ss",
            "server": "198.51.100.42",
            "port": 443,
            "dialer-proxy": "单成员分组"
        });
        db.upsert_node(&dirty_landing).unwrap();

        let deleted = delete_local_clone_node_in_storage(&db, &sole_clone.cloned.id)
            .expect("delete simulation must strip stale raw dialer-proxy on cleared referencer");
        assert_eq!(deleted.affected_chain_refs.len(), 1);
        assert_eq!(deleted.affected_chain_refs[0].0, "tw-dirty");
        let after = db.get_node("tw-dirty").unwrap().unwrap();
        assert_eq!(after.chain_dialer, None);
        assert!(after.raw_config.get("dialer-proxy").is_none());
    }
}

