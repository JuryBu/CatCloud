use std::collections::HashMap;
use std::collections::HashSet;
use std::path::PathBuf;
use catcloud_core::models::PreAccelRelay;
use catcloud_core::models::ProxyNode;
use catcloud_core::models::SubscriptionKind;
use catcloud_core::models::SubscriptionRecord;
use catcloud_core::share_bundle::ShareBundleExportRequest;
use catcloud_core::share_bundle::ShareBundleManifest;
use catcloud_core::share_bundle::ShareBundlePreview;
use catcloud_core::share_bundle::ShareGroupsBundle;
use catcloud_core::share_bundle::ShareNodeMetaBundle;
use catcloud_core::share_bundle::ShareSyncPrefsBundle;
use catcloud_core::share_bundle::apply_imported_node_meta_into_storage_with_guards;
use catcloud_core::share_bundle::apply_imported_sync_prefs_into_config;
use catcloud_core::share_bundle::backfill_and_audit_imported_chain_cycles_with_baseline;
use catcloud_core::share_bundle::build_share_groups_bundle_with_sync_keys;
use catcloud_core::share_bundle::build_share_node_meta_bundle_with_storage_and_warnings;
use catcloud_core::share_bundle::build_share_sync_prefs_bundle;
use catcloud_core::share_bundle::expand_share_export_closure;
use catcloud_core::share_bundle::export_share_bundle_zip_bytes_full;
use catcloud_core::share_bundle::export_share_bundle_zip_file_full;
use catcloud_core::share_bundle::merge_imported_groups_into_storage_with_sync_keys_and_ambiguity;
use catcloud_core::share_bundle::partition_imported_nodes_with_meta;
use catcloud_core::share_bundle::persist_imported_local_clones_with_guards;
use catcloud_core::share_bundle::preflight_imported_sync_identities;
use catcloud_core::share_bundle::preview_share_bundle_zip_bytes;
use catcloud_core::share_bundle::preview_share_bundle_zip_file;
use catcloud_core::share_bundle::resolve_imported_sync_key_map_with_ambiguity;
use catcloud_core::share_bundle::snapshot_effective_cycle_edges;
use catcloud_core::storage::SubscriptionUpdateMode;
use catcloud_core::subscription::migrator::generate_migration_subscription_id;
use serde::Deserialize;
use serde::Serialize;
use tauri::AppHandle;
use tauri::Emitter;
use tauri::State;
use crate::lan_sync::SyncReceiveSessionDto;
use crate::lan_sync::SyncSendSessionDto;

use crate::commands::core_lifecycle::trigger_reload_if_running;
use crate::commands::nodes_subs_capture::log_legacy_chain_backfill_warnings;
use crate::commands::nodes_subs_capture::parse_subscription_update_mode;
use crate::commands::nodes_subs_capture::remap_active_single_node_id_if_needed;
use crate::commands::preaccel::spawn_refresh_443_entry_geo;
use crate::commands::state::AppState;
use crate::commands::state::prune_node_health_pool_from_db;
use crate::commands::state::sanitize_dialog_filename_stem;
use crate::commands::system_proxy::sync_running_global_preaccel_if_active;
use crate::commands::tray_runtime::emit_config_updated;
use crate::commands::tray_runtime::emit_groups_updated;
use crate::commands::tray_runtime::emit_nodes_updated;
use crate::commands::tray_runtime::emit_relays_updated;
use crate::commands::tray_runtime::format_mihomo_error_for_user;
use crate::commands::tray_runtime::sync_tray_and_window_side_effects;

/// Ensure at least one non-independent, non-chain-only primary business group exists after import
/// so importing an `independent_routing == true` split-routing group onto a fresh device never
/// lets that independent group hijack the global fallback route.
fn ensure_primary_default_group_after_import(
    db: &catcloud_core::storage::Storage,
    route_cfg: Option<&catcloud_core::models::AppConfig>,
    compiled_chain_only_ids: &HashSet<String>,
    backfill_scope: Option<&HashSet<String>>,
) -> catcloud_core::error::CatResult<Option<String>> {
    if let Some(created_id) = db.ensure_default_group_with_route_context_and_backfill_scope(
        route_cfg,
        compiled_chain_only_ids,
        backfill_scope,
    )? {
        return Ok(Some(created_id));
    }

    let all_nodes = db.list_nodes()?;
    let enabled_nodes: Vec<ProxyNode> = all_nodes.iter().filter(|n| n.enabled).cloned().collect();
    if enabled_nodes.is_empty() {
        return Ok(None);
    }

    let groups = db.list_multi_groups()?;
    let chain_only_ids =
        catcloud_core::storage::Storage::chain_only_group_ids(&groups, &enabled_nodes, route_cfg);
    let has_primary_business_candidate = groups.iter().any(|g| {
        let id = g.id.trim();
        !g.independent_routing
            && !chain_only_ids.contains(id)
            && !compiled_chain_only_ids.contains(id)
    });
    if has_primary_business_candidate {
        return Ok(None);
    }

    let new_group_id = format!("grp-{}", uuid::Uuid::new_v4().simple());
    let mut safe_nodes: Vec<ProxyNode> = Vec::with_capacity(enabled_nodes.len());
    for node in &enabled_nodes {
        let probe_group = catcloud_core::models::MultiGroup {
            id: new_group_id.clone(),
            name: "默认路线".to_string(),
            mode: catcloud_core::models::MultiGroupMode::StickyBest,
            member_node_ids: vec![node.id.clone()],
            active_node_id: Some(node.id.clone()),
            independent_routing: false,
            ..Default::default()
        };
        let mut projected_groups = groups.clone();
        projected_groups.push(probe_group.clone());
        if catcloud_core::models::validate_group_chain_safety(
            &all_nodes,
            &projected_groups,
            &probe_group,
        )
        .is_ok()
        {
            safe_nodes.push(node.clone());
        }
    }
    if safe_nodes.is_empty() {
        return Ok(None);
    }

    let member_node_ids: Vec<String> = safe_nodes.iter().map(|n| n.id.clone()).collect();
    let snaps = db
        .get_probe_snapshots_batch(&member_node_ids, None)
        .unwrap_or_default();
    let active_node_id =
        catcloud_core::models::pick_smart_default_node_id(&safe_nodes, Some(&snaps))
            .or_else(|| member_node_ids.first().cloned());
    let default_group = catcloud_core::models::MultiGroup {
        id: new_group_id.clone(),
        name: "默认路线".to_string(),
        mode: catcloud_core::models::MultiGroupMode::StickyBest,
        member_node_ids,
        active_node_id,
        independent_routing: false,
        ..Default::default()
    };
    db.upsert_multi_group_checked_with_backfill_scope(&default_group, backfill_scope)?;
    Ok(Some(new_group_id))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareBundleExportOutcome {
    pub cancelled: bool,
    pub path: Option<String>,
    pub manifest: Option<ShareBundleManifest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareBundlePreviewDto {
    pub zip_path: String,
    pub manifest: ShareBundleManifest,
    pub nodes: Vec<ProxyNode>,
    pub relays: Vec<PreAccelRelay>,
    pub warnings: Vec<String>,
    pub has_readme: bool,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareBundleImportOutcome {
    pub imported_nodes: usize,
    pub imported_relays: usize,
    pub target_sub_id: Option<String>,
    pub target_sub_name: Option<String>,
    pub warnings: Vec<String>,
}


#[tauri::command]
pub async fn export_share_bundle_dialog(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    description: Option<String>,
    node_ids: Vec<String>,
    relay_ids: Vec<String>,
) -> Result<ShareBundleExportOutcome, String> {
    use tauri_plugin_dialog::DialogExt;

    let (
        selected_nodes,
        selected_relays,
        export_groups,
        node_meta,
        node_id_to_sync_key,
        export_warnings,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let all_relays = db.list_preaccel_relays(false).map_err(|e| e.to_string())?;
        let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let node_map: HashMap<&str, &ProxyNode> =
            all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let relay_map: HashMap<&str, &PreAccelRelay> =
            all_relays.iter().map(|r| (r.id.as_str(), r)).collect();

        let mut seen_nodes: HashSet<String> = HashSet::new();
        let mut seed_nodes: Vec<ProxyNode> = Vec::new();
        for id in &node_ids {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen_nodes.insert(trimmed.to_string()) {
                if let Some(node) = node_map.get(trimmed) {
                    seed_nodes.push((*node).clone());
                }
            }
        }

        let mut seen_relays: HashSet<String> = HashSet::new();
        let mut relays_out: Vec<PreAccelRelay> = Vec::new();
        for id in &relay_ids {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen_relays.insert(trimmed.to_string()) {
                if let Some(relay) = relay_map.get(trimmed) {
                    relays_out.push((*relay).clone());
                }
            }
        }
        let (closed_nodes, closed_groups) =
            expand_share_export_closure(&seed_nodes, &all_nodes, &all_groups, false);
        let (meta_bundle, id_to_sk, warnings_out) =
            build_share_node_meta_bundle_with_storage_and_warnings(
                &db,
                &closed_nodes,
                &closed_groups,
            )
            .map_err(|e| e.to_string())?;
        (
            closed_nodes,
            relays_out,
            closed_groups,
            meta_bundle,
            id_to_sk,
            warnings_out,
        )
    };

    if selected_nodes.is_empty() && selected_relays.is_empty() {
        return Err("请至少勾选 1 个节点或 1 条国内中转线路后再导出分享包".to_string());
    }

    let bundle_name = {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            "CatCloud 分享包".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let default_filename = format!(
        "{}.zip",
        sanitize_dialog_filename_stem(&bundle_name, "catcloud-share")
    );

    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("导出猫猫云梯分享包 (.zip)")
        .set_file_name(&default_filename)
        .add_filter("CatCloud 分享包", &["zip"])
        .save_file(move |file_path| {
            let _ = tx.send(file_path);
        });

    let picked = rx.await.map_err(|_| "文件保存已取消".to_string())?;
    let Some(file_path) = picked else {
        return Ok(ShareBundleExportOutcome {
            cancelled: true,
            path: None,
            manifest: None,
            warnings: Vec::new(),
        });
    };
    let mut target_path = file_path
        .into_path()
        .map_err(|e| format!("无法解析所选保存路径：{e}"))?;
    if target_path
        .extension()
        .and_then(|e| e.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("zip"))
    {
        target_path.set_extension("zip");
    }

    let groups_bundle = if export_groups.is_empty() {
        None
    } else {
        let built = build_share_groups_bundle_with_sync_keys(
            &export_groups,
            &selected_nodes,
            &node_id_to_sync_key,
            None,
            None,
        );
        (!built.groups.is_empty()).then_some(built)
    };
    let req = ShareBundleExportRequest {
        name: bundle_name,
        description: description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        nodes: selected_nodes,
        relays: selected_relays,
    };
    let path_for_write = target_path.clone();
    let manifest = tokio::task::spawn_blocking(move || {
        export_share_bundle_zip_file_full(
            &req,
            groups_bundle.as_ref(),
            node_meta.as_ref(),
            None,
            &path_for_write,
        )
    })
    .await
    .map_err(|e| format!("后台导出分享包任务异常中止：{e}"))?
    .map_err(|e| e.to_string())?;

    let path_str = catcloud_core::paths::normalize_os_path(&target_path)
        .display()
        .to_string();
    for w in &export_warnings {
        state.log_app_event("warn", "分享包", w);
    }
    state.log_app_event(
        "info",
        "分享包",
        &format!(
            "已导出分享包（节点 {} 个，国内中转 {} 条）",
            manifest.node_count, manifest.relay_count
        ),
    );
    Ok(ShareBundleExportOutcome {
        cancelled: false,
        path: Some(path_str),
        manifest: Some(manifest),
        warnings: export_warnings,
    })
}


#[tauri::command]
pub async fn pick_and_preview_share_bundle(
    app: AppHandle,
) -> Result<Option<ShareBundlePreviewDto>, String> {
    use tauri_plugin_dialog::DialogExt;

    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("选择猫猫云梯分享包 (.zip)")
        .add_filter("CatCloud 分享包", &["zip"])
        .pick_file(move |file_path| {
            let _ = tx.send(file_path);
        });

    let picked = rx.await.map_err(|_| "文件选择已取消".to_string())?;
    let Some(file_path) = picked else {
        return Ok(None);
    };
    let zip_path_buf = file_path
        .into_path()
        .map_err(|e| format!("无法获取所选分享包路径：{e}"))?;
    let zip_path_str = catcloud_core::paths::normalize_os_path(&zip_path_buf)
        .display()
        .to_string();
    let preview = tokio::task::spawn_blocking(move || preview_share_bundle_zip_file(&zip_path_buf))
        .await
        .map_err(|e| format!("解析分享包任务异常中止：{e}"))?
        .map_err(|e| e.to_string())?;

    // Redact plaintext credentials and server addresses before crossing IPC into WebView preview;
    // `import_share_bundle` re-parses the verified archive on disk using the selected IDs.
    let redacted_nodes: Vec<ProxyNode> = preview
        .nodes
        .iter()
        .map(catcloud_core::sanitize::redact_node_for_readonly)
        .collect();
    let redacted_relays: Vec<PreAccelRelay> = preview
        .relays
        .iter()
        .map(catcloud_core::sanitize::redact_relay_for_readonly)
        .collect();

    Ok(Some(ShareBundlePreviewDto {
        zip_path: zip_path_str,
        manifest: preview.manifest,
        nodes: redacted_nodes,
        relays: redacted_relays,
        warnings: preview.warnings,
        has_readme: preview.has_readme,
    }))
}


#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn import_share_bundle(
    app: AppHandle,
    state: State<'_, AppState>,
    zip_path: String,
    selected_node_ids: Vec<String>,
    selected_relay_ids: Vec<String>,
    target_sub_id: Option<String>,
    new_sub_name: Option<String>,
    update_mode: Option<String>,
) -> Result<ShareBundleImportOutcome, String> {
    let trimmed_zip = zip_path.trim().to_string();
    if trimmed_zip.is_empty() {
        return Err("分享包文件路径不能为空".to_string());
    }
    let path_for_read = PathBuf::from(&trimmed_zip);
    let preview = tokio::task::spawn_blocking(move || preview_share_bundle_zip_file(&path_for_read))
        .await
        .map_err(|e| format!("解析分享包任务异常中止：{e}"))?
        .map_err(|e| e.to_string())?;

    let node_filter: HashSet<&str> = selected_node_ids
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let relay_filter: HashSet<&str> = selected_relay_ids
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let (regular_pairs, clone_pairs) =
        partition_imported_nodes_with_meta(&preview, Some(&node_filter));
    let chosen_relays: Vec<PreAccelRelay> = preview
        .relays
        .iter()
        .filter(|r| relay_filter.contains(r.id.as_str()))
        .cloned()
        .collect();

    if regular_pairs.is_empty() && clone_pairs.is_empty() && chosen_relays.is_empty() {
        return Err("请至少勾选 1 个节点或 1 条国内中转线路后再导入".to_string());
    }

    let existing_target_id = target_sub_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let parsed_update_mode = if existing_target_id.is_some() {
        Some(parse_subscription_update_mode(
            update_mode.as_deref().unwrap_or("merge_dedup"),
        )?)
    } else {
        None
    };

    let _cfg_guard = state.config_transition_lock.lock().await;
    let mut warnings = preview.warnings.clone();
    let cfg_snapshot = state.clone_config();
    let (_, topology) = state.routing_snapshot();

    // Execute every SQLite mutation under a single `state.storage.lock()` + single atomic
    // `SAVEPOINT` transaction so concurrent hot-reloads never observe half-written clones without
    // `chain_dialer` and any mid-import failure rolls back cleanly with zero partial writes.
    let (
        imported_nodes,
        imported_relays,
        imported_groups_from_share,
        resolved_sub_id,
        resolved_sub_name,
        id_remap,
        backfill_warnings,
        tx_warnings,
        created_default_group_id,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        db.run_atomic_import_transaction(|| -> catcloud_core::error::CatResult<_> {
            let initial_cycle_edges = snapshot_effective_cycle_edges(&db)?;
            let mut tx_warnings: Vec<String> = Vec::new();
            let mut push_warn = |msg: String| {
                if !tx_warnings.contains(&msg) {
                    tx_warnings.push(msg);
                }
            };

            // Transaction-scoped pre-write identity, sidecar conflict, and ambiguity audit
            // BEFORE creating subscriptions or mutating any ordinary/cloned node row.
            let preflight = preflight_imported_sync_identities(
                &db,
                preview.node_meta.as_ref(),
                &regular_pairs,
                &clone_pairs,
                existing_target_id.as_deref(),
                parsed_update_mode,
            )?;
            let mut ambiguous_sync_keys = preflight.ambiguous_sync_keys;
            let allowed_regular_pairs = preflight.allowed_regular_pairs;
            let allowed_clone_pairs = preflight.allowed_clone_pairs;
            let allowed_regular_nodes: Vec<ProxyNode> = allowed_regular_pairs
                .iter()
                .map(|(n, _)| n.clone())
                .collect();
            for w in preflight.warnings {
                push_warn(w);
            }

            let mut imported_nodes: usize = 0;
            let mut resolved_sub_id: Option<String> = None;
            let mut resolved_sub_name: Option<String> = None;
            let mut id_remap: HashMap<String, String> = HashMap::new();
            let mut written_node_ids: HashMap<String, String> = HashMap::new();
            let mut authoritative_written_ids: HashSet<String> = HashSet::new();
            let mut backfill_warnings: Vec<String> = Vec::new();
            let empty_backfill_scope: HashSet<String> = HashSet::new();

            if !preflight.skip_regular_subscription_write && !allowed_regular_nodes.is_empty() {
                if let Some(ref tid) = existing_target_id {
                    let mode = parsed_update_mode.unwrap_or(SubscriptionUpdateMode::MergeDedup);
                    let res = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                        tid,
                        &allowed_regular_nodes,
                        mode,
                        &preflight.preserved_target_sub_node_ids,
                        &preflight.protected_readonly_target_sub_node_ids,
                    )?;
                    let sub_name = db.get_subscription(tid).ok().flatten().map(|s| s.name);
                    imported_nodes = res.written_local_ids.len();
                    id_remap = res.id_remap;
                    written_node_ids = res.written_node_ids_by_incoming_id;
                    for lid in &res.written_local_ids {
                        let trimmed = lid.trim();
                        if !trimmed.is_empty() {
                            authoritative_written_ids.insert(trimmed.to_string());
                        }
                    }
                    backfill_warnings = res.backfill_warnings;
                    resolved_sub_id = Some(tid.clone());
                    resolved_sub_name = sub_name;
                } else {
                    let sub_name = new_sub_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            let manifest_name = preview.manifest.name.trim();
                            if manifest_name.is_empty() {
                                "分享包导入".to_string()
                            } else {
                                manifest_name.to_string()
                            }
                        });
                    let sub_id =
                        generate_migration_subscription_id().replacen("migrated-", "share-", 1);
                    let sub_rec = SubscriptionRecord {
                        id: sub_id.clone(),
                        name: sub_name.clone(),
                        kind: SubscriptionKind::Migrated,
                        url_or_cmd: "local://share-bundle".to_string(),
                        last_ok_at: Some(chrono::Utc::now().to_rfc3339()),
                        enabled: true,
                        ..SubscriptionRecord::default()
                    };
                    db.upsert_subscription(&sub_rec)?;
                    let res = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                        &sub_id,
                        &allowed_regular_nodes,
                        SubscriptionUpdateMode::ReplaceLatest,
                        &HashSet::new(),
                        &preflight.protected_readonly_target_sub_node_ids,
                    )?;
                    imported_nodes = res.total_count;
                    id_remap = res.id_remap;
                    written_node_ids = res.written_node_ids_by_incoming_id;
                    for lid in &res.written_local_ids {
                        let trimmed = lid.trim();
                        if !trimmed.is_empty() {
                            authoritative_written_ids.insert(trimmed.to_string());
                        }
                    }
                    backfill_warnings = res.backfill_warnings;
                    resolved_sub_id = Some(sub_id);
                    resolved_sub_name = Some(sub_name);
                }
            }

            let mut clone_sync_key_map: HashMap<String, String> = HashMap::new();
            if !allowed_clone_pairs.is_empty() {
                let clone_res = persist_imported_local_clones_with_guards(
                    &db,
                    &allowed_clone_pairs,
                    &ambiguous_sync_keys,
                    &preflight.protected_readonly_target_sub_node_ids,
                )?;
                imported_nodes += clone_res.persisted_count;
                authoritative_written_ids.extend(clone_res.written_clone_ids);
                clone_sync_key_map = clone_res.sync_key_to_node_id;
                for w in clone_res.warnings {
                    push_warn(w);
                }
            }

            let mut imported_relays: usize = 0;
            if !chosen_relays.is_empty() {
                let (count, relay_warnings) =
                    catcloud_core::preaccel::import_relays_dedup_into_storage(&db, chosen_relays)?;
                imported_relays = count;
                for w in relay_warnings {
                    push_warn(w);
                }
            }

            let mut imported_groups_from_share: usize = 0;
            if (imported_nodes > 0 || resolved_sub_id.is_some())
                && (preview.groups_bundle.is_some() || preview.node_meta.is_some())
            {
                let (sync_key_map, resolve_warns) = resolve_imported_sync_key_map_with_ambiguity(
                    &db,
                    &allowed_regular_pairs,
                    &written_node_ids,
                    resolved_sub_id.as_deref(),
                    &clone_sync_key_map,
                    &mut ambiguous_sync_keys,
                )?;
                for w in resolve_warns {
                    push_warn(w);
                }
                if let Some(ref gb) = preview.groups_bundle {
                    let (g_count, g_warnings) =
                        merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
                            &db,
                            gb,
                            &sync_key_map,
                            &ambiguous_sync_keys,
                            Some(&empty_backfill_scope),
                        )?;
                    imported_groups_from_share = g_count;
                    for w in g_warnings {
                        push_warn(w);
                    }
                }
                if imported_nodes > 0 {
                    if let Some(ref nm) = preview.node_meta {
                        let (_, meta_warnings) = apply_imported_node_meta_into_storage_with_guards(
                            &db,
                            nm,
                            &sync_key_map,
                            &ambiguous_sync_keys,
                            &preflight.protected_readonly_target_sub_node_ids,
                        )?;
                        for w in meta_warnings {
                            push_warn(w);
                        }
                    }
                }
            }

            // Scoped legacy backfill + final `UnifiedRoutingGraph` cycle audit strictly over
            // authoritative written local node IDs (never scanning unrelated old subscriptions).
            if !authoritative_written_ids.is_empty() {
                let audit_warns = backfill_and_audit_imported_chain_cycles_with_baseline(
                    &db,
                    &authoritative_written_ids,
                    &initial_cycle_edges,
                )?;
                for w in audit_warns {
                    if !backfill_warnings.contains(&w) {
                        backfill_warnings.push(w);
                    }
                }
            }

            let created_default_group_id =
                if imported_nodes > 0 || imported_groups_from_share > 0 {
                    let created_id = ensure_primary_default_group_after_import(
                        &db,
                        Some(&cfg_snapshot),
                        &topology.chain_only_group_ids,
                        Some(&empty_backfill_scope),
                    )?;
                    if created_id.is_some() && !authoritative_written_ids.is_empty() {
                        let post_def_warns = backfill_and_audit_imported_chain_cycles_with_baseline(
                            &db,
                            &authoritative_written_ids,
                            &initial_cycle_edges,
                        )?;
                        for w in post_def_warns {
                            if !backfill_warnings.contains(&w) {
                                backfill_warnings.push(w);
                            }
                        }
                    }
                    created_id
                } else {
                    None
                };

            let final_cycle_edges = snapshot_effective_cycle_edges(&db)?;
            if final_cycle_edges
                .difference(&initial_cycle_edges)
                .next()
                .is_some()
            {
                return Err(catcloud_core::error::CatError::Validation(
                    "检测到本次导入引发路由依赖变化并新增有效循环边，已自动回滚本次导入以保护既有路由拓扑"
                        .into(),
                ));
            }

            Ok((
                imported_nodes,
                imported_relays,
                imported_groups_from_share,
                resolved_sub_id,
                resolved_sub_name,
                id_remap,
                backfill_warnings,
                tx_warnings,
                created_default_group_id,
            ))
        })
        .map_err(|e| e.to_string())?
    };

    for w in tx_warnings {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    }
    if !backfill_warnings.is_empty() {
        log_legacy_chain_backfill_warnings(&state, "导入分享包", &backfill_warnings);
        for w in backfill_warnings {
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
    }

    let created_default_group = if let Some(target_gid) = created_default_group_id {
        let mut next_cfg = state.clone_config();
        next_cfg.active_group_id = Some(target_gid);
        let _ = state.persist_non_preaccel_config(&next_cfg);
        true
    } else {
        false
    };
    let has_any_change = imported_nodes > 0
        || imported_relays > 0
        || imported_groups_from_share > 0
        || created_default_group;
    if !has_any_change {
        let level = if warnings.is_empty() { "info" } else { "warn" };
        let detail = if warnings.is_empty() {
            "分享包导入已跳过（0 项变更）"
        } else {
            "分享包导入已跳过/已拒写（0 项变更）"
        };
        state.log_app_event(level, "分享包", detail);
        return Ok(ShareBundleImportOutcome {
            imported_nodes,
            imported_relays,
            target_sub_id: resolved_sub_id,
            target_sub_name: resolved_sub_name,
            warnings,
        });
    }
    if imported_nodes > 0 {
        let _ = remap_active_single_node_id_if_needed(&state, &id_remap)?;
        prune_node_health_pool_from_db(&state);
    }
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected {
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            warnings.push(format!("已导入数据，但热重载核心配置未通过：{detail}"));
        }
    }
    let latest_cfg = state.snapshot_config();
    if imported_relays > 0 {
        sync_running_global_preaccel_if_active(&state, &latest_cfg).await;
    }
    state.log_app_event(
        "info",
        "分享包",
        &format!(
            "已从分享包导入节点 {} 个、国内中转 {} 条",
            imported_nodes, imported_relays
        ),
    );
    emit_config_updated(&app, &latest_cfg);
    if imported_nodes > 0 {
        emit_nodes_updated(&app);
    }
    if resolved_sub_id.is_some() {
        let _ = app.emit(crate::commands::state::EVENT_SUBSCRIPTIONS_UPDATED, ());
    }
    if imported_groups_from_share > 0 || created_default_group {
        emit_groups_updated(&app);
    }
    if imported_relays > 0 {
        emit_relays_updated(&app);
    }
    sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
    if imported_nodes > 0 && latest_cfg.preaccel.enabled {
        spawn_refresh_443_entry_geo(&app, false);
    }

    Ok(ShareBundleImportOutcome {
        imported_nodes,
        imported_relays,
        target_sub_id: resolved_sub_id,
        target_sub_name: resolved_sub_name,
        warnings,
    })
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEncryptedFileExportDto {
    pub cancelled: bool,
    pub path: Option<String>,
    pub fingerprint: String,
    pub key_uri: String,
    pub qr_svg: String,
    pub payload_bytes: usize,
    pub node_count: usize,
    pub relay_count: usize,
    pub group_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPreviewDto {
    pub pending_token: String,
    pub fingerprint: String,
    pub group_count: usize,
    pub group_names: Vec<String>,
    pub preview: ShareBundlePreviewDto,
}


fn collect_sync_export_payload(
    state: &AppState,
    name: String,
    description: Option<String>,
    node_ids: Vec<String>,
    relay_ids: Vec<String>,
    include_groups: Option<bool>,
) -> Result<
    (
        ShareBundleExportRequest,
        Option<ShareGroupsBundle>,
        Option<ShareNodeMetaBundle>,
        Option<ShareSyncPrefsBundle>,
        Vec<String>,
    ),
    String,
> {
    let want_groups = include_groups.unwrap_or(true);
    let (
        selected_nodes,
        selected_relays,
        export_groups,
        node_meta,
        node_id_to_sync_key,
        export_warnings,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let all_relays = db.list_preaccel_relays(false).map_err(|e| e.to_string())?;
        let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let node_map: HashMap<&str, &ProxyNode> =
            all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let relay_map: HashMap<&str, &PreAccelRelay> =
            all_relays.iter().map(|r| (r.id.as_str(), r)).collect();

        let mut seen_nodes: HashSet<String> = HashSet::new();
        let mut seed_nodes: Vec<ProxyNode> = Vec::new();
        for id in &node_ids {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen_nodes.insert(trimmed.to_string()) {
                if let Some(node) = node_map.get(trimmed) {
                    seed_nodes.push((*node).clone());
                }
            }
        }

        let mut seen_relays: HashSet<String> = HashSet::new();
        let mut relays_out: Vec<PreAccelRelay> = Vec::new();
        for id in &relay_ids {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen_relays.insert(trimmed.to_string()) {
                if let Some(relay) = relay_map.get(trimmed) {
                    relays_out.push((*relay).clone());
                }
            }
        }

        let (closed_nodes, closed_groups) =
            expand_share_export_closure(&seed_nodes, &all_nodes, &all_groups, want_groups);
        let (meta_bundle, id_to_sk, warnings_out) =
            build_share_node_meta_bundle_with_storage_and_warnings(
                &db,
                &closed_nodes,
                &closed_groups,
            )
            .map_err(|e| e.to_string())?;
        (
            closed_nodes,
            relays_out,
            closed_groups,
            meta_bundle,
            id_to_sk,
            warnings_out,
        )
    };

    if selected_nodes.is_empty() && selected_relays.is_empty() {
        return Err("请至少勾选 1 个节点或 1 条国内中转线路后再发起跨设备同步".to_string());
    }

    for w in &export_warnings {
        state.log_app_event("warn", "跨设备同步", w);
    }

    let cfg = state.snapshot_config();
    let groups_bundle = if !export_groups.is_empty() {
        let built = build_share_groups_bundle_with_sync_keys(
            &export_groups,
            &selected_nodes,
            &node_id_to_sync_key,
            want_groups.then_some(cfg.active_group_id.as_deref()).flatten(),
            want_groups.then_some(cfg.route_mode.as_str()),
        );
        if built.groups.is_empty() {
            None
        } else {
            Some(built)
        }
    } else {
        None
    };
    let sync_prefs = build_share_sync_prefs_bundle(&cfg, &selected_relays);

    let bundle_name = {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            "CatCloud 跨设备同步包".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let req = ShareBundleExportRequest {
        name: bundle_name,
        description: description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        nodes: selected_nodes,
        relays: selected_relays,
    };

    Ok((req, groups_bundle, node_meta, sync_prefs, export_warnings))
}


pub(in crate::commands) fn build_redacted_sync_preview_dto(
    pending_token: String,
    fingerprint: String,
    zip_label: String,
    preview: ShareBundlePreview,
) -> SyncPreviewDto {
    let group_names: Vec<String> = preview
        .groups_bundle
        .as_ref()
        .map(|gb| gb.groups.iter().map(|g| g.name.clone()).collect())
        .unwrap_or_default();
    let group_count = group_names.len();
    let redacted_nodes: Vec<ProxyNode> = preview
        .nodes
        .iter()
        .map(catcloud_core::sanitize::redact_node_for_readonly)
        .collect();
    let redacted_relays: Vec<PreAccelRelay> = preview
        .relays
        .iter()
        .map(catcloud_core::sanitize::redact_relay_for_readonly)
        .collect();

    SyncPreviewDto {
        pending_token,
        fingerprint,
        group_count,
        group_names,
        preview: ShareBundlePreviewDto {
            zip_path: zip_label,
            manifest: preview.manifest,
            nodes: redacted_nodes,
            relays: redacted_relays,
            warnings: preview.warnings,
            has_readme: preview.has_readme,
        },
    }
}


fn parse_ccsync_raw_key_material(raw: &str) -> Result<([u8; catcloud_core::sync::KEY_LEN], Option<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请先输入 .ccsync 解密密钥（file_key 链接或 32 字节 Base64 密钥）".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("catcloud://") || lower.starts_with("catcloud-sync://") {
        let parsed = catcloud_core::sync::parse_sync_uri(trimmed)
            .map_err(|e| format!("无法解析文件密钥链接：{e}"))?;
        if parsed.role != catcloud_core::sync::SyncRole::FileKey {
            return Err(format!(
                "所提供的链接类型为「{}」，解密 .ccsync 文件需要 role=file_key 密钥链接或 32 字节 Base64 密钥",
                parsed.role.as_str()
            ));
        }
        return Ok((parsed.key, parsed.fingerprint));
    }

    let decoded = catcloud_core::sync::decode_base64_flex(trimmed)
        .map_err(|e| format!("解密密钥格式无效（既不是 file_key 链接也不是有效 Base64）：{e}"))?;
    if decoded.len() != catcloud_core::sync::KEY_LEN {
        return Err(format!(
            "解密密钥长度无效（需 32 字节，实际 {} 字节）",
            decoded.len()
        ));
    }
    let mut key = [0u8; catcloud_core::sync::KEY_LEN];
    key.copy_from_slice(&decoded);
    Ok((key, None))
}


pub(in crate::commands) fn open_ccsync_envelope_bytes(
    raw_bytes: &[u8],
    secret_input: Option<&str>,
    pin: Option<&str>,
) -> Result<Vec<u8>, String> {
    let header = catcloud_core::sync::inspect_envelope_header(raw_bytes)
        .map_err(|e| format!("无效的 .ccsync 加密同步文件：{e}"))?;
    match header.kdf_mode {
        catcloud_core::sync::KDF_MODE_RAW_KEY => {
            let secret_str = secret_input
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "请先输入 .ccsync 解密密钥（file_key 链接或 32 字节 Base64 密钥）".to_string()
                })?;
            let (key, expected_fp) = parse_ccsync_raw_key_material(secret_str)?;
            let zip_bytes = catcloud_core::sync::open_with_key(raw_bytes, &key)
                .map_err(|e| format!("解密 .ccsync 文件失败（请核对密钥是否匹配）：{e}"))?;
            if let Some(fp) = expected_fp {
                let actual_fp = catcloud_core::sync::plaintext_fingerprint(&zip_bytes);
                if actual_fp != fp {
                    return Err(format!(
                        ".ccsync 文件内容指纹校验不匹配（期望 {fp}，实际 {actual_fp}）"
                    ));
                }
            }
            Ok(zip_bytes)
        }
        catcloud_core::sync::KDF_MODE_PBKDF2_SHA256 => {
            let password = pin
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| secret_input.map(str::trim).filter(|s| !s.is_empty()))
                .ok_or_else(|| "该 .ccsync 文件使用口令加密，请输入解密口令".to_string())?;
            catcloud_core::sync::open_with_password(raw_bytes, password)
                .map_err(|e| format!("口令解密 .ccsync 文件失败：{e}"))
        }
        other => Err(format!("不支持的 .ccsync 加密模式：0x{other:02x}")),
    }
}


fn write_bytes_atomic(target_path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;

    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建目标目录失败：{e}"))?;
        }
    }
    let parent_dir = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let tmp_path = parent_dir.join(format!(".catcloud-sync-{}.tmp", uuid::Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.flush()?;
        let _ = f.sync_all();
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("写入临时同步文件失败：{err}"));
    }

    if let Err(_err) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::remove_file(target_path);
        if let Err(err2) = std::fs::rename(&tmp_path, target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("原子落盘同步文件失败：{err2}"));
        }
    }
    Ok(())
}


#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn start_sync_send_session(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    description: Option<String>,
    node_ids: Vec<String>,
    relay_ids: Vec<String>,
    include_groups: Option<bool>,
    custom_endpoint: Option<String>,
    ttl_sec: Option<u64>,
    allow_multiple: Option<bool>,
) -> Result<SyncSendSessionDto, String> {
    let (req, groups_bundle, node_meta, sync_prefs, _export_warnings) =
        collect_sync_export_payload(
            &state,
            name,
            description,
            node_ids,
            relay_ids,
            include_groups,
        )?;
    let group_count = groups_bundle.as_ref().map_or(0, |g| g.groups.len());

    let (zip_bytes, manifest) = tokio::task::spawn_blocking(move || {
        export_share_bundle_zip_bytes_full(
            &req,
            groups_bundle.as_ref(),
            node_meta.as_ref(),
            sync_prefs.as_ref(),
        )
    })
    .await
    .map_err(|e| format!("打包跨设备同步数据失败：{e}"))?
    .map_err(|e| e.to_string())?;

    let dto = state
        .lan_sync
        .start_send_session(
            app,
            zip_bytes,
            custom_endpoint,
            ttl_sec,
            allow_multiple.unwrap_or(false),
        )
        .await?;

    state.log_app_event(
        "info",
        "跨设备同步",
        &format!(
            "已启动局域网发送会话（节点 {} 个，国内中转 {} 条，多选组 {} 个，端口 {}）",
            manifest.node_count, manifest.relay_count, group_count, dto.port
        ),
    );
    Ok(dto)
}


#[tauri::command]
pub async fn cancel_sync_send_session(
    state: State<'_, AppState>,
    session_id: Option<String>,
) -> Result<bool, String> {
    let cancelled = state
        .lan_sync
        .cancel_send_session(session_id.as_deref())
        .await;
    if cancelled {
        state.log_app_event("info", "跨设备同步", "已关闭局域网发送同步会话");
    }
    Ok(cancelled)
}


#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn export_encrypted_sync_file(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    description: Option<String>,
    node_ids: Vec<String>,
    relay_ids: Vec<String>,
    include_groups: Option<bool>,
) -> Result<SyncEncryptedFileExportDto, String> {
    use tauri_plugin_dialog::DialogExt;

    let (req, groups_bundle, node_meta, sync_prefs, export_warnings) =
        collect_sync_export_payload(
            &state,
            name,
            description,
            node_ids,
            relay_ids,
            include_groups,
        )?;
    let group_count = groups_bundle.as_ref().map_or(0, |g| g.groups.len());
    let default_filename = format!(
        "{}.ccsync",
        sanitize_dialog_filename_stem(&req.name, "catcloud-sync")
    );

    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("导出端到端加密同步文件 (.ccsync)")
        .set_file_name(&default_filename)
        .add_filter("CatCloud 加密同步包", &["ccsync"])
        .save_file(move |file_path| {
            let _ = tx.send(file_path);
        });

    let picked = rx.await.map_err(|_| "文件保存已取消".to_string())?;
    let Some(file_path) = picked else {
        return Ok(SyncEncryptedFileExportDto {
            cancelled: true,
            path: None,
            fingerprint: String::new(),
            key_uri: String::new(),
            qr_svg: String::new(),
            payload_bytes: 0,
            node_count: 0,
            relay_count: 0,
            group_count: 0,
            warnings: Vec::new(),
        });
    };

    let mut target_path = file_path
        .into_path()
        .map_err(|e| format!("无法解析所选保存路径：{e}"))?;
    if target_path
        .extension()
        .and_then(|e| e.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("ccsync"))
    {
        target_path.set_extension("ccsync");
    }

    let path_for_write = target_path.clone();
    let export_res = tokio::task::spawn_blocking(move || -> Result<(ShareBundleManifest, String, String, String, usize), String> {
        let (zip_bytes, manifest) = export_share_bundle_zip_bytes_full(
            &req,
            groups_bundle.as_ref(),
            node_meta.as_ref(),
            sync_prefs.as_ref(),
        )
        .map_err(|e| e.to_string())?;
        let fingerprint = catcloud_core::sync::plaintext_fingerprint(&zip_bytes);
        let key = catcloud_core::sync::generate_random_key()
            .map_err(|e| format!("生成加密同步密钥失败：{e}"))?;
        let envelope = catcloud_core::sync::seal_with_key(&zip_bytes, &key, "")
            .map_err(|e| format!("加密同步包失败：{e}"))?;
        write_bytes_atomic(&path_for_write, &envelope)?;
        let key_uri = catcloud_core::sync::format_sync_uri(&catcloud_core::sync::SyncUri {
            role: catcloud_core::sync::SyncRole::FileKey,
            endpoint: None,
            hosts: Vec::new(),
            port: None,
            sid: None,
            url: None,
            fingerprint: Some(fingerprint.clone()),
            key,
        })
        .map_err(|e| format!("生成解密密钥链接失败：{e}"))?;
        let qr_svg = catcloud_core::sync::render_qr_svg(&key_uri)
            .map_err(|e| format!("生成密钥二维码失败：{e}"))?;
        Ok((manifest, fingerprint, key_uri, qr_svg, envelope.len()))
    })
    .await
    .map_err(|e| format!("后台导出加密同步文件任务异常中止：{e}"))??;

    let (manifest, fingerprint, key_uri, qr_svg, payload_bytes) = export_res;
    let path_str = catcloud_core::paths::normalize_os_path(&target_path)
        .display()
        .to_string();
    state.log_app_event(
        "info",
        "跨设备同步",
        &format!(
            "已导出加密同步文件（节点 {} 个，国内中转 {} 条，多选组 {} 个，指纹 {}）",
            manifest.node_count, manifest.relay_count, group_count, fingerprint
        ),
    );

    Ok(SyncEncryptedFileExportDto {
        cancelled: false,
        path: Some(path_str),
        fingerprint,
        key_uri,
        qr_svg,
        payload_bytes,
        node_count: manifest.node_count,
        relay_count: manifest.relay_count,
        group_count,
        warnings: export_warnings,
    })
}


#[tauri::command]
pub async fn start_sync_receive_listener(
    app: AppHandle,
    state: State<'_, AppState>,
    custom_endpoint: Option<String>,
    ttl_sec: Option<u64>,
    allow_multiple: Option<bool>,
) -> Result<SyncReceiveSessionDto, String> {
    let dto = state
        .lan_sync
        .start_receive_listener(
            app,
            custom_endpoint,
            ttl_sec,
            allow_multiple.unwrap_or(false),
        )
        .await?;
    state.log_app_event(
        "info",
        "跨设备同步",
        &format!("已开启局域网接收同步监听（端口 {}）", dto.port),
    );
    Ok(dto)
}


#[tauri::command]
pub async fn cancel_sync_receive_session(
    state: State<'_, AppState>,
    session_id: Option<String>,
) -> Result<bool, String> {
    let cancelled = state
        .lan_sync
        .cancel_receive_session(session_id.as_deref())
        .await;
    if cancelled {
        state.log_app_event("info", "跨设备同步", "已关闭局域网接收同步监听");
    }
    Ok(cancelled)
}


#[tauri::command]
pub async fn preview_sync_source(
    app: AppHandle,
    state: State<'_, AppState>,
    source_input: Option<String>,
    pin: Option<String>,
    pending_token: Option<String>,
    pick_ccsync_file: Option<bool>,
) -> Result<Option<SyncPreviewDto>, String> {
    if let Some(tok) = pending_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (preview, fingerprint) = state
            .lan_sync
            .clone_pending_preview(tok)
            .ok_or_else(|| "待导入的同步包已过期或已被处理，请重新发起同步".to_string())?;
        return Ok(Some(build_redacted_sync_preview_dto(
            tok.to_string(),
            fingerprint,
            "sync://pending".to_string(),
            preview,
        )));
    }

    if pick_ccsync_file == Some(true) {
        use std::io::Read as _;
        use tauri_plugin_dialog::DialogExt;

        let (tx, rx) = tokio::sync::oneshot::channel();
        app.dialog()
            .file()
            .set_title("选择端到端加密同步文件 (.ccsync)")
            .add_filter("CatCloud 加密同步包", &["ccsync"])
            .pick_file(move |file_path| {
                let _ = tx.send(file_path);
            });

        let picked = rx.await.map_err(|_| "文件选择已取消".to_string())?;
        let Some(file_path) = picked else {
            return Ok(None);
        };
        let ccsync_path = file_path
            .into_path()
            .map_err(|e| format!("无法获取所选同步文件路径：{e}"))?;
        let display_label = catcloud_core::sanitize::redact_path_for_display(
            &catcloud_core::paths::normalize_os_path(&ccsync_path)
                .display()
                .to_string(),
        );
        let secret_owned = source_input.clone();
        let pin_owned = pin.clone();

        let (zip_bytes, preview, fingerprint) = tokio::task::spawn_blocking(
            move || -> Result<(Vec<u8>, ShareBundlePreview, String), String> {
                let meta = std::fs::metadata(&ccsync_path)
                    .map_err(|e| format!("无法读取同步文件信息：{e}"))?;
                if !meta.is_file() {
                    return Err("所选路径不是有效的 .ccsync 文件".to_string());
                }
                let max_bytes = catcloud_core::sync::MAX_SYNC_ENVELOPE_BYTES as u64;
                if meta.len() > max_bytes {
                    return Err(format!(
                        ".ccsync 文件大小（{} 字节）超过 17 MiB 安全上限",
                        meta.len()
                    ));
                }
                let file = std::fs::File::open(&ccsync_path)
                    .map_err(|e| format!("打开 .ccsync 文件失败：{e}"))?;
                let mut raw = Vec::with_capacity(meta.len().min(max_bytes) as usize);
                file.take(max_bytes.saturating_add(1))
                    .read_to_end(&mut raw)
                    .map_err(|e| format!("读取 .ccsync 文件失败：{e}"))?;
                if (raw.len() as u64) > max_bytes {
                    return Err(".ccsync 文件内容超过 17 MiB 安全上限".to_string());
                }
                let zip_bytes =
                    open_ccsync_envelope_bytes(&raw, secret_owned.as_deref(), pin_owned.as_deref())?;
                let fingerprint = catcloud_core::sync::plaintext_fingerprint(&zip_bytes);
                let preview = preview_share_bundle_zip_bytes(&zip_bytes)
                    .map_err(|e| format!("解析同步包内容失败：{e}"))?;
                Ok((zip_bytes, preview, fingerprint))
            },
        )
        .await
        .map_err(|e| format!("后台解密同步文件任务异常中止：{e}"))??;

        let token = state.lan_sync.store_pending_bundle(
            zip_bytes,
            preview.clone(),
            fingerprint.clone(),
        );
        return Ok(Some(build_redacted_sync_preview_dto(
            token,
            fingerprint,
            display_label,
            preview,
        )));
    }

    let trimmed_source = source_input
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "请粘贴同步链接/二维码内容，或输入发送端局域网地址与 6 位配对码".to_string())?;
    let source_lower = trimmed_source.to_ascii_lowercase();

    let (zip_bytes, zip_label) =
        if source_lower.starts_with("catcloud://") || source_lower.starts_with("catcloud-sync://") {
            let parsed = catcloud_core::sync::parse_sync_uri(trimmed_source)
                .map_err(|e| format!("同步链接格式无效：{e}"))?;
            match parsed.role {
                catcloud_core::sync::SyncRole::Pull => {
                    let bytes = catcloud_core::sync::fetch_sync_bundle_via_uri(trimmed_source)
                        .await
                        .map_err(|e| format!("从局域网发送端拉取同步包失败：{e}"))?;
                    (bytes, "sync://pull".to_string())
                }
                catcloud_core::sync::SyncRole::RelayUrl => {
                    let bytes = catcloud_core::sync::fetch_relay_url_bundle(trimmed_source)
                        .await
                        .map_err(|e| format!("从零知识中转链接下载同步包失败：{e}"))?;
                    (bytes, "sync://relay_url".to_string())
                }
                catcloud_core::sync::SyncRole::Push => {
                    return Err(
                        "该二维码属于接收端推送地址（role=push），请在发送设备扫描推送而非用于拉取"
                            .to_string(),
                    );
                }
                catcloud_core::sync::SyncRole::FileKey => {
                    return Err(
                        "该内容为 .ccsync 文件解密密钥（role=file_key），请选择本地 .ccsync 文件配合解密"
                            .to_string(),
                    );
                }
            }
        } else {
            let pin_code = pin
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "使用局域网地址拉取时，请输入发送端显示的 6 位配对码".to_string())?;
            let bytes = catcloud_core::sync::fetch_sync_bundle_via_pin(trimmed_source, pin_code)
                .await
                .map_err(|e| format!("通过局域网地址与配对码拉取同步包失败：{e}"))?;
            (bytes, "sync://pin".to_string())
        };

    let fingerprint = catcloud_core::sync::plaintext_fingerprint(&zip_bytes);
    let zip_for_parse = zip_bytes.clone();
    let preview = tokio::task::spawn_blocking(move || preview_share_bundle_zip_bytes(&zip_for_parse))
        .await
        .map_err(|e| format!("解析同步包任务异常中止：{e}"))?
        .map_err(|e| format!("解析同步包内容失败：{e}"))?;

    let token = state.lan_sync.store_pending_bundle(
        zip_bytes,
        preview.clone(),
        fingerprint.clone(),
    );
    Ok(Some(build_redacted_sync_preview_dto(
        token,
        fingerprint,
        zip_label,
        preview,
    )))
}


#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn apply_sync_import(
    app: AppHandle,
    state: State<'_, AppState>,
    pending_token: String,
    selected_node_ids: Vec<String>,
    selected_relay_ids: Vec<String>,
    import_groups: Option<bool>,
    target_sub_id: Option<String>,
    new_sub_name: Option<String>,
    update_mode: Option<String>,
    apply_sync_prefs: Option<bool>,
) -> Result<ShareBundleImportOutcome, String> {
    let trimmed_token = pending_token.trim();
    if trimmed_token.is_empty() {
        return Err("待导入同步令牌不能为空".to_string());
    }

    let existing_target_id = target_sub_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let parsed_update_mode = if existing_target_id.is_some() {
        Some(parse_subscription_update_mode(
            update_mode.as_deref().unwrap_or("merge_dedup"),
        )?)
    } else {
        None
    };

    let node_filter: HashSet<&str> = selected_node_ids
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let relay_filter: HashSet<&str> = selected_relay_ids
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    // Validate selections before consuming the pending token so a mistapped empty submit can retry.
    {
        let (peek_preview, _) = state
            .lan_sync
            .clone_pending_preview(trimmed_token)
            .ok_or_else(|| "待导入的同步包已过期或已被处理，请重新接收".to_string())?;
        let (peek_regular, peek_clones) =
            partition_imported_nodes_with_meta(&peek_preview, Some(&node_filter));
        let has_selected_regular_node = !peek_regular.is_empty();
        let has_selected_clone_node = !peek_clones.is_empty();
        let has_selected_relay = peek_preview
            .relays
            .iter()
            .any(|r| relay_filter.contains(r.id.as_str()));
        if !has_selected_regular_node && !has_selected_clone_node && !has_selected_relay {
            return Err("请至少勾选 1 个节点或 1 条国内中转线路后再导入".to_string());
        }
        // Pre-validate locked target subscription BEFORE consuming the one-time pending sync token.
        // Only non-clone regular nodes write into `target_sub_id`; clone-only selections go solely
        // into `LOCAL_CHAIN_CLONES_SUB_ID` and must not be blocked by a locked target subscription.
        if has_selected_regular_node {
            if let Some(ref tid) = existing_target_id {
                let is_locked = state
                    .storage
                    .lock()
                    .map_err(|e| e.to_string())?
                    .get_subscription(tid)
                    .map_err(|e| e.to_string())?
                    .is_some_and(|s| s.nodes_locked);
                if is_locked {
                    return Err(
                        "目标订阅已锁定节点，无法覆盖或合并写入节点，请先在编辑订阅中取消锁定后再导入"
                            .to_string(),
                    );
                }
            }
        }
    }

    let bundle = state
        .lan_sync
        .take_pending_bundle(trimmed_token)
        .ok_or_else(|| "待导入的同步包已过期或已被处理，请重新接收".to_string())?;
    let payload_len = bundle.zip_bytes.len();
    let preview = bundle.preview;

    let (regular_pairs, clone_pairs) =
        partition_imported_nodes_with_meta(&preview, Some(&node_filter));
    let chosen_relays: Vec<PreAccelRelay> = preview
        .relays
        .iter()
        .filter(|r| relay_filter.contains(r.id.as_str()))
        .cloned()
        .collect();

    let _cfg_guard = state.config_transition_lock.lock().await;
    let mut warnings = preview.warnings.clone();
    let cfg_snapshot = state.clone_config();
    let (_, topology) = state.routing_snapshot();
    let want_import_groups = import_groups.unwrap_or(true);
    let want_sync_prefs = apply_sync_prefs.unwrap_or(true);

    // Execute every SQLite write under a single `state.storage.lock()` + single atomic `SAVEPOINT`
    // transaction so concurrent hot-reloads never observe half-written clones without `chain_dialer`
    // and any mid-import failure rolls back cleanly.
    let (
        imported_nodes,
        imported_relays,
        imported_groups,
        resolved_sub_id,
        resolved_sub_name,
        id_remap,
        backfill_warnings,
        tx_warnings,
        created_default_group_id,
        all_relays_for_prefs,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        db.run_atomic_import_transaction(|| -> catcloud_core::error::CatResult<_> {
            let initial_cycle_edges = snapshot_effective_cycle_edges(&db)?;
            let mut tx_warnings: Vec<String> = Vec::new();
            let mut push_warn = |msg: String| {
                if !tx_warnings.contains(&msg) {
                    tx_warnings.push(msg);
                }
            };

            // Transaction-scoped pre-write identity, sidecar conflict, and ambiguity audit
            // BEFORE creating subscriptions or mutating any ordinary/cloned node row.
            let preflight = preflight_imported_sync_identities(
                &db,
                preview.node_meta.as_ref(),
                &regular_pairs,
                &clone_pairs,
                existing_target_id.as_deref(),
                parsed_update_mode,
            )?;
            let mut ambiguous_sync_keys = preflight.ambiguous_sync_keys;
            let allowed_regular_pairs = preflight.allowed_regular_pairs;
            let allowed_clone_pairs = preflight.allowed_clone_pairs;
            let allowed_regular_nodes: Vec<ProxyNode> = allowed_regular_pairs
                .iter()
                .map(|(n, _)| n.clone())
                .collect();
            for w in preflight.warnings {
                push_warn(w);
            }

            let mut imported_nodes: usize = 0;
            let mut resolved_sub_id: Option<String> = None;
            let mut resolved_sub_name: Option<String> = None;
            let mut id_remap: HashMap<String, String> = HashMap::new();
            let mut written_node_ids: HashMap<String, String> = HashMap::new();
            let mut authoritative_written_ids: HashSet<String> = HashSet::new();
            let mut backfill_warnings: Vec<String> = Vec::new();
            let empty_backfill_scope: HashSet<String> = HashSet::new();

            if !preflight.skip_regular_subscription_write && !allowed_regular_nodes.is_empty() {
                if let Some(ref tid) = existing_target_id {
                    let mode = parsed_update_mode.unwrap_or(SubscriptionUpdateMode::MergeDedup);
                    let res = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                        tid,
                        &allowed_regular_nodes,
                        mode,
                        &preflight.preserved_target_sub_node_ids,
                        &preflight.protected_readonly_target_sub_node_ids,
                    )?;
                    let sub_name = db.get_subscription(tid).ok().flatten().map(|s| s.name);
                    imported_nodes = res.written_local_ids.len();
                    id_remap = res.id_remap;
                    written_node_ids = res.written_node_ids_by_incoming_id;
                    for lid in &res.written_local_ids {
                        let trimmed = lid.trim();
                        if !trimmed.is_empty() {
                            authoritative_written_ids.insert(trimmed.to_string());
                        }
                    }
                    backfill_warnings = res.backfill_warnings;
                    resolved_sub_id = Some(tid.clone());
                    resolved_sub_name = sub_name;
                } else {
                    let sub_name = new_sub_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            let manifest_name = preview.manifest.name.trim();
                            if manifest_name.is_empty() {
                                "跨设备同步导入".to_string()
                            } else {
                                manifest_name.to_string()
                            }
                        });
                    let sub_id =
                        generate_migration_subscription_id().replacen("migrated-", "sync-", 1);
                    let sub_rec = SubscriptionRecord {
                        id: sub_id.clone(),
                        name: sub_name.clone(),
                        kind: SubscriptionKind::Migrated,
                        url_or_cmd: "local://lan-sync".to_string(),
                        last_ok_at: Some(chrono::Utc::now().to_rfc3339()),
                        enabled: true,
                        ..SubscriptionRecord::default()
                    };
                    db.upsert_subscription(&sub_rec)?;
                    let res = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                        &sub_id,
                        &allowed_regular_nodes,
                        SubscriptionUpdateMode::ReplaceLatest,
                        &HashSet::new(),
                        &preflight.protected_readonly_target_sub_node_ids,
                    )?;
                    imported_nodes = res.total_count;
                    id_remap = res.id_remap;
                    written_node_ids = res.written_node_ids_by_incoming_id;
                    for lid in &res.written_local_ids {
                        let trimmed = lid.trim();
                        if !trimmed.is_empty() {
                            authoritative_written_ids.insert(trimmed.to_string());
                        }
                    }
                    backfill_warnings = res.backfill_warnings;
                    resolved_sub_id = Some(sub_id);
                    resolved_sub_name = Some(sub_name);
                }
            }

            let mut clone_sync_key_map: HashMap<String, String> = HashMap::new();
            if !allowed_clone_pairs.is_empty() {
                let clone_res = persist_imported_local_clones_with_guards(
                    &db,
                    &allowed_clone_pairs,
                    &ambiguous_sync_keys,
                    &preflight.protected_readonly_target_sub_node_ids,
                )?;
                imported_nodes += clone_res.persisted_count;
                authoritative_written_ids.extend(clone_res.written_clone_ids);
                clone_sync_key_map = clone_res.sync_key_to_node_id;
                for w in clone_res.warnings {
                    push_warn(w);
                }
            }

            let mut imported_relays: usize = 0;
            if !chosen_relays.is_empty() {
                let (count, relay_warnings) =
                    catcloud_core::preaccel::import_relays_dedup_into_storage(&db, chosen_relays)?;
                imported_relays = count;
                for w in relay_warnings {
                    push_warn(w);
                }
            }

            let (fallback_all_regular_pairs, _) = if allowed_regular_pairs.is_empty()
                && want_import_groups
                && preview.groups_bundle.is_some()
            {
                partition_imported_nodes_with_meta(&preview, None)
            } else {
                (Vec::new(), Vec::new())
            };
            let regular_pairs_for_sync_map = if !allowed_regular_pairs.is_empty() {
                allowed_regular_pairs.as_slice()
            } else {
                fallback_all_regular_pairs.as_slice()
            };
            let sync_key_map = if imported_nodes > 0
                || (want_import_groups && preview.groups_bundle.is_some())
            {
                let (sk_map, resolve_warns) = resolve_imported_sync_key_map_with_ambiguity(
                    &db,
                    regular_pairs_for_sync_map,
                    &written_node_ids,
                    resolved_sub_id.as_deref().or(existing_target_id.as_deref()),
                    &clone_sync_key_map,
                    &mut ambiguous_sync_keys,
                )?;
                for w in resolve_warns {
                    push_warn(w);
                }
                sk_map
            } else {
                clone_sync_key_map
            };

            let skip_groups_on_rejected_nodes = (preflight.skip_regular_subscription_write
                && imported_nodes == 0
                && !preview.nodes.is_empty())
                || (imported_nodes == 0
                    && resolved_sub_id.is_none()
                    && (!regular_pairs.is_empty() || !clone_pairs.is_empty()));
            let mut imported_groups: usize = 0;
            if want_import_groups && !skip_groups_on_rejected_nodes {
                if let Some(ref groups_bundle) = preview.groups_bundle {
                    let (count, group_warnings) =
                        merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
                            &db,
                            groups_bundle,
                            &sync_key_map,
                            &ambiguous_sync_keys,
                            Some(&empty_backfill_scope),
                        )?;
                    imported_groups = count;
                    for w in group_warnings {
                        push_warn(w);
                    }
                }
            }
            if imported_nodes > 0 {
                if let Some(ref node_meta) = preview.node_meta {
                    let (_, meta_warnings) = apply_imported_node_meta_into_storage_with_guards(
                        &db,
                        node_meta,
                        &sync_key_map,
                        &ambiguous_sync_keys,
                        &preflight.protected_readonly_target_sub_node_ids,
                    )?;
                    for w in meta_warnings {
                        push_warn(w);
                    }
                }
            }

            // Scoped legacy backfill + final `UnifiedRoutingGraph` cycle audit strictly over
            // authoritative written local node IDs (never scanning unrelated old subscriptions).
            if !authoritative_written_ids.is_empty() {
                let audit_warns = backfill_and_audit_imported_chain_cycles_with_baseline(
                    &db,
                    &authoritative_written_ids,
                    &initial_cycle_edges,
                )?;
                for w in audit_warns {
                    if !backfill_warnings.contains(&w) {
                        backfill_warnings.push(w);
                    }
                }
            }

            let all_relays_for_prefs = if want_sync_prefs
                && (imported_nodes > 0 || imported_relays > 0 || imported_groups > 0)
                && preview.sync_prefs.is_some()
            {
                Some(db.list_preaccel_relays(false)?)
            } else {
                None
            };

            let mut route_cfg = cfg_snapshot.clone();
            if let (Some(sp), Some(relays_ref)) =
                (preview.sync_prefs.as_ref(), all_relays_for_prefs.as_ref())
            {
                let _ = apply_imported_sync_prefs_into_config(&mut route_cfg, sp, relays_ref);
            }

            let created_default_group_id = if imported_nodes > 0 || imported_groups > 0 {
                let created_id = ensure_primary_default_group_after_import(
                    &db,
                    Some(&route_cfg),
                    &topology.chain_only_group_ids,
                    Some(&empty_backfill_scope),
                )?;
                if created_id.is_some() && !authoritative_written_ids.is_empty() {
                    let post_def_warns = backfill_and_audit_imported_chain_cycles_with_baseline(
                        &db,
                        &authoritative_written_ids,
                        &initial_cycle_edges,
                    )?;
                    for w in post_def_warns {
                        if !backfill_warnings.contains(&w) {
                            backfill_warnings.push(w);
                        }
                    }
                }
                created_id
            } else {
                None
            };

            let final_cycle_edges = snapshot_effective_cycle_edges(&db)?;
            if final_cycle_edges
                .difference(&initial_cycle_edges)
                .next()
                .is_some()
            {
                return Err(catcloud_core::error::CatError::Validation(
                    "检测到本次导入引发路由依赖变化并新增有效循环边，已自动回滚本次导入以保护既有路由拓扑"
                        .into(),
                ));
            }

            Ok((
                imported_nodes,
                imported_relays,
                imported_groups,
                resolved_sub_id,
                resolved_sub_name,
                id_remap,
                backfill_warnings,
                tx_warnings,
                created_default_group_id,
                all_relays_for_prefs,
            ))
        })
        .map_err(|e| e.to_string())?
    };

    for w in tx_warnings {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    }
    if !backfill_warnings.is_empty() {
        log_legacy_chain_backfill_warnings(&state, "跨设备同步导入", &backfill_warnings);
        for w in backfill_warnings {
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
    }

    let mut sync_prefs_applied = false;
    let mut created_default_group = false;
    if let (Some(sync_prefs), Some(all_relays)) =
        (preview.sync_prefs.as_ref(), all_relays_for_prefs.as_ref())
    {
        let mut next_cfg = catcloud_core::config::load_or_default(&state.paths)
            .unwrap_or_else(|_| (*state.snapshot_config()).clone());
        let prefs_summary =
            apply_imported_sync_prefs_into_config(&mut next_cfg, sync_prefs, all_relays);
        warnings.extend(prefs_summary.warnings);
        if let Some(ref target_gid) = created_default_group_id {
            next_cfg.active_group_id = Some(target_gid.clone());
            created_default_group = true;
        }
        if prefs_summary.changed || created_default_group {
            match state.persist_full_replacing_config(&next_cfg) {
                Ok(_) => {
                    sync_prefs_applied = prefs_summary.changed;
                }
                Err(err) => {
                    warnings.push(format!("已导入同步包，但保存同步网络偏好失败：{err}"));
                }
            }
        }
    } else if let Some(target_gid) = created_default_group_id {
        let mut next_cfg = state.clone_config();
        next_cfg.active_group_id = Some(target_gid);
        let _ = state.persist_non_preaccel_config(&next_cfg);
        created_default_group = true;
    }

    let has_any_change = imported_nodes > 0
        || imported_relays > 0
        || imported_groups > 0
        || sync_prefs_applied
        || created_default_group;
    if !has_any_change {
        let level = if warnings.is_empty() { "info" } else { "warn" };
        let detail = if warnings.is_empty() {
            format!(
                "跨设备同步导入已跳过（0 项变更，{} 字节，指纹 {}）",
                payload_len, bundle.fingerprint
            )
        } else {
            format!(
                "跨设备同步导入已跳过/已拒写（0 项变更，{} 字节，指纹 {}）",
                payload_len, bundle.fingerprint
            )
        };
        state.log_app_event(level, "跨设备同步", &detail);
        return Ok(ShareBundleImportOutcome {
            imported_nodes,
            imported_relays,
            target_sub_id: resolved_sub_id,
            target_sub_name: resolved_sub_name,
            warnings,
        });
    }

    if imported_nodes > 0 {
        let _ = remap_active_single_node_id_if_needed(&state, &id_remap)?;
        prune_node_health_pool_from_db(&state);
    }
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected {
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            warnings.push(format!("已导入同步包，但热重载核心配置未通过：{detail}"));
        }
    }
    let latest_cfg = state.snapshot_config();
    if imported_relays > 0 || sync_prefs_applied {
        sync_running_global_preaccel_if_active(&state, &latest_cfg).await;
    }
    state.log_app_event(
        "info",
        "跨设备同步",
        &format!(
            "已导入跨设备同步包（节点 {} 个、国内中转 {} 条、多选组 {} 个，{} 字节，指纹 {}）",
            imported_nodes, imported_relays, imported_groups, payload_len, bundle.fingerprint
        ),
    );
    emit_config_updated(&app, &latest_cfg);
    if imported_nodes > 0 {
        emit_nodes_updated(&app);
    }
    if resolved_sub_id.is_some() {
        let _ = app.emit(crate::commands::state::EVENT_SUBSCRIPTIONS_UPDATED, ());
    }
    if imported_groups > 0 || created_default_group {
        emit_groups_updated(&app);
    }
    if imported_relays > 0 {
        emit_relays_updated(&app);
    }
    sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
    if imported_nodes > 0 && latest_cfg.preaccel.enabled {
        spawn_refresh_443_entry_geo(&app, false);
    }

    Ok(ShareBundleImportOutcome {
        imported_nodes,
        imported_relays,
        target_sub_id: resolved_sub_id,
        target_sub_name: resolved_sub_name,
        warnings,
    })
}

const LAN_SYNC_FIREWALL_RULE_NAME: &str = "CatCloud LAN Sync";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanSyncFirewallStatusDto {
    pub supported: bool,
    pub allowed: bool,
    pub rule_name: String,
    pub exe_path: Option<String>,
    pub detail: Option<String>,
}

#[cfg(windows)]
mod lan_firewall_win {
    use super::{LAN_SYNC_FIREWALL_RULE_NAME, LanSyncFirewallStatusDto};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_CANCELLED, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
        GetLastError, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegEnumValueW,
        RegOpenKeyExW,
    };
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const FIREWALL_RULES_SUBKEY: &str =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn normalize_win_path_for_cmp(raw: &str) -> String {
        let mut s = raw.trim().trim_matches('"').replace('/', "\\");
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            s = stripped.to_string();
        }
        s.to_ascii_lowercase()
    }

    fn resolve_current_exe_clean() -> Result<PathBuf, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("无法获取当前 CatCloud 程序路径：{e}"))?;
        let canon = std::fs::canonicalize(&exe).unwrap_or(exe);
        let s = canon.to_string_lossy();
        let cleaned = s.strip_prefix(r"\\?\").unwrap_or(&s);
        let p = PathBuf::from(cleaned);
        if !p.is_file() {
            return Err(format!("当前可执行文件不存在：{}", p.display()));
        }
        let path_str = p.to_string_lossy();
        if path_str.contains('"') || path_str.contains('\r') || path_str.contains('\n') {
            return Err("当前可执行文件路径包含非法字符，拒绝写入防火墙规则".to_string());
        }
        Ok(p)
    }

    fn parse_firewall_rule_value(val: &str, target_exe_lower: &str) -> (bool, bool) {
        let mut action = "";
        let mut active = "";
        let mut dir = "";
        let mut protocol: Option<&str> = None;
        let mut app = "";
        let mut name = "";
        let mut profiles: Vec<&str> = Vec::new();

        for part in val.split('|') {
            if let Some((k, v)) = part.split_once('=') {
                if k.eq_ignore_ascii_case("Action") {
                    action = v;
                } else if k.eq_ignore_ascii_case("Active") {
                    active = v;
                } else if k.eq_ignore_ascii_case("Dir") {
                    dir = v;
                } else if k.eq_ignore_ascii_case("Protocol") {
                    protocol = Some(v);
                } else if k.eq_ignore_ascii_case("App") {
                    app = v;
                } else if k.eq_ignore_ascii_case("Name") {
                    name = v;
                } else if k.eq_ignore_ascii_case("Profile") {
                    profiles.push(v);
                }
            }
        }

        let is_named_rule = name.eq_ignore_ascii_case(LAN_SYNC_FIREWALL_RULE_NAME);
        let app_matches = !app.is_empty() && normalize_win_path_for_cmp(app) == target_exe_lower;
        let proto_ok = protocol.is_none() || protocol == Some("6");
        let profile_ok = profiles.is_empty()
            || (profiles.iter().any(|p| p.eq_ignore_ascii_case("Public"))
                && profiles.iter().any(|p| p.eq_ignore_ascii_case("Private")));

        let allows_lan_tcp = action.eq_ignore_ascii_case("Allow")
            && active.eq_ignore_ascii_case("TRUE")
            && dir.eq_ignore_ascii_case("In")
            && proto_ok
            && app_matches
            && profile_ok;

        (allows_lan_tcp, is_named_rule)
    }

    fn inspect_registry_rules(target_exe: &Path) -> Result<(bool, bool), String> {
        let target_lower = normalize_win_path_for_cmp(&target_exe.to_string_lossy());
        let subkey_w = to_wide_null(FIREWALL_RULES_SUBKEY);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("读取 Windows 防火墙规则注册表失败（错误码 {rc}）"));
        }
        let _guard = RegKeyGuard(hkey);

        let mut allowed = false;
        let mut named_rule_exists = false;
        let mut index: u32 = 0;
        let mut name_buf: Vec<u16> = vec![0u16; 256];
        let mut data_buf: Vec<u8> = vec![0u8; 4096];

        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut val_type: u32 = 0;
            let status = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    &mut val_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status == ERROR_MORE_DATA {
                if name_len as usize >= name_buf.len() {
                    name_buf.resize(name_len as usize + 64, 0);
                }
                if data_len as usize >= data_buf.len() {
                    data_buf.resize(data_len as usize + 1024, 0);
                }
                continue;
            }
            index += 1;
            if status != ERROR_SUCCESS {
                continue;
            }
            if (val_type == REG_SZ || val_type == REG_EXPAND_SZ) && data_len >= 2 {
                let u16_count = (data_len as usize) / 2;
                let mut wide = Vec::with_capacity(u16_count);
                for chunk in data_buf[..u16_count * 2].chunks_exact(2) {
                    let v = u16::from_le_bytes([chunk[0], chunk[1]]);
                    if v == 0 {
                        break;
                    }
                    wide.push(v);
                }
                let val_str = String::from_utf16_lossy(&wide);
                let (allows, is_named) = parse_firewall_rule_value(&val_str, &target_lower);
                if allows {
                    allowed = true;
                }
                if is_named {
                    named_rule_exists = true;
                }
            }
        }
        Ok((allowed, named_rule_exists))
    }

    pub fn query_status() -> LanSyncFirewallStatusDto {
        let exe = match resolve_current_exe_clean() {
            Ok(p) => p,
            Err(err) => {
                return LanSyncFirewallStatusDto {
                    supported: true,
                    allowed: false,
                    rule_name: LAN_SYNC_FIREWALL_RULE_NAME.to_string(),
                    exe_path: None,
                    detail: Some(err),
                };
            }
        };
        let exe_display = exe.to_string_lossy().to_string();
        match inspect_registry_rules(&exe) {
            Ok((allowed, _)) => LanSyncFirewallStatusDto {
                supported: true,
                allowed,
                rule_name: LAN_SYNC_FIREWALL_RULE_NAME.to_string(),
                exe_path: Some(exe_display),
                detail: None,
            },
            Err(err) => LanSyncFirewallStatusDto {
                supported: true,
                allowed: false,
                rule_name: LAN_SYNC_FIREWALL_RULE_NAME.to_string(),
                exe_path: Some(exe_display),
                detail: Some(err),
            },
        }
    }

    fn resolve_netsh_path() -> PathBuf {
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        sys_root.join("System32").join("netsh.exe")
    }

    fn build_netsh_args(exe_path: &Path, update_existing: bool) -> String {
        let exe_str = exe_path.to_string_lossy();
        if update_existing {
            format!(
                "advfirewall firewall set rule name=\"{LAN_SYNC_FIREWALL_RULE_NAME}\" new program=\"{exe_str}\" dir=in action=allow remoteip=localsubnet profile=any enable=yes"
            )
        } else {
            format!(
                "advfirewall firewall add rule name=\"{LAN_SYNC_FIREWALL_RULE_NAME}\" dir=in action=allow protocol=TCP remoteip=localsubnet profile=any program=\"{exe_str}\""
            )
        }
    }

    fn run_netsh_elevated(netsh_exe: &Path, args_line: &str) -> Result<Option<u32>, String> {
        let verb_w = to_wide_null("runas");
        let file_w = to_wide_null(&netsh_exe.to_string_lossy());
        let params_w = to_wide_null(args_line);
        let dir_w = to_wide_null(
            &netsh_exe
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| r"C:\Windows\System32".to_string()),
        );

        unsafe {
            let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            sei.lpVerb = verb_w.as_ptr();
            sei.lpFile = file_w.as_ptr();
            sei.lpParameters = params_w.as_ptr();
            sei.lpDirectory = dir_w.as_ptr();
            sei.nShow = SW_HIDE;

            if ShellExecuteExW(&mut sei) == 0 {
                let err = GetLastError();
                if err == ERROR_CANCELLED {
                    return Ok(None);
                }
                return Err(format!("拉起防火墙授权失败（Win32 错误码 {err}）"));
            }
            if sei.hProcess.is_null() {
                return Err("系统未返回防火墙配置进程句柄".to_string());
            }
            let proc_guard = HandleGuard(sei.hProcess);
            let wait = WaitForSingleObject(proc_guard.0, 15_000);
            if wait == WAIT_TIMEOUT {
                return Err("配置 Windows 防火墙规则超时".to_string());
            }
            if wait != WAIT_OBJECT_0 {
                let err = GetLastError();
                return Err(format!("等待防火墙配置完成失败（Win32 错误码 {err}）"));
            }
            let mut code: u32 = 1;
            if GetExitCodeProcess(proc_guard.0, &mut code) == 0 {
                let err = GetLastError();
                return Err(format!("读取防火墙配置结果失败（Win32 错误码 {err}）"));
            }
            Ok(Some(code))
        }
    }

    pub fn ensure_allowed() -> Result<LanSyncFirewallStatusDto, String> {
        let exe = resolve_current_exe_clean()?;
        let (already_allowed, named_exists) = inspect_registry_rules(&exe).unwrap_or((false, false));
        if already_allowed {
            return Ok(query_status());
        }

        let netsh = resolve_netsh_path();
        let is_elevated = catcloud_core::platform::default_platform()
            .capabilities()
            .is_elevated;

        if is_elevated {
            let exe_arg = format!("program={}", exe.to_string_lossy());
            let name_arg = format!("name={LAN_SYNC_FIREWALL_RULE_NAME}");
            if named_exists {
                let _ = Command::new(&netsh)
                    .args(["advfirewall", "firewall", "delete", "rule", &name_arg])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
            }
            let out = Command::new(&netsh)
                .args([
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &name_arg,
                    "dir=in",
                    "action=allow",
                    "protocol=TCP",
                    "remoteip=localsubnet",
                    "profile=any",
                    &exe_arg,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("执行 netsh 配置防火墙失败：{e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "写入 Windows 防火墙规则失败（退出码 {:?}）",
                    out.status.code()
                ));
            }
        } else {
            let args_line = build_netsh_args(&exe, named_exists);
            match run_netsh_elevated(&netsh, &args_line)? {
                None => return Err("已取消系统管理员授权，未修改 Windows 防火墙规则".to_string()),
                Some(0) => {}
                Some(code) => {
                    return Err(format!(
                        "配置 Windows 防火墙规则未成功（netsh 退出码 {code}）"
                    ));
                }
            }
        }

        let refreshed = query_status();
        if !refreshed.allowed {
            return Err("防火墙命令已执行但未检测到生效规则，请检查系统安全软件策略".to_string());
        }
        Ok(refreshed)
    }
}

#[tauri::command]
pub async fn get_lan_sync_firewall_status() -> Result<LanSyncFirewallStatusDto, String> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(lan_firewall_win::query_status)
            .await
            .map_err(|e| format!("检测 Windows 防火墙状态失败：{e}"))
    }
    #[cfg(not(windows))]
    {
        Ok(LanSyncFirewallStatusDto {
            supported: false,
            allowed: true,
            rule_name: LAN_SYNC_FIREWALL_RULE_NAME.to_string(),
            exe_path: None,
            detail: None,
        })
    }
}

#[tauri::command]
pub async fn allow_lan_sync_firewall(
    state: State<'_, AppState>,
) -> Result<LanSyncFirewallStatusDto, String> {
    #[cfg(windows)]
    {
        let status = tokio::task::spawn_blocking(lan_firewall_win::ensure_allowed)
            .await
            .map_err(|e| format!("配置 Windows 防火墙规则失败：{e}"))??;
        state.log_app_event(
            "info",
            "跨设备同步",
            "已放行 Windows 局域网同步入站防火墙规则（仅限本地子网 TCP）",
        );
        Ok(status)
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Ok(LanSyncFirewallStatusDto {
            supported: false,
            allowed: true,
            rule_name: LAN_SYNC_FIREWALL_RULE_NAME.to_string(),
            exe_path: None,
            detail: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::models::{AppConfig, MultiGroup, MultiGroupMode};
    use catcloud_core::storage::Storage;

    #[test]
    fn ensure_primary_default_group_creates_fallback_when_only_independent_group_exists() {
        let db = Storage::open_in_memory().expect("open in-memory db");
        db.upsert_subscription(&catcloud_core::models::SubscriptionRecord {
            id: "sub-1".into(),
            name: "Test Sub".into(),
            ..Default::default()
        })
        .expect("upsert subscription");
        db.upsert_node(&ProxyNode {
            id: "n-bo".into(),
            sub_id: "sub-1".into(),
            name: "玻利维亚 01".into(),
            region_code: "BO".into(),
            enabled: true,
            ..Default::default()
        })
        .expect("upsert node");
        db.upsert_multi_group(&MultiGroup {
            id: "grp-bolivia".into(),
            name: "玻利维亚独立组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-bo".into()],
            active_node_id: Some("n-bo".into()),
            independent_routing: true,
            ..Default::default()
        })
        .expect("upsert independent group");

        let cfg = AppConfig::default();
        let empty_set = HashSet::new();
        let created = ensure_primary_default_group_after_import(
            &db,
            Some(&cfg),
            &empty_set,
            Some(&empty_set),
        )
        .expect("ensure default group");
        let created_id = created.expect("must create primary default group");
        assert_ne!(created_id, "grp-bolivia");

        let groups = db.list_multi_groups().expect("list groups");
        assert_eq!(groups.len(), 2);
        let default_grp = groups
            .iter()
            .find(|g| g.id == created_id)
            .expect("default group present");
        assert!(!default_grp.independent_routing);
        assert_eq!(default_grp.name, "默认路线");
        assert_eq!(default_grp.member_node_ids, vec!["n-bo".to_string()]);

        // Running again when a non-independent primary group already exists is a no-op.
        let second = ensure_primary_default_group_after_import(
            &db,
            Some(&cfg),
            &empty_set,
            Some(&empty_set),
        )
        .expect("second call");
        assert!(second.is_none());
    }
}

