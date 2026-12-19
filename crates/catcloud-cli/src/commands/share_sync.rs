//! `share` `.zip` bundle export/inspect/import and E2EE `.ccsync` send/receive handlers.

use anyhow::{Context, Result};
use catcloud_core::config;
use catcloud_core::core_adapter::compute_file_sha256;
use catcloud_core::models::{
    NodeFilter, PreAccelRelay, ProxyNode, SubscriptionKind, SubscriptionRecord,
};
use catcloud_core::process_guard::signal_config_reload_for_data_dir;
use catcloud_core::sanitize::{
    redact_node_for_readonly, redact_path_for_display, redact_relay_for_readonly,
    sanitize_log_line,
};
use catcloud_core::share_bundle::{
    ShareBundleExportRequest, ShareBundlePreview, ShareGroupsBundle,
    apply_imported_node_meta_into_storage_with_guards, apply_imported_sync_prefs_into_config,
    backfill_and_audit_imported_chain_cycles_with_baseline,
    build_share_groups_bundle_with_sync_keys,
    build_share_node_meta_bundle_with_storage_and_warnings, build_share_sync_prefs_bundle,
    expand_share_export_closure, export_share_bundle_zip_bytes_full,
    export_share_bundle_zip_file_full,
    merge_imported_groups_into_storage_with_sync_keys_and_ambiguity,
    partition_imported_nodes_with_meta, persist_imported_local_clones_with_guards,
    preflight_imported_sync_identities, preview_share_bundle_zip_bytes,
    preview_share_bundle_zip_file, resolve_imported_sync_key_map_with_ambiguity,
    snapshot_effective_cycle_edges,
};
use catcloud_core::sync::{
    KDF_MODE_PBKDF2_SHA256, KDF_MODE_RAW_KEY, KEY_LEN, LanSyncReceiveServer, LanSyncSendServer,
    LanSyncServerOptions, MAX_SYNC_ENVELOPE_BYTES, SyncRole, SyncUri, decode_base64_flex,
    fetch_relay_url_bundle, fetch_sync_bundle_via_pin, fetch_sync_bundle_via_uri, format_sync_uri,
    generate_random_key, generate_session_id, inspect_envelope_header, open_with_key,
    open_with_password, parse_sync_uri, plaintext_fingerprint, push_sync_bundle_via_pin,
    push_sync_bundle_via_uri, render_qr_terminal, seal_with_key,
};
use catcloud_core::storage::SubscriptionUpdateMode;
use catcloud_core::subscription::migrator::generate_migration_subscription_id;
use catcloud_core::AppPaths;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;
use super::args::{ShareCommand, ShareExportArgs, ShareImportArgs, ShareReceiveArgs, ShareSendArgs};
use super::redact_helpers::{
    emit_output, open_storage, parse_csv_ids, parse_subscription_update_mode, read_file_with_limit,
    sanitize_multiline_text, sync_active_single_node_after_mutation,
};

pub(super) async fn handle_share(paths: &AppPaths, as_json: bool, action: ShareCommand) -> Result<()> {
    match action {
        ShareCommand::Export(args) => handle_share_export(paths, as_json, args),
        ShareCommand::Inspect {
            file_pos,
            file,
            summary,
        } => {
            let target = file_pos
                .or(file)
                .context("please provide a .zip share bundle path")?;
            handle_share_inspect(as_json, &target, summary)
        }
        ShareCommand::Import(args) => handle_share_import(paths, as_json, args),
        ShareCommand::Send(args) => handle_share_send(paths, as_json, args).await,
        ShareCommand::Receive(args) => handle_share_receive(paths, as_json, args).await,
    }
}

pub(super) fn handle_share_export(paths: &AppPaths, as_json: bool, args: ShareExportArgs) -> Result<()> {
    let db = open_storage(paths)?;
    let explicit_node_ids = parse_csv_ids(args.node_ids.as_deref());
    let explicit_relay_ids = parse_csv_ids(args.relay_ids.as_deref());

    let selected_nodes: Vec<ProxyNode> = if let Some(ref sub_id) = args.sub_id {
        let sub_nodes = db.query_nodes(&NodeFilter {
            sub_ids: Some(vec![sub_id.clone()]),
            ..NodeFilter::default()
        })?;
        if explicit_node_ids.is_empty() {
            sub_nodes
        } else {
            let wanted: HashSet<&str> = explicit_node_ids.iter().map(String::as_str).collect();
            sub_nodes
                .into_iter()
                .filter(|n| wanted.contains(n.id.as_str()))
                .collect()
        }
    } else if !explicit_node_ids.is_empty() {
        let all_nodes = db.list_nodes()?;
        let by_id: HashMap<&str, &ProxyNode> =
            all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut missing = Vec::new();
        let mut chosen = Vec::with_capacity(explicit_node_ids.len());
        for nid in &explicit_node_ids {
            if let Some(node) = by_id.get(nid.as_str()) {
                chosen.push((*node).clone());
            } else {
                missing.push(nid.clone());
            }
        }
        if !missing.is_empty() {
            anyhow::bail!("node ID(s) not found: {}", missing.join(", "));
        }
        chosen
    } else {
        Vec::new()
    };

    let selected_relays: Vec<PreAccelRelay> = if args.all_relays {
        db.list_preaccel_relays(false)?
    } else if !explicit_relay_ids.is_empty() {
        let all_relays = db.list_preaccel_relays(false)?;
        let by_id: HashMap<&str, &PreAccelRelay> =
            all_relays.iter().map(|r| (r.id.as_str(), r)).collect();
        let mut missing = Vec::new();
        let mut chosen = Vec::with_capacity(explicit_relay_ids.len());
        for rid in &explicit_relay_ids {
            if let Some(relay) = by_id.get(rid.as_str()) {
                chosen.push((*relay).clone());
            } else {
                missing.push(rid.clone());
            }
        }
        if !missing.is_empty() {
            anyhow::bail!("relay ID(s) not found: {}", missing.join(", "));
        }
        chosen
    } else {
        Vec::new()
    };

    let all_nodes_for_closure = db.list_nodes()?;
    let all_groups_for_closure = db.list_multi_groups()?;
    let (closed_nodes, closed_groups) = expand_share_export_closure(
        &selected_nodes,
        &all_nodes_for_closure,
        &all_groups_for_closure,
        false,
    );
    let (node_meta, node_id_to_sync_key, raw_export_warnings) =
        build_share_node_meta_bundle_with_storage_and_warnings(&db, &closed_nodes, &closed_groups)?;
    let export_warnings: Vec<String> = raw_export_warnings
        .iter()
        .map(|w| sanitize_multiline_text(w))
        .collect();
    let groups_bundle = if closed_groups.is_empty() {
        None
    } else {
        let built = build_share_groups_bundle_with_sync_keys(
            &closed_groups,
            &closed_nodes,
            &node_id_to_sync_key,
            None,
            None,
        );
        (!built.groups.is_empty()).then_some(built)
    };
    let req = ShareBundleExportRequest {
        name: args.name,
        description: args.description,
        nodes: closed_nodes,
        relays: selected_relays,
    };
    let manifest = export_share_bundle_zip_file_full(
        &req,
        groups_bundle.as_ref(),
        node_meta.as_ref(),
        None,
        &args.output,
    )?;
    let sha256 = compute_file_sha256(&args.output)?;
    let display_output = redact_path_for_display(&args.output.to_string_lossy());
    let out = json!({
        "ok": true,
        "sanitized": true,
        "output": &display_output,
        "sha256": &sha256,
        "manifest": &manifest,
        "warnings": &export_warnings,
    });
    let mut human = format!(
        "Exported share bundle `{}` to {} ({} node(s), {} relay(s), sha256={}).",
        manifest.name,
        display_output,
        manifest.node_count,
        manifest.relay_count,
        &sha256[..sha256.len().min(12)]
    );
    if !export_warnings.is_empty() {
        human.push_str(&format!(
            " WARNING: {} export warning(s): {}",
            export_warnings.len(),
            export_warnings.join(" | ")
        ));
    }
    emit_output(as_json, &out, &human)
}

pub(super) fn build_share_inspect_payload(file: &Path, summary: bool) -> Result<(Value, String)> {
    let preview = preview_share_bundle_zip_file(file)?;
    let warnings: Vec<String> = preview
        .warnings
        .iter()
        .map(|w| sanitize_log_line(w))
        .collect();
    let display_file = redact_path_for_display(&file.to_string_lossy());
    let group_count = preview
        .groups_bundle
        .as_ref()
        .map_or(0, |gb| gb.groups.len());

    if summary {
        let mut region_counts: HashMap<String, usize> = HashMap::new();
        let mut protocol_counts: HashMap<String, usize> = HashMap::new();
        for node in &preview.nodes {
            let region = {
                let trimmed = node.region_code.trim();
                if trimmed.is_empty() {
                    "UNKNOWN".to_string()
                } else {
                    trimmed.to_ascii_uppercase()
                }
            };
            *region_counts.entry(region).or_insert(0) += 1;
            let proto = {
                let trimmed = node.protocol.trim();
                if trimmed.is_empty() {
                    "unknown".to_string()
                } else {
                    trimmed.to_ascii_lowercase()
                }
            };
            *protocol_counts.entry(proto).or_insert(0) += 1;
        }

        let mut top_regions: Vec<(String, usize)> = region_counts.into_iter().collect();
        top_regions.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top_regions.truncate(12);

        let mut protocols: Vec<(String, usize)> = protocol_counts.into_iter().collect();
        protocols.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let sample_nodes: Vec<Value> = preview
            .nodes
            .iter()
            .take(5)
            .map(|n| {
                let safe = redact_node_for_readonly(n);
                json!({
                    "name": safe.name,
                    "protocol": safe.protocol,
                    "region_code": safe.region_code,
                    "server": safe.server,
                    "port": safe.port,
                    "multiplier": safe.multiplier,
                    "is_443_native": safe.is_443_native,
                })
            })
            .collect();
        let sample_relays: Vec<Value> = preview
            .relays
            .iter()
            .take(5)
            .map(|r| {
                let safe = redact_relay_for_readonly(r);
                json!({
                    "id": safe.id,
                    "name": safe.name,
                    "provider": safe.provider,
                    "region": safe.region,
                    "protocol": safe.protocol,
                    "server": safe.server,
                    "port": safe.port,
                    "enabled": safe.enabled,
                })
            })
            .collect();
        let group_summaries: Vec<Value> = preview
            .groups_bundle
            .as_ref()
            .map(|gb| {
                gb.groups
                    .iter()
                    .take(20)
                    .map(|g| {
                        json!({
                            "name": g.name,
                            "mode": g.mode,
                            "member_count": if g.member_sync_keys.is_empty() {
                                g.member_fingerprints.len()
                            } else {
                                g.member_sync_keys.len()
                            },
                            "has_dynamic_filter": g.dynamic_filter.is_some(),
                            "independent_routing": g.independent_routing,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let warnings_total = warnings.len();
        let truncated_warnings: Vec<String> = warnings.into_iter().take(20).collect();

        let out = json!({
            "ok": true,
            "sanitized": true,
            "summary_mode": true,
            "file": &display_file,
            "manifest": &preview.manifest,
            "has_readme": preview.has_readme,
            "node_count": preview.nodes.len(),
            "relay_count": preview.relays.len(),
            "group_count": group_count,
            "region_distribution": top_regions
                .iter()
                .map(|(region, count)| json!({ "region": region, "count": count }))
                .collect::<Vec<_>>(),
            "protocol_distribution": protocols
                .iter()
                .map(|(protocol, count)| json!({ "protocol": protocol, "count": count }))
                .collect::<Vec<_>>(),
            "sample_nodes": sample_nodes,
            "sample_relays": sample_relays,
            "groups": group_summaries,
            "warnings_total": warnings_total,
            "warnings": truncated_warnings,
        });
        let region_brief = top_regions
            .iter()
            .take(5)
            .map(|(r, c)| format!("{r}:{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        let proto_brief = protocols
            .iter()
            .take(5)
            .map(|(p, c)| format!("{p}:{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        let human = format!(
            "Share bundle summary `{}` ({}): {} node(s), {} relay(s), {} group(s) | top_regions=[{}] | protocols=[{}] (sanitized, <=5 samples).",
            preview.manifest.name,
            preview.manifest.schema,
            preview.nodes.len(),
            preview.relays.len(),
            group_count,
            region_brief,
            proto_brief,
        );
        return Ok((out, human));
    }

    let redacted_nodes: Vec<ProxyNode> = preview
        .nodes
        .iter()
        .map(redact_node_for_readonly)
        .collect();
    let redacted_relays: Vec<PreAccelRelay> = preview
        .relays
        .iter()
        .map(redact_relay_for_readonly)
        .collect();
    let out = json!({
        "ok": true,
        "sanitized": true,
        "summary_mode": false,
        "file": &display_file,
        "manifest": &preview.manifest,
        "has_readme": preview.has_readme,
        "node_count": redacted_nodes.len(),
        "relay_count": redacted_relays.len(),
        "group_count": group_count,
        "nodes": redacted_nodes,
        "relays": redacted_relays,
        "groups_bundle": &preview.groups_bundle,
        "warnings": warnings,
    });
    let human = format!(
        "Inspected share bundle `{}` ({}): {} node(s), {} relay(s), {} group(s) (sanitized).",
        preview.manifest.name,
        preview.manifest.schema,
        preview.nodes.len(),
        preview.relays.len(),
        group_count,
    );
    Ok((out, human))
}

pub(super) fn handle_share_inspect(as_json: bool, file: &Path, summary: bool) -> Result<()> {
    let (out, human) = build_share_inspect_payload(file, summary)?;
    emit_output(as_json, &out, &human)
}

pub(super) fn execute_share_import(paths: &AppPaths, args: ShareImportArgs) -> Result<(Value, String)> {
    let file = args
        .file_pos
        .or(args.file)
        .context("please provide a .zip share bundle path")?;
    if args.dry_run && args.apply {
        anyhow::bail!("--dry-run and --apply cannot be specified together");
    }
    let update_mode = parse_subscription_update_mode(&args.mode)?;
    let effective_dry_run = args.dry_run || !args.apply;

    let preview = preview_share_bundle_zip_file(&file)?;
    let selected_nodes = if args.no_nodes {
        Vec::new()
    } else {
        preview.nodes.clone()
    };
    let selected_relays = if args.no_relays {
        Vec::new()
    } else {
        preview.relays.clone()
    };
    let display_file = redact_path_for_display(&file.to_string_lossy());
    let mut warnings: Vec<String> = preview
        .warnings
        .iter()
        .map(|w| sanitize_log_line(w))
        .collect();

    if effective_dry_run {
        let redacted_nodes: Vec<ProxyNode> = selected_nodes
            .iter()
            .map(redact_node_for_readonly)
            .collect();
        let redacted_relays: Vec<PreAccelRelay> = selected_relays
            .iter()
            .map(redact_relay_for_readonly)
            .collect();
        let would_import_groups = if args.no_nodes {
            0
        } else {
            preview
                .groups_bundle
                .as_ref()
                .map_or(0, |gb| gb.groups.len())
        };
        let out = json!({
            "ok": true,
            "sanitized": true,
            "dry_run": true,
            "applied": false,
            "file": &display_file,
            "manifest": &preview.manifest,
            "target_sub": &args.target_sub,
            "mode": update_mode,
            "would_import_nodes": redacted_nodes.len(),
            "would_import_relays": redacted_relays.len(),
            "would_import_groups": would_import_groups,
            "nodes": redacted_nodes,
            "relays": redacted_relays,
            "warnings": warnings,
        });
        let human = format!(
            "Share bundle dry-run preview `{}`: {} node(s), {} relay(s) ready to import (pass --apply to persist).",
            preview.manifest.name,
            selected_nodes.len(),
            selected_relays.len()
        );
        return Ok((out, human));
    }

    if selected_nodes.is_empty() && selected_relays.is_empty() {
        anyhow::bail!("nothing to import after applying --no-nodes / --no-relays filters");
    }

    let db = open_storage(paths)?;
    let (regular_pairs, clone_pairs) = if args.no_nodes {
        (Vec::new(), Vec::new())
    } else {
        partition_imported_nodes_with_meta(&preview, None)
    };

    let (
        imported_sub_id,
        node_update_result,
        imported_nodes_count,
        target_sub_total_nodes,
        imported_relays_count,
        imported_groups_count,
        id_remap,
        backfill_warnings,
        tx_warnings,
    ) = db.run_atomic_import_transaction(|| -> catcloud_core::error::CatResult<_> {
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
            args.target_sub.as_deref(),
            args.target_sub.as_ref().map(|_| update_mode),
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

        let mut imported_sub_id: Option<String> = None;
        let mut node_update_result = None;
        let mut imported_nodes_count = 0usize;
        let mut target_sub_total_nodes: Option<usize> = None;
        let mut id_remap: HashMap<String, String> = HashMap::new();
        let mut written_node_ids: HashMap<String, String> = HashMap::new();
        let mut authoritative_written_ids: HashSet<String> = HashSet::new();
        let mut backfill_warnings: Vec<String> = Vec::new();
        let empty_backfill_scope: HashSet<String> = HashSet::new();

        if !preflight.skip_regular_subscription_write && !allowed_regular_nodes.is_empty() {
            if let Some(ref target_sub) = args.target_sub {
                let res = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                    target_sub,
                    &allowed_regular_nodes,
                    update_mode,
                    &preflight.preserved_target_sub_node_ids,
                    &preflight.protected_readonly_target_sub_node_ids,
                )?;
                if let Some(ref custom_name) = args.name {
                    let trimmed = custom_name.trim();
                    if !trimmed.is_empty() {
                        let _ = db.rename_subscription(target_sub, trimmed)?;
                    }
                }
                imported_nodes_count = allowed_regular_nodes.len();
                target_sub_total_nodes = Some(res.total_count);
                imported_sub_id = Some(target_sub.clone());
                id_remap = res.id_remap.clone();
                written_node_ids = res.written_node_ids_by_incoming_id.clone();
                for lid in &res.written_local_ids {
                    let trimmed = lid.trim();
                    if !trimmed.is_empty() {
                        authoritative_written_ids.insert(trimmed.to_string());
                    }
                }
                backfill_warnings = res.backfill_warnings.clone();
                node_update_result = Some(res);
            } else {
                let new_sub_id =
                    generate_migration_subscription_id().replacen("migrated-", "share-", 1);
                let sub_name = args
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| preview.manifest.name.clone());
                let sub_rec = SubscriptionRecord {
                    id: new_sub_id.clone(),
                    name: sub_name,
                    kind: SubscriptionKind::File,
                    url_or_cmd: display_file.clone(),
                    ..Default::default()
                };
                db.upsert_subscription(&sub_rec)?;
                let res = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                    &new_sub_id,
                    &allowed_regular_nodes,
                    SubscriptionUpdateMode::ReplaceLatest,
                    &HashSet::new(),
                    &preflight.protected_readonly_target_sub_node_ids,
                )?;
                imported_nodes_count = res.total_count;
                imported_sub_id = Some(new_sub_id);
                id_remap = res.id_remap.clone();
                written_node_ids = res.written_node_ids_by_incoming_id.clone();
                for lid in &res.written_local_ids {
                    let trimmed = lid.trim();
                    if !trimmed.is_empty() {
                        authoritative_written_ids.insert(trimmed.to_string());
                    }
                }
                backfill_warnings = res.backfill_warnings.clone();
                node_update_result = Some(res);
            }
        }

        let clone_res = persist_imported_local_clones_with_guards(
            &db,
            &allowed_clone_pairs,
            &ambiguous_sync_keys,
            &preflight.protected_readonly_target_sub_node_ids,
        )?;
        imported_nodes_count += clone_res.persisted_count;
        authoritative_written_ids.extend(clone_res.written_clone_ids);
        let clone_sync_key_map = clone_res.sync_key_to_node_id;
        for w in clone_res.warnings {
            push_warn(w);
        }

        let imported_relays_count = if !selected_relays.is_empty() {
            let (count, relay_warnings) =
                catcloud_core::preaccel::import_relays_dedup_into_storage(&db, selected_relays)?;
            for w in relay_warnings {
                push_warn(w);
            }
            count
        } else {
            0
        };

        let sync_key_map = if imported_nodes_count > 0 {
            let (sk_map, resolve_warns) = resolve_imported_sync_key_map_with_ambiguity(
                &db,
                &allowed_regular_pairs,
                &written_node_ids,
                imported_sub_id.as_deref(),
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
            && imported_nodes_count == 0
            && !preview.nodes.is_empty())
            || (imported_nodes_count == 0
                && (!regular_pairs.is_empty() || !clone_pairs.is_empty()));
        let imported_groups_count = if !args.no_nodes && !skip_groups_on_rejected_nodes {
            if let Some(ref gb) = preview.groups_bundle {
                let (count, group_warnings) =
                    merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
                        &db,
                        gb,
                        &sync_key_map,
                        &ambiguous_sync_keys,
                        Some(&empty_backfill_scope),
                    )?;
                for w in group_warnings {
                    push_warn(w);
                }
                count
            } else {
                0
            }
        } else {
            0
        };
        if imported_nodes_count > 0 {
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
            if let Some(ref mut update_res) = node_update_result {
                update_res.backfill_warnings = backfill_warnings
                    .iter()
                    .map(|w| sanitize_multiline_text(w))
                    .collect();
            }
        }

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
            imported_sub_id,
            node_update_result,
            imported_nodes_count,
            target_sub_total_nodes,
            imported_relays_count,
            imported_groups_count,
            id_remap,
            backfill_warnings,
            tx_warnings,
        ))
    })?;

    if node_update_result.is_some() {
        let _ = sync_active_single_node_after_mutation(paths, &db, &id_remap)?;
    }
    let backfill_warnings: Vec<String> = backfill_warnings
        .into_iter()
        .map(|w| sanitize_multiline_text(&w))
        .collect();
    for w in tx_warnings {
        let sanitized = sanitize_multiline_text(&w);
        if !warnings.contains(&sanitized) {
            warnings.push(sanitized);
        }
    }
    for warn_msg in &backfill_warnings {
        if !warnings.contains(warn_msg) {
            warnings.push(warn_msg.clone());
        }
    }

    drop(db);
    let has_any_change =
        imported_nodes_count > 0 || imported_relays_count > 0 || imported_groups_count > 0;
    let live_reload_signaled = if has_any_change {
        signal_config_reload_for_data_dir(&paths.root_data_dir)
    } else {
        false
    };

    let out = json!({
        "ok": true,
        "sanitized": true,
        "dry_run": false,
        "applied": true,
        "file": &display_file,
        "manifest": &preview.manifest,
        "subscription_id": &imported_sub_id,
        "mode": update_mode,
        "imported_nodes": imported_nodes_count,
        "target_sub_total_nodes": target_sub_total_nodes,
        "imported_relays": imported_relays_count,
        "imported_groups": imported_groups_count,
        "node_update": node_update_result,
        "warnings": warnings,
        "backfill_warnings": backfill_warnings,
        "live_reload_signaled": live_reload_signaled,
    });
    let mut human = format!(
        "Imported share bundle `{}`: {} node(s), {} relay(s), {} group(s).",
        preview.manifest.name, imported_nodes_count, imported_relays_count, imported_groups_count
    );
    if !backfill_warnings.is_empty() {
        human.push_str(&format!(
            " WARNING: {} legacy dialer-proxy backfill warning(s): {}",
            backfill_warnings.len(),
            backfill_warnings.join(" | ")
        ));
    }
    Ok((out, human))
}

pub(super) fn handle_share_import(paths: &AppPaths, as_json: bool, args: ShareImportArgs) -> Result<()> {
    let (out, human) = execute_share_import(paths, args)?;
    emit_output(as_json, &out, &human)
}

#[cfg(test)]
pub(super) fn build_cli_sync_export_zip(
    paths: &AppPaths,
    args: &ShareSendArgs,
) -> Result<(Vec<u8>, catcloud_core::share_bundle::ShareBundleManifest, usize)> {
    let (zip_bytes, manifest, group_count, _warnings) =
        build_cli_sync_export_zip_with_warnings(paths, args)?;
    Ok((zip_bytes, manifest, group_count))
}

fn build_cli_sync_export_zip_with_warnings(
    paths: &AppPaths,
    args: &ShareSendArgs,
) -> Result<(
    Vec<u8>,
    catcloud_core::share_bundle::ShareBundleManifest,
    usize,
    Vec<String>,
)> {
    let db = open_storage(paths)?;
    let explicit_node_ids = parse_csv_ids(args.node_ids.as_deref());
    let explicit_relay_ids = parse_csv_ids(args.relay_ids.as_deref());

    let selected_nodes: Vec<ProxyNode> = if args.all_nodes {
        db.list_nodes()?
    } else if let Some(ref sub_id) = args.sub_id {
        let sub_nodes = db.query_nodes(&NodeFilter {
            sub_ids: Some(vec![sub_id.clone()]),
            ..NodeFilter::default()
        })?;
        if explicit_node_ids.is_empty() {
            sub_nodes
        } else {
            let wanted: HashSet<&str> = explicit_node_ids.iter().map(String::as_str).collect();
            sub_nodes
                .into_iter()
                .filter(|n| wanted.contains(n.id.as_str()))
                .collect()
        }
    } else if !explicit_node_ids.is_empty() {
        let all_nodes = db.list_nodes()?;
        let by_id: HashMap<&str, &ProxyNode> =
            all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut missing = Vec::new();
        let mut chosen = Vec::with_capacity(explicit_node_ids.len());
        for nid in &explicit_node_ids {
            if let Some(node) = by_id.get(nid.as_str()) {
                chosen.push((*node).clone());
            } else {
                missing.push(nid.clone());
            }
        }
        if !missing.is_empty() {
            anyhow::bail!("node ID(s) not found: {}", missing.join(", "));
        }
        chosen
    } else {
        Vec::new()
    };

    let selected_relays: Vec<PreAccelRelay> = if args.all_relays {
        db.list_preaccel_relays(false)?
    } else if !explicit_relay_ids.is_empty() {
        let all_relays = db.list_preaccel_relays(false)?;
        let by_id: HashMap<&str, &PreAccelRelay> =
            all_relays.iter().map(|r| (r.id.as_str(), r)).collect();
        let mut missing = Vec::new();
        let mut chosen = Vec::with_capacity(explicit_relay_ids.len());
        for rid in &explicit_relay_ids {
            if let Some(relay) = by_id.get(rid.as_str()) {
                chosen.push((*relay).clone());
            } else {
                missing.push(rid.clone());
            }
        }
        if !missing.is_empty() {
            anyhow::bail!("relay ID(s) not found: {}", missing.join(", "));
        }
        chosen
    } else {
        Vec::new()
    };

    if selected_nodes.is_empty() && selected_relays.is_empty() {
        anyhow::bail!(
            "please select at least 1 node or relay via --all-nodes, --sub-id, --node-ids, --all-relays, or --relay-ids"
        );
    }

    let all_nodes_for_closure = db.list_nodes()?;
    let all_groups = db.list_multi_groups()?;
    let want_groups = !args.no_groups;
    let (closed_nodes, closed_groups) = expand_share_export_closure(
        &selected_nodes,
        &all_nodes_for_closure,
        &all_groups,
        want_groups,
    );
    // Never fabricate default network preferences when `config.json` is absent or unreadable.
    let loaded_cfg = if paths.config_path.is_file() {
        config::load_or_default(paths).ok()
    } else {
        None
    };
    let (node_meta, node_id_to_sync_key, raw_export_warnings) =
        build_share_node_meta_bundle_with_storage_and_warnings(&db, &closed_nodes, &closed_groups)?;
    let export_warnings: Vec<String> = raw_export_warnings
        .iter()
        .map(|w| sanitize_multiline_text(w))
        .collect();
    let groups_bundle: Option<ShareGroupsBundle> = if closed_groups.is_empty() {
        None
    } else {
        let built = build_share_groups_bundle_with_sync_keys(
            &closed_groups,
            &closed_nodes,
            &node_id_to_sync_key,
            want_groups
                .then(|| loaded_cfg.as_ref().and_then(|c| c.active_group_id.as_deref()))
                .flatten(),
            want_groups
                .then(|| loaded_cfg.as_ref().map(|c| c.route_mode.as_str()))
                .flatten(),
        );
        if built.groups.is_empty() {
            None
        } else {
            Some(built)
        }
    };
    let sync_prefs = loaded_cfg
        .as_ref()
        .and_then(|cfg| build_share_sync_prefs_bundle(cfg, &selected_relays));
    let group_count = groups_bundle.as_ref().map_or(0, |g| g.groups.len());

    let req = ShareBundleExportRequest {
        name: args.name.clone(),
        description: args.description.clone(),
        nodes: closed_nodes,
        relays: selected_relays,
    };
    let (zip_bytes, manifest) = export_share_bundle_zip_bytes_full(
        &req,
        groups_bundle.as_ref(),
        node_meta.as_ref(),
        sync_prefs.as_ref(),
    )?;
    Ok((zip_bytes, manifest, group_count, export_warnings))
}

fn write_sync_bytes_atomic(target_path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;

    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let parent_dir = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".catcloud-sync-{}-{}.tmp",
        std::process::id(),
        generate_session_id()?
    );
    let tmp_path = parent_dir.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.flush()?;
        let _ = f.sync_all();
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if let Err(_err) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::remove_file(target_path);
        if let Err(err2) = std::fs::rename(&tmp_path, target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err2.into());
        }
    }
    Ok(())
}

fn parse_cli_ccsync_key(raw: &str) -> Result<([u8; KEY_LEN], Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("--key must not be empty");
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("catcloud://") || lower.starts_with("catcloud-sync://") {
        let parsed = parse_sync_uri(trimmed)?;
        if parsed.role != SyncRole::FileKey {
            anyhow::bail!(
                "expected role=file_key sync URI for --key, got role={}",
                parsed.role.as_str()
            );
        }
        return Ok((parsed.key, parsed.fingerprint));
    }
    let decoded = decode_base64_flex(trimmed)?;
    if decoded.len() != KEY_LEN {
        anyhow::bail!(
            "--key must decode to exactly {KEY_LEN} bytes, got {}",
            decoded.len()
        );
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&decoded);
    Ok((key, None))
}

pub(super) fn open_cli_ccsync_file(
    path: &Path,
    key_input: Option<&str>,
    password_input: Option<&str>,
) -> Result<Vec<u8>> {
    let raw = read_file_with_limit(path, MAX_SYNC_ENVELOPE_BYTES, "ccsync envelope")?;
    let header = inspect_envelope_header(&raw)?;
    match header.kdf_mode {
        KDF_MODE_RAW_KEY => {
            let key_str = key_input
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("this .ccsync file requires --key (file_key URI or 32-byte Base64)")?;
            let (key, expected_fp) = parse_cli_ccsync_key(key_str)?;
            let zip_bytes = open_with_key(&raw, &key)?;
            if let Some(fp) = expected_fp {
                let actual_fp = plaintext_fingerprint(&zip_bytes);
                if actual_fp != fp {
                    anyhow::bail!(
                        "ccsync fingerprint mismatch (expected {fp}, got {actual_fp})"
                    );
                }
            }
            Ok(zip_bytes)
        }
        KDF_MODE_PBKDF2_SHA256 => {
            let pass = password_input
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("this .ccsync file is password-encrypted; pass --password")?;
            Ok(open_with_password(&raw, pass)?)
        }
        other => anyhow::bail!("unsupported .ccsync kdf_mode 0x{other:02x}"),
    }
}

pub(super) fn execute_share_send_ccsync(
    paths: &AppPaths,
    args: &ShareSendArgs,
    output_path: &Path,
) -> Result<(Value, String)> {
    let (zip_bytes, manifest, group_count, export_warnings) =
        build_cli_sync_export_zip_with_warnings(paths, args)?;
    let fingerprint = plaintext_fingerprint(&zip_bytes);
    let key = generate_random_key()?;
    let envelope = seal_with_key(&zip_bytes, &key, "")?;
    write_sync_bytes_atomic(output_path, &envelope)?;

    let key_uri = format_sync_uri(&SyncUri {
        role: SyncRole::FileKey,
        endpoint: None,
        hosts: Vec::new(),
        port: None,
        sid: None,
        url: None,
        fingerprint: Some(fingerprint.clone()),
        key,
    })?;
    let display_output = redact_path_for_display(&output_path.to_string_lossy());
    let out = json!({
        "ok": true,
        "sanitized": true,
        "mode": "ccsync_file",
        "output": &display_output,
        "fingerprint": &fingerprint,
        "key_uri": &key_uri,
        "payload_bytes": envelope.len(),
        "node_count": manifest.node_count,
        "relay_count": manifest.relay_count,
        "group_count": group_count,
        "manifest": &manifest,
        "warnings": &export_warnings,
    });
    let mut human = format!(
        "Exported encrypted .ccsync bundle `{}` to {} ({} node(s), {} relay(s), {} group(s), {} bytes, fp={}).\nKey URI: {}",
        manifest.name,
        display_output,
        manifest.node_count,
        manifest.relay_count,
        group_count,
        envelope.len(),
        fingerprint,
        key_uri,
    );
    if !export_warnings.is_empty() {
        human.push_str(&format!(
            "\nWARNING: {} export warning(s): {}",
            export_warnings.len(),
            export_warnings.join(" | ")
        ));
    }
    if !args.no_qr {
        if let Ok(qr_ascii) = render_qr_terminal(&key_uri) {
            human.push('\n');
            human.push_str(&qr_ascii);
        }
    }
    Ok((out, human))
}

async fn handle_share_send(paths: &AppPaths, as_json: bool, args: ShareSendArgs) -> Result<()> {
    if let Some(ref output_path) = args.ccsync_output {
        let (out, human) = execute_share_send_ccsync(paths, &args, output_path)?;
        return emit_output(as_json, &out, &human);
    }

    let (zip_bytes, manifest, group_count, export_warnings) =
        build_cli_sync_export_zip_with_warnings(paths, &args)?;
    let fingerprint = plaintext_fingerprint(&zip_bytes);
    let payload_bytes = zip_bytes.len();

    if let Some(ref push_uri) = args.push_uri {
        push_sync_bundle_via_uri(push_uri, &zip_bytes).await?;
        let out = json!({
            "ok": true,
            "sanitized": true,
            "mode": "lan_push_uri",
            "fingerprint": &fingerprint,
            "payload_bytes": payload_bytes,
            "node_count": manifest.node_count,
            "relay_count": manifest.relay_count,
            "group_count": group_count,
            "warnings": &export_warnings,
        });
        let mut human = format!(
            "Pushed encrypted sync bundle `{}` ({} node(s), {} relay(s), {} group(s), fp={}).",
            manifest.name, manifest.node_count, manifest.relay_count, group_count, fingerprint
        );
        if !export_warnings.is_empty() {
            human.push_str(&format!(
                " WARNING: {} export warning(s): {}",
                export_warnings.len(),
                export_warnings.join(" | ")
            ));
        }
        return emit_output(as_json, &out, &human);
    }

    if let Some(ref push_addr) = args.push_addr {
        let pin = args
            .pin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("--push-addr requires --pin <6-digit-code>")?;
        push_sync_bundle_via_pin(push_addr, pin, &zip_bytes).await?;
        let out = json!({
            "ok": true,
            "sanitized": true,
            "mode": "lan_push_pin",
            "fingerprint": &fingerprint,
            "payload_bytes": payload_bytes,
            "node_count": manifest.node_count,
            "relay_count": manifest.relay_count,
            "group_count": group_count,
            "warnings": &export_warnings,
        });
        let mut human = format!(
            "Pushed encrypted sync bundle `{}` via PIN ({} node(s), {} relay(s), {} group(s), fp={}).",
            manifest.name, manifest.node_count, manifest.relay_count, group_count, fingerprint
        );
        if !export_warnings.is_empty() {
            human.push_str(&format!(
                " WARNING: {} export warning(s): {}",
                export_warnings.len(),
                export_warnings.join(" | ")
            ));
        }
        return emit_output(as_json, &out, &human);
    }

    let opts = LanSyncServerOptions {
        bind_host: args.bind.clone(),
        bind_port: args.port,
        custom_endpoint: args.endpoint.clone().filter(|s| !s.trim().is_empty()),
        ttl_secs: args.ttl.clamp(30, 900),
        allow_multiple: args.allow_multiple,
    };
    let mut server = LanSyncSendServer::start(zip_bytes, opts).await?;
    let info = server.info().clone();
    let lan_urls: Vec<String> = info
        .hosts
        .iter()
        .map(|h| format!("http://{h}:{}", info.port))
        .collect();

    if as_json {
        let out = json!({
            "ok": true,
            "sanitized": true,
            "mode": "lan_send_server",
            "session_id": &info.sid,
            "pin_code": &info.pin,
            "port": info.port,
            "lan_urls": &lan_urls,
            "custom_endpoint": &info.custom_endpoint,
            "fingerprint": &info.fingerprint,
            "qr_uri": &info.uri,
            "expires_at_unix": info.expires_at_unix,
            "allow_multiple": info.allow_multiple,
            "payload_bytes": payload_bytes,
            "node_count": manifest.node_count,
            "relay_count": manifest.relay_count,
            "group_count": group_count,
            "warnings": &export_warnings,
        });
        use std::io::Write as _;
        println!("{}", serde_json::to_string_pretty(&out)?);
        let _ = std::io::stdout().flush();
    } else {
        println!(
            "LAN sync sender ready for `{}` ({} node(s), {} relay(s), {} group(s), fp={}).",
            manifest.name, manifest.node_count, manifest.relay_count, group_count, info.fingerprint
        );
        if !export_warnings.is_empty() {
            println!(
                "WARNING: {} export warning(s): {}",
                export_warnings.len(),
                export_warnings.join(" | ")
            );
        }
        println!("PIN: {} | URLs: {}", info.pin, lan_urls.join(", "));
        if let Some(ref ep) = info.custom_endpoint {
            println!("Endpoint: {ep}");
        }
        println!("URI: {}", info.uri);
        if !args.no_qr {
            if let Ok(qr_ascii) = render_qr_terminal(&info.uri) {
                println!("{qr_ascii}");
            }
        }
        println!("Waiting for receiver (press Ctrl+C to cancel)...");
    }

    while server.is_running() {
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    server.cancel().await;
    Ok(())
}

pub(super) fn execute_share_receive_from_zip_bytes(
    paths: &AppPaths,
    args: &ShareReceiveArgs,
    zip_bytes: &[u8],
    source_label: &str,
) -> Result<(Value, String)> {
    if args.dry_run && args.apply {
        anyhow::bail!("--dry-run and --apply cannot be specified together");
    }
    let update_mode = parse_subscription_update_mode(&args.mode)?;
    let effective_dry_run = args.dry_run || !args.apply;

    let fingerprint = plaintext_fingerprint(zip_bytes);
    let preview: ShareBundlePreview = preview_share_bundle_zip_bytes(zip_bytes)?;
    let selected_nodes = if args.no_nodes {
        Vec::new()
    } else {
        preview.nodes.clone()
    };
    let selected_relays = if args.no_relays {
        Vec::new()
    } else {
        preview.relays.clone()
    };
    let mut warnings: Vec<String> = preview
        .warnings
        .iter()
        .map(|w| sanitize_log_line(w))
        .collect();
    let group_names: Vec<String> = if args.no_groups || args.no_nodes {
        Vec::new()
    } else {
        preview
            .groups_bundle
            .as_ref()
            .map(|gb| gb.groups.iter().map(|g| g.name.clone()).collect())
            .unwrap_or_default()
    };

    if effective_dry_run {
        let redacted_nodes: Vec<ProxyNode> = selected_nodes
            .iter()
            .map(redact_node_for_readonly)
            .collect();
        let redacted_relays: Vec<PreAccelRelay> = selected_relays
            .iter()
            .map(redact_relay_for_readonly)
            .collect();
        let out = json!({
            "ok": true,
            "sanitized": true,
            "dry_run": true,
            "applied": false,
            "source": source_label,
            "fingerprint": &fingerprint,
            "manifest": &preview.manifest,
            "target_sub": &args.target_sub,
            "mode": update_mode,
            "would_import_nodes": redacted_nodes.len(),
            "would_import_relays": redacted_relays.len(),
            "would_import_groups": group_names.len(),
            "has_sync_prefs": !args.no_prefs && preview.sync_prefs.is_some(),
            "group_names": &group_names,
            "nodes": redacted_nodes,
            "relays": redacted_relays,
            "warnings": warnings,
        });
        let human = format!(
            "Sync receive dry-run preview `{}` (fp={}): {} node(s), {} relay(s), {} group(s) ready to import (pass --apply to persist).",
            preview.manifest.name,
            fingerprint,
            selected_nodes.len(),
            selected_relays.len(),
            group_names.len(),
        );
        return Ok((out, human));
    }

    if selected_nodes.is_empty() && selected_relays.is_empty() {
        anyhow::bail!("nothing to import after applying --no-nodes / --no-relays filters");
    }

    let db = open_storage(paths)?;
    let (regular_pairs, clone_pairs) = if args.no_nodes {
        (Vec::new(), Vec::new())
    } else {
        partition_imported_nodes_with_meta(&preview, None)
    };

    let (
        imported_sub_id,
        node_update_result,
        imported_nodes_count,
        target_sub_total_nodes,
        imported_relays_count,
        imported_groups_count,
        id_remap,
        backfill_warnings,
        tx_warnings,
    ) = db.run_atomic_import_transaction(|| -> catcloud_core::error::CatResult<_> {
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
            args.target_sub.as_deref(),
            args.target_sub.as_ref().map(|_| update_mode),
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

        let mut imported_sub_id: Option<String> = None;
        let mut node_update_result = None;
        let mut imported_nodes_count = 0usize;
        let mut target_sub_total_nodes: Option<usize> = None;
        let mut id_remap: HashMap<String, String> = HashMap::new();
        let mut written_node_ids: HashMap<String, String> = HashMap::new();
        let mut authoritative_written_ids: HashSet<String> = HashSet::new();
        let mut backfill_warnings: Vec<String> = Vec::new();
        let empty_backfill_scope: HashSet<String> = HashSet::new();

        if !preflight.skip_regular_subscription_write && !allowed_regular_nodes.is_empty() {
            if let Some(ref target_sub) = args.target_sub {
                let res = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                    target_sub,
                    &allowed_regular_nodes,
                    update_mode,
                    &preflight.preserved_target_sub_node_ids,
                    &preflight.protected_readonly_target_sub_node_ids,
                )?;
                if let Some(ref custom_name) = args.name {
                    let trimmed = custom_name.trim();
                    if !trimmed.is_empty() {
                        let _ = db.rename_subscription(target_sub, trimmed)?;
                    }
                }
                imported_nodes_count = allowed_regular_nodes.len();
                target_sub_total_nodes = Some(res.total_count);
                imported_sub_id = Some(target_sub.clone());
                id_remap = res.id_remap.clone();
                written_node_ids = res.written_node_ids_by_incoming_id.clone();
                for lid in &res.written_local_ids {
                    let trimmed = lid.trim();
                    if !trimmed.is_empty() {
                        authoritative_written_ids.insert(trimmed.to_string());
                    }
                }
                backfill_warnings = res.backfill_warnings.clone();
                node_update_result = Some(res);
            } else {
                let new_sub_id =
                    generate_migration_subscription_id().replacen("migrated-", "sync-", 1);
                let sub_name = args
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| preview.manifest.name.clone());
                let sub_rec = SubscriptionRecord {
                    id: new_sub_id.clone(),
                    name: sub_name,
                    kind: SubscriptionKind::File,
                    url_or_cmd: source_label.to_string(),
                    ..Default::default()
                };
                db.upsert_subscription(&sub_rec)?;
                let res = db.update_subscription_nodes_with_mode_preserving_and_readonly(
                    &new_sub_id,
                    &allowed_regular_nodes,
                    SubscriptionUpdateMode::ReplaceLatest,
                    &HashSet::new(),
                    &preflight.protected_readonly_target_sub_node_ids,
                )?;
                imported_nodes_count = res.total_count;
                imported_sub_id = Some(new_sub_id);
                id_remap = res.id_remap.clone();
                written_node_ids = res.written_node_ids_by_incoming_id.clone();
                for lid in &res.written_local_ids {
                    let trimmed = lid.trim();
                    if !trimmed.is_empty() {
                        authoritative_written_ids.insert(trimmed.to_string());
                    }
                }
                backfill_warnings = res.backfill_warnings.clone();
                node_update_result = Some(res);
            }
        }

        let clone_res = persist_imported_local_clones_with_guards(
            &db,
            &allowed_clone_pairs,
            &ambiguous_sync_keys,
            &preflight.protected_readonly_target_sub_node_ids,
        )?;
        imported_nodes_count += clone_res.persisted_count;
        authoritative_written_ids.extend(clone_res.written_clone_ids);
        let clone_sync_key_map = clone_res.sync_key_to_node_id;
        for w in clone_res.warnings {
            push_warn(w);
        }

        let imported_relays_count = if !selected_relays.is_empty() {
            let (count, relay_warnings) =
                catcloud_core::preaccel::import_relays_dedup_into_storage(&db, selected_relays)?;
            for w in relay_warnings {
                push_warn(w);
            }
            count
        } else {
            0
        };

        let sync_key_map = if imported_nodes_count > 0 {
            let (sk_map, resolve_warns) = resolve_imported_sync_key_map_with_ambiguity(
                &db,
                &allowed_regular_pairs,
                &written_node_ids,
                imported_sub_id.as_deref(),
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
            && imported_nodes_count == 0
            && !preview.nodes.is_empty())
            || (imported_nodes_count == 0
                && (!regular_pairs.is_empty() || !clone_pairs.is_empty()));
        let imported_groups_count =
            if !args.no_groups && !args.no_nodes && !skip_groups_on_rejected_nodes {
                if let Some(ref gb) = preview.groups_bundle {
                    let (count, group_warnings) =
                        merge_imported_groups_into_storage_with_sync_keys_and_ambiguity(
                            &db,
                            gb,
                            &sync_key_map,
                            &ambiguous_sync_keys,
                            Some(&empty_backfill_scope),
                        )?;
                    for w in group_warnings {
                        push_warn(w);
                    }
                    count
                } else {
                    0
                }
            } else {
                0
            };
        if imported_nodes_count > 0 {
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
            if let Some(ref mut update_res) = node_update_result {
                update_res.backfill_warnings = backfill_warnings
                    .iter()
                    .map(|w| sanitize_multiline_text(w))
                    .collect();
            }
        }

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
            imported_sub_id,
            node_update_result,
            imported_nodes_count,
            target_sub_total_nodes,
            imported_relays_count,
            imported_groups_count,
            id_remap,
            backfill_warnings,
            tx_warnings,
        ))
    })?;

    if node_update_result.is_some() {
        let _ = sync_active_single_node_after_mutation(paths, &db, &id_remap)?;
    }
    let backfill_warnings: Vec<String> = backfill_warnings
        .into_iter()
        .map(|w| sanitize_multiline_text(&w))
        .collect();
    for w in tx_warnings {
        let sanitized = sanitize_multiline_text(&w);
        if !warnings.contains(&sanitized) {
            warnings.push(sanitized);
        }
    }
    for warn_msg in &backfill_warnings {
        if !warnings.contains(warn_msg) {
            warnings.push(warn_msg.clone());
        }
    }

    let mut sync_prefs_summary = None;
    if !args.no_prefs && (imported_nodes_count > 0 || imported_relays_count > 0) {
        if let Some(ref sp) = preview.sync_prefs {
            let all_relays = db.list_preaccel_relays(false)?;
            match config::load_or_default(paths) {
                Ok(mut cfg) => {
                    let summary = apply_imported_sync_prefs_into_config(&mut cfg, sp, &all_relays);
                    for w in &summary.warnings {
                        warnings.push(sanitize_multiline_text(w));
                    }
                    if summary.changed {
                        config::save_full_replacing_preaccel_locked(paths, &mut cfg)?;
                    }
                    sync_prefs_summary = Some(summary);
                }
                Err(err) => {
                    warnings.push(sanitize_multiline_text(&format!(
                        "跳过应用同步网络偏好（无法读取本机配置）：{err}"
                    )));
                }
            }
        }
    }

    drop(db);
    let sync_prefs_applied = sync_prefs_summary.as_ref().is_some_and(|s| s.changed);
    let has_any_change = imported_nodes_count > 0
        || imported_relays_count > 0
        || imported_groups_count > 0
        || sync_prefs_applied;
    let live_reload_signaled = if has_any_change {
        signal_config_reload_for_data_dir(&paths.root_data_dir)
    } else {
        false
    };

    let out = json!({
        "ok": true,
        "sanitized": true,
        "dry_run": false,
        "applied": true,
        "source": source_label,
        "fingerprint": &fingerprint,
        "manifest": &preview.manifest,
        "subscription_id": &imported_sub_id,
        "mode": update_mode,
        "imported_nodes": imported_nodes_count,
        "target_sub_total_nodes": target_sub_total_nodes,
        "imported_relays": imported_relays_count,
        "imported_groups": imported_groups_count,
        "sync_prefs_applied": sync_prefs_applied,
        "sync_prefs_summary": sync_prefs_summary,
        "node_update": node_update_result,
        "warnings": warnings,
        "backfill_warnings": backfill_warnings,
        "live_reload_signaled": live_reload_signaled,
    });
    let mut human = format!(
        "Imported sync bundle `{}` (fp={}): {} node(s), {} relay(s), {} group(s).",
        preview.manifest.name,
        fingerprint,
        imported_nodes_count,
        imported_relays_count,
        imported_groups_count
    );
    if !backfill_warnings.is_empty() {
        human.push_str(&format!(
            " WARNING: {} legacy dialer-proxy backfill warning(s): {}",
            backfill_warnings.len(),
            backfill_warnings.join(" | ")
        ));
    }
    Ok((out, human))
}

async fn handle_share_receive(
    paths: &AppPaths,
    as_json: bool,
    args: ShareReceiveArgs,
) -> Result<()> {
    if args.dry_run && args.apply {
        anyhow::bail!("--dry-run and --apply cannot be specified together");
    }

    let (zip_bytes, source_label) = if let Some(ref ccsync_path) = args.ccsync {
        let bytes = open_cli_ccsync_file(
            ccsync_path,
            args.key.as_deref(),
            args.password.as_deref(),
        )?;
        let label = redact_path_for_display(&ccsync_path.to_string_lossy());
        (bytes, label)
    } else if args.listen {
        let opts = LanSyncServerOptions {
            bind_host: args.bind.clone(),
            bind_port: args.port,
            custom_endpoint: args.endpoint.clone().filter(|s| !s.trim().is_empty()),
            ttl_secs: args.ttl.clamp(30, 900),
            allow_multiple: false,
        };
        let mut server = LanSyncReceiveServer::start(opts).await?;
        let info = server.info().clone();
        let lan_urls: Vec<String> = info
            .hosts
            .iter()
            .map(|h| format!("http://{h}:{}", info.port))
            .collect();

        // Emit listener details to stderr in --json mode so stdout remains a single valid JSON document.
        if as_json {
            eprintln!(
                "{}",
                serde_json::to_string(&json!({
                    "event": "listening",
                    "session_id": &info.sid,
                    "pin_code": &info.pin,
                    "port": info.port,
                    "lan_urls": &lan_urls,
                    "custom_endpoint": &info.custom_endpoint,
                    "qr_uri": &info.uri,
                    "expires_at_unix": info.expires_at_unix,
                }))?
            );
        } else {
            println!("LAN sync receiver listening on {}", lan_urls.join(", "));
            println!("PIN: {}", info.pin);
            if let Some(ref ep) = info.custom_endpoint {
                println!("Endpoint: {ep}");
            }
            println!("URI: {}", info.uri);
            if !args.no_qr {
                if let Ok(qr_ascii) = render_qr_terminal(&info.uri) {
                    println!("{qr_ascii}");
                }
            }
            println!("Waiting for sender push (press Ctrl+C to cancel)...");
        }

        let received = server.recv_bundle().await;
        let close_reason = server.close_reason();
        server.cancel().await;
        let bundle = match received {
            Some(b) => b,
            None => {
                let reason_msg = match close_reason.as_deref() {
                    Some("expired") => "receiver timed out before receiving a sync bundle",
                    Some("destroyed") => {
                        "receiver self-destructed after too many failed authentication attempts"
                    }
                    _ => "receiver closed before receiving a sync bundle",
                };
                anyhow::bail!("{reason_msg}");
            }
        };
        (bundle.zip_bytes, "sync://listen".to_string())
    } else if let Some(ref addr) = args.addr {
        let pin = args
            .pin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("--addr requires --pin <6-digit-code>")?;
        let bytes = fetch_sync_bundle_via_pin(addr, pin).await?;
        (bytes, "sync://pin".to_string())
    } else if let Some(raw_source) = args.uri.as_deref().or(args.source.as_deref()) {
        let trimmed = raw_source.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("catcloud://") || lower.starts_with("catcloud-sync://") {
            let parsed = parse_sync_uri(trimmed)?;
            match parsed.role {
                SyncRole::Pull => (fetch_sync_bundle_via_uri(trimmed).await?, "sync://pull".to_string()),
                SyncRole::RelayUrl => (fetch_relay_url_bundle(trimmed).await?, "sync://relay_url".to_string()),
                SyncRole::Push => {
                    anyhow::bail!("received role=push URI; use `catcloud share send --push-uri` on the sender instead");
                }
                SyncRole::FileKey => {
                    anyhow::bail!("received role=file_key URI; pass `--ccsync <FILE> --key <URI>` instead");
                }
            }
        } else if let Some(pin) = args.pin.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let bytes = fetch_sync_bundle_via_pin(trimmed, pin).await?;
            (bytes, "sync://pin".to_string())
        } else {
            anyhow::bail!(
                "source `{}` is not a catcloud://sync/v1 URI; pass --pin for LAN address or --ccsync for encrypted files",
                sanitize_log_line(trimmed)
            );
        }
    } else {
        anyhow::bail!(
            "please specify a sync source: <URI>, --uri, --addr + --pin, --ccsync + --key/--password, or --listen"
        );
    };

    let (out, human) = execute_share_receive_from_zip_bytes(paths, &args, &zip_bytes, &source_label)?;
    emit_output(as_json, &out, &human)
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::models::MultiGroup;
    use catcloud_core::probe::generate_controller_secret;
    use catcloud_core::share_bundle::{
        build_share_groups_bundle, export_share_bundle_zip_bytes_with_groups,
    };

    fn build_bundle_with_hk_group() -> Vec<u8> {
        let hk = ProxyNode {
            id: "hk-front-src".to_string(),
            sub_id: "sub-src".to_string(),
            name: "HK-Front-01".to_string(),
            protocol: "anytls".to_string(),
            server: "198.51.100.11".to_string(),
            port: 8443,
            raw_config: json!({
                "name": "HK-Front-01",
                "type": "anytls",
                "server": "198.51.100.11",
                "port": 8443,
                "password": "demo-password"
            }),
            enabled: true,
            ..Default::default()
        };
        let group = MultiGroup {
            id: "grp-hk-src".to_string(),
            name: "香港前置组".to_string(),
            member_node_ids: vec![hk.id.clone()],
            active_node_id: Some(hk.id.clone()),
            ..Default::default()
        };
        let groups_bundle = build_share_groups_bundle(
            std::slice::from_ref(&group),
            std::slice::from_ref(&hk),
            Some(group.id.as_str()),
            None,
        );
        let req = ShareBundleExportRequest {
            name: "HK Relay Pack".to_string(),
            description: None,
            nodes: vec![hk],
            relays: Vec::new(),
        };
        let (zip_bytes, _) =
            export_share_bundle_zip_bytes_with_groups(&req, Some(&groups_bundle))
                .expect("export bundle with group");
        zip_bytes
    }

    fn seed_pending_legacy_group_landing(paths: &AppPaths) {
        let db = open_storage(paths).expect("open db");
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-existing".to_string(),
            name: "Existing Sub".to_string(),
            kind: SubscriptionKind::File,
            url_or_cmd: "existing.yaml".to_string(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();
        let tw = ProxyNode {
            id: "tw-legacy-wait".to_string(),
            sub_id: "sub-existing".to_string(),
            name: "TW-Landing".to_string(),
            protocol: "anytls".to_string(),
            server: "203.0.113.88".to_string(),
            port: 8443,
            raw_config: json!({
                "name": "TW-Landing",
                "type": "anytls",
                "server": "203.0.113.88",
                "port": 8443,
                "dialer-proxy": "香港前置组"
            }),
            enabled: true,
            ..Default::default()
        };
        db.upsert_node(&tw).unwrap();
        assert_eq!(
            db.get_node("tw-legacy-wait").unwrap().unwrap().chain_dialer,
            None,
            "before group import, legacy group dialer-proxy cannot backfill yet"
        );
    }

    #[test]
    fn cli_share_import_and_receive_backfill_legacy_group_dialer_after_group_merge() {
        let zip_bytes = build_bundle_with_hk_group();

        // 1. `share import` scopes legacy backfill strictly to newly written nodes and never
        //    mutates unselected legacy nodes in pre-existing subscriptions.
        let import_dir = std::env::temp_dir().join(format!(
            "catcloud-cli-share-import-backfill-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&import_dir);
        let import_paths = AppPaths::from_data_dir(import_dir.clone(), true).unwrap();
        seed_pending_legacy_group_landing(&import_paths);
        let zip_path = import_dir.join("bundle.zip");
        std::fs::write(&zip_path, &zip_bytes).unwrap();

        let (imp_out, _) = execute_share_import(
            &import_paths,
            ShareImportArgs {
                file_pos: Some(zip_path),
                file: None,
                dry_run: false,
                apply: true,
                target_sub: None,
                name: None,
                mode: "merge".to_string(),
                no_relays: false,
                no_nodes: false,
            },
        )
        .expect("share import apply");
        assert_eq!(imp_out["imported_groups"], json!(1));
        {
            let db = open_storage(&import_paths).unwrap();
            let groups = db.list_multi_groups().unwrap();
            assert!(
                groups.iter().any(|g| g.name == "香港前置组"),
                "imported group persisted"
            );
            // Unselected legacy node in an unrelated pre-existing subscription MUST remain untouched.
            let tw_after = db.get_node("tw-legacy-wait").unwrap().unwrap();
            assert_eq!(
                tw_after.chain_dialer, None,
                "share import must not mutate unselected legacy nodes in other subscriptions"
            );
            assert_eq!(
                tw_after.legacy_raw_dialer_proxy(),
                Some("香港前置组"),
                "unselected legacy raw dialer-proxy must stay intact"
            );
        }
        let _ = std::fs::remove_dir_all(&import_dir);

        // 2. `share receive` also scopes legacy backfill strictly to newly written nodes and
        //    never mutates unselected legacy nodes in pre-existing subscriptions.
        let recv_dir = std::env::temp_dir().join(format!(
            "catcloud-cli-share-receive-backfill-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&recv_dir);
        let recv_paths = AppPaths::from_data_dir(recv_dir.clone(), true).unwrap();
        seed_pending_legacy_group_landing(&recv_paths);

        let recv_args = ShareReceiveArgs {
            source: None,
            uri: None,
            addr: None,
            pin: None,
            ccsync: None,
            key: None,
            password: None,
            listen: false,
            bind: "127.0.0.1".to_string(),
            port: 0,
            endpoint: None,
            ttl: 60,
            no_qr: true,
            dry_run: false,
            apply: true,
            target_sub: None,
            name: None,
            mode: "merge".to_string(),
            no_nodes: false,
            no_relays: false,
            no_groups: false,
            no_prefs: false,
        };
        let (recv_out, _) = execute_share_receive_from_zip_bytes(
            &recv_paths,
            &recv_args,
            &zip_bytes,
            "sync://test",
        )
        .expect("share receive apply");
        assert_eq!(recv_out["imported_groups"], json!(1));
        {
            let db = open_storage(&recv_paths).unwrap();
            let groups = db.list_multi_groups().unwrap();
            assert!(
                groups.iter().any(|g| g.name == "香港前置组"),
                "received group persisted"
            );
            let tw_after = db.get_node("tw-legacy-wait").unwrap().unwrap();
            assert_eq!(
                tw_after.chain_dialer, None,
                "share receive must not mutate unselected legacy nodes in other subscriptions"
            );
            assert_eq!(
                tw_after.legacy_raw_dialer_proxy(),
                Some("香港前置组"),
                "unselected legacy raw dialer-proxy must stay intact"
            );
        }
        let _ = std::fs::remove_dir_all(&recv_dir);
    }

    #[test]
    fn cli_sync_export_omits_sync_prefs_when_config_missing_or_unreadable() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-cli-sync-missing-cfg-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        {
            let db = open_storage(&paths).unwrap();
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-1".to_string(),
                name: "Sub1".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "s.yaml".to_string(),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
            db.upsert_node(&ProxyNode {
                id: "n-1".to_string(),
                sub_id: "sub-1".to_string(),
                name: "JP-01".to_string(),
                protocol: "anytls".to_string(),
                server: "198.51.100.51".to_string(),
                port: 8443,
                raw_config: json!({
                    "name": "JP-01",
                    "type": "anytls",
                    "server": "198.51.100.51",
                    "port": 8443,
                    "password": "demo"
                }),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        }

        let send_args = ShareSendArgs {
            name: "NoCfg".to_string(),
            description: None,
            node_ids: None,
            sub_id: None,
            all_nodes: true,
            relay_ids: None,
            all_relays: false,
            no_groups: false,
            endpoint: None,
            bind: "127.0.0.1".to_string(),
            port: 0,
            ttl: 60,
            allow_multiple: false,
            push_uri: None,
            push_addr: None,
            pin: None,
            ccsync_output: None,
            no_qr: true,
        };

        // 1. Missing config.json -> must NOT fabricate default sync_prefs.json.
        let (zip_missing, _, _) = build_cli_sync_export_zip(&paths, &send_args).unwrap();
        let preview_missing = preview_share_bundle_zip_bytes(&zip_missing).unwrap();
        assert!(
            preview_missing.sync_prefs.is_none(),
            "missing config.json must emit sync_prefs = None"
        );

        // 2. Corrupt/unreadable config.json -> must NOT fabricate default sync_prefs.json.
        std::fs::write(&paths.config_path, b"{not-valid-json").unwrap();
        let (zip_corrupt, _, _) = build_cli_sync_export_zip(&paths, &send_args).unwrap();
        let preview_corrupt = preview_share_bundle_zip_bytes(&zip_corrupt).unwrap();
        assert!(
            preview_corrupt.sync_prefs.is_none(),
            "corrupt config.json must emit sync_prefs = None"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_share_receive_applies_whitelisted_sync_prefs_and_respects_no_prefs_flag() {
        use catcloud_core::models::{AppConfig, PreAccelDispatchStrategy, ThemeMode};

        let src_dir = std::env::temp_dir().join(format!(
            "catcloud-cli-prefs-src-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&src_dir);
        let src_paths = AppPaths::from_data_dir(src_dir.clone(), true).unwrap();
        {
            let db = open_storage(&src_paths).unwrap();
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-s".to_string(),
                name: "Src".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "s.yaml".to_string(),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
            db.upsert_node(&ProxyNode {
                id: "n-s".to_string(),
                sub_id: "sub-s".to_string(),
                name: "JP-Src".to_string(),
                protocol: "anytls".to_string(),
                server: "198.51.100.52".to_string(),
                port: 8443,
                raw_config: json!({
                    "name": "JP-Src",
                    "type": "anytls",
                    "server": "198.51.100.52",
                    "port": 8443,
                    "password": "demo"
                }),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
            let relay = PreAccelRelay {
                id: "src-relay-1".to_string(),
                name: "Campus-Relay-443".to_string(),
                provider: "tencent".to_string(),
                region: "CN-SH".to_string(),
                server: "198.51.100.53".to_string(),
                port: 443,
                protocol: "anytls".to_string(),
                password: "relay-demo-password".to_string(),
                sni: None,
                skip_cert_verify: true,
                priority: 10,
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
            };
            db.upsert_preaccel_relay(&relay).unwrap();

            let mut src_cfg = AppConfig::default();
            src_cfg.preaccel.sync_unified_enabled(true);
            src_cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::LoadBalance;
            src_cfg.preaccel.auto_failover = false;
            src_cfg.preaccel.active_relay_id = Some(relay.id);
            src_cfg.preaccel.campus_direct_domains = vec!["campus.example.edu".to_string()];
            src_cfg.rules_override.global_prepend_rules =
                vec!["DOMAIN-SUFFIX,openai.com,PROXY".to_string()];
            config::save(&src_paths, &src_cfg).unwrap();
        }

        let send_args = ShareSendArgs {
            name: "Prefs Sync".to_string(),
            description: None,
            node_ids: None,
            sub_id: None,
            all_nodes: true,
            relay_ids: None,
            all_relays: true,
            no_groups: false,
            endpoint: None,
            bind: "127.0.0.1".to_string(),
            port: 0,
            ttl: 60,
            allow_multiple: false,
            push_uri: None,
            push_addr: None,
            pin: None,
            ccsync_output: None,
            no_qr: true,
        };
        let (zip_bytes, _, _) = build_cli_sync_export_zip(&src_paths, &send_args).unwrap();

        let make_rx = |tag: &str| {
            let rx_dir = std::env::temp_dir().join(format!(
                "catcloud-cli-prefs-{tag}-{}",
                &generate_controller_secret()[..12]
            ));
            let _ = std::fs::remove_dir_all(&rx_dir);
            let rx_paths = AppPaths::from_data_dir(rx_dir.clone(), true).unwrap();
            let mut rx_cfg = AppConfig::default();
            rx_cfg.mixed_port = 18888;
            rx_cfg.personalization.theme_mode = ThemeMode::MidnightBlue;
            rx_cfg.preaccel.sync_unified_enabled(false);
            config::save(&rx_paths, &rx_cfg).unwrap();
            (rx_dir, rx_paths)
        };

        let base_recv_args = |no_prefs: bool| ShareReceiveArgs {
            source: None,
            uri: None,
            addr: None,
            pin: None,
            ccsync: None,
            key: None,
            password: None,
            listen: false,
            bind: "127.0.0.1".to_string(),
            port: 0,
            endpoint: None,
            ttl: 60,
            no_qr: true,
            dry_run: false,
            apply: true,
            target_sub: None,
            name: None,
            mode: "merge".to_string(),
            no_nodes: false,
            no_relays: false,
            no_groups: false,
            no_prefs,
        };

        // 1. Default (`--no-prefs` false) applies whitelisted prefs while keeping local port/theme.
        let (rx_apply_dir, rx_apply_paths) = make_rx("apply");
        let (out_apply, _) = execute_share_receive_from_zip_bytes(
            &rx_apply_paths,
            &base_recv_args(false),
            &zip_bytes,
            "sync://test",
        )
        .unwrap();
        assert_eq!(out_apply["sync_prefs_applied"], json!(true));
        let applied_cfg = config::load_or_default(&rx_apply_paths).unwrap();
        assert!(applied_cfg.preaccel.enabled);
        assert_eq!(
            applied_cfg.preaccel.dispatch_strategy,
            PreAccelDispatchStrategy::LoadBalance
        );
        assert!(!applied_cfg.preaccel.auto_failover);
        assert!(applied_cfg.preaccel.active_relay_id.is_some());
        assert!(
            applied_cfg
                .preaccel
                .campus_direct_domains
                .iter()
                .any(|d| d == "campus.example.edu")
        );
        assert!(
            applied_cfg
                .rules_override
                .global_prepend_rules
                .iter()
                .any(|r| r == "DOMAIN-SUFFIX,openai.com,PROXY")
        );
        assert_eq!(applied_cfg.mixed_port, 18888);
        assert_eq!(applied_cfg.personalization.theme_mode, ThemeMode::MidnightBlue);

        // 2. `--no-prefs` skips applying sync_prefs completely.
        let (rx_skip_dir, rx_skip_paths) = make_rx("skip");
        let (out_skip, _) = execute_share_receive_from_zip_bytes(
            &rx_skip_paths,
            &base_recv_args(true),
            &zip_bytes,
            "sync://test",
        )
        .unwrap();
        assert_eq!(out_skip["sync_prefs_applied"], json!(false));
        let skipped_cfg = config::load_or_default(&rx_skip_paths).unwrap();
        assert!(!skipped_cfg.preaccel.enabled);
        assert_eq!(
            skipped_cfg.preaccel.dispatch_strategy,
            PreAccelDispatchStrategy::Auto
        );
        assert!(skipped_cfg.preaccel.campus_direct_domains.is_empty());

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&rx_apply_dir);
        let _ = std::fs::remove_dir_all(&rx_skip_dir);
    }
}
