//! `node` and `sub` subcommand handlers and subscription refresh logic.

use anyhow::{Context, Result};
use catcloud_core::config;
use catcloud_core::models::{
    ChainDialerTarget, LOCAL_CHAIN_CLONES_SUB_ID, LOCAL_CHAIN_CLONES_SUB_URL, MultiGroup,
    NodeFilter, ProxyNode, SubscriptionKind, SubscriptionRecord, SubscriptionUnavailableReason,
    strip_raw_dialer_proxy_keys, validate_chain_dialer_bindings, validate_group_chain_safety,
};
use catcloud_core::probe::generate_controller_secret;
use catcloud_core::process_guard::signal_config_reload_for_data_dir;
use catcloud_core::sanitize::{redact_node_for_readonly, redact_path_for_display, sanitize_log_line};
use catcloud_core::storage::{Storage, is_valid_http_subscription_url};
use catcloud_core::subscription::migrator::{
    MigrationDanglingRulePolicy, MigrationImportOptions, MigrationPreview,
    apply_migration_rules_for_subscription, generate_migration_subscription_id,
    import_migration_preview, merge_subscription_migrated_rules,
    remove_subscription_migrated_rules, scan_custom_path_readonly, scan_local_clients,
};
use catcloud_core::subscription::parser::{
    FetchOptions, SubscriptionUserInfo, TrafficFetchError, apply_parsed_subscription_with_report,
    fetch_and_parse_subscription_with_fallback, fetch_subscription_traffic_only_with_fallback,
    normalize_subscription_input_url, parse_subscription_payload,
};
use catcloud_core::subscription::process_attach::{
    ProcessCandidate, inspect_process_source, list_process_candidates,
};
use catcloud_core::AppPaths;
use chrono::Utc;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::Duration;
use super::args::{
    AlreadyEmittedJsonError, NodeCloneArgs, NodeCommand, NodeDeleteArgs, NodeRenameArgs,
    NodeSetChainArgs, SubCommand,
};
use super::redact_helpers::{
    emit_output, open_storage, redact_migration_preview, redact_process_candidate,
    redact_process_inspection, redact_subscription_for_readonly, sanitize_subscription_error,
    sync_active_single_node_after_mutation,
};

pub(super) async fn handle_node(paths: &AppPaths, as_json: bool, action: NodeCommand) -> Result<()> {
    match action {
        NodeCommand::List(args) => {
            let db = open_storage(paths)?;
            let mut filter = NodeFilter::default();
            if let Some(sub) = args.sub {
                filter.sub_ids = Some(vec![sub]);
            }
            if let Some(region) = args.region {
                filter.region_codes = Some(vec![region]);
            }
            filter.max_multiplier = args.max_multiplier;
            if let Some(proto) = args.protocol {
                filter.protocols = Some(vec![proto]);
            }
            if args.only_443 {
                filter.is_443_native = Some(true);
            }
            if args.only_google_clean {
                filter.google_clean_only = true;
            }
            filter.keyword = args.query;
            let raw_nodes = db.query_nodes(&filter)?;
            let nodes: Vec<ProxyNode> = if args.reveal_secrets {
                raw_nodes
            } else {
                raw_nodes.iter().map(redact_node_for_readonly).collect()
            };
            let out = json!({
                "ok": true,
                "sanitized": !args.reveal_secrets,
                "count": nodes.len(),
                "nodes": nodes
            });
            let human = format!(
                "Found {} matching node(s) (sanitized={}).",
                nodes.len(),
                !args.reveal_secrets
            );
            emit_output(as_json, &out, &human)
        }

        NodeCommand::Import(args) => {
            if args.sub_id.trim() == LOCAL_CHAIN_CLONES_SUB_ID {
                anyhow::bail!(
                    "「链式节点副本」（{}）为本地托管订阅，始终保持锁定，不允许通过导入覆盖",
                    LOCAL_CHAIN_CLONES_SUB_ID
                );
            }
            let mut db = open_storage(paths)?;
            if let Some(existing) = db.get_subscription(&args.sub_id)? {
                if existing.nodes_locked {
                    anyhow::bail!(
                        "目标订阅 `{}` 已锁定节点，已阻止导入覆盖原有节点。请先执行 `catcloud sub update {} --lock-nodes false` 解锁后再导入",
                        args.sub_id,
                        args.sub_id
                    );
                }
            }
            let (sub_rec, parsed) = if let Some(file) = args.file {
                let bytes = std::fs::read(&file).with_context(|| {
                    format!(
                        "无法读取本地订阅文件：{}",
                        redact_path_for_display(&file.to_string_lossy())
                    )
                })?;
                let sub_rec = SubscriptionRecord {
                    id: args.sub_id.clone(),
                    name: args.name.clone(),
                    kind: SubscriptionKind::File,
                    url_or_cmd: file.to_string_lossy().to_string(),
                    ..Default::default()
                };
                let parsed = parse_subscription_payload(&args.sub_id, &bytes, None)?;
                (sub_rec, parsed)
            } else if let Some(url) = args.url {
                let sub_rec = SubscriptionRecord {
                    id: args.sub_id.clone(),
                    name: args.name.clone(),
                    kind: SubscriptionKind::Url,
                    url_or_cmd: url,
                    ..Default::default()
                };
                let proxy_candidates = build_subscription_proxy_candidates(paths);
                let parsed = fetch_and_parse_subscription_with_fallback(
                    &sub_rec,
                    Duration::from_secs(20),
                    &proxy_candidates,
                    &FetchOptions::default(),
                )
                .await?;
                (sub_rec, parsed)
            } else {
                anyhow::bail!("请提供 --file（本地订阅文件）或 --url（订阅链接）");
            };
            let report = apply_parsed_subscription_with_report(&mut db, &sub_rec, &parsed)?;
            let count = report.node_count;
            let _ = db.ensure_default_group_if_empty();
            drop(db);
            let live_reload_signaled = signal_config_reload_for_data_dir(&paths.root_data_dir);
            let backfill_warnings: Vec<String> = report
                .backfill_warnings
                .iter()
                .map(|w| sanitize_log_line(w))
                .collect();
            let mut warnings: Vec<String> = parsed
                .warnings
                .iter()
                .map(|w| sanitize_log_line(w))
                .collect();
            warnings.extend(backfill_warnings.iter().cloned());
            let out = json!({
                "ok": true,
                "sub_id": args.sub_id,
                "imported_nodes": count,
                "format": format!("{:?}", parsed.format),
                "warnings": warnings,
                "backfill_warnings": backfill_warnings,
                "live_reload_signaled": live_reload_signaled,
            });
            let human = if backfill_warnings.is_empty() {
                format!("Imported {count} node(s) into subscription `{}`.", args.sub_id)
            } else {
                format!(
                    "Imported {count} node(s) into subscription `{}`.\nWARNING: {} legacy dialer-proxy backfill warning(s): {}",
                    args.sub_id,
                    backfill_warnings.len(),
                    backfill_warnings.join(" | ")
                )
            };
            emit_output(as_json, &out, &human)
        }

        NodeCommand::Migrate(args) => {
            let previews = if let Some(file) = args.file {
                if !file.exists() {
                    anyhow::bail!(
                        "migration source path not found: {}",
                        redact_path_for_display(&file.to_string_lossy())
                    );
                }
                scan_custom_path_readonly(&file)
            } else {
                let _ = args.scan;
                scan_local_clients()
            };
            if args.apply {
                let mut db = open_storage(paths)?;
                let mut cfg = config::load_or_default(paths)?;
                let mut cfg_dirty = false;
                let mut reports = Vec::new();
                let mut total_saved_rules = 0usize;
                let mut total_dropped_dangling = 0usize;
                let mut total_dropped_missing_providers = 0usize;
                for p in &previews {
                    if !p.nodes.is_empty() {
                        let sub_id = generate_migration_subscription_id();
                        let sub_name = p
                            .display_name
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .or_else(|| {
                                p.source_path
                                    .as_ref()
                                    .and_then(|sp| sp.file_name())
                                    .and_then(|n| n.to_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(ToOwned::to_owned)
                            })
                            .unwrap_or_else(|| format!("Migrated ({})", p.source_kind.as_str()));
                        let mut rep = import_migration_preview(
                            &mut db,
                            p,
                            &MigrationImportOptions::new(sub_id.clone(), sub_name),
                        )?;
                        let _ = db.ensure_default_group_if_empty()?;
                        if args.include_rules
                            && (!p.prepend_rules.is_empty() || !p.append_rules.is_empty())
                        {
                            let all_groups = db.list_multi_groups()?;
                            let all_nodes = db.list_nodes()?;
                            let rule_outcome = apply_migration_rules_for_subscription(
                                &mut cfg,
                                &sub_id,
                                &p.prepend_rules,
                                &p.append_rules,
                                &all_groups,
                                &all_nodes,
                                MigrationDanglingRulePolicy::Drop,
                            );
                            total_saved_rules +=
                                rule_outcome.added_prepend + rule_outcome.added_append;
                            total_dropped_dangling += rule_outcome.dropped_dangling_count;
                            total_dropped_missing_providers +=
                                rule_outcome.dropped_missing_rule_provider_count;
                            if rule_outcome.added_prepend > 0 || rule_outcome.added_append > 0 {
                                cfg_dirty = true;
                            }
                        }
                        rep.warnings = rep
                            .warnings
                            .iter()
                            .map(|w| sanitize_log_line(w))
                            .collect();
                        rep.backfill_warnings = rep
                            .backfill_warnings
                            .iter()
                            .map(|w| sanitize_log_line(w))
                            .collect();
                        reports.push(rep);
                    }
                }
                if cfg_dirty {
                    config::save_preserving_disk_preaccel_locked(paths, &mut cfg)?;
                }
                drop(db);
                let live_reload_signaled = if !reports.is_empty() {
                    signal_config_reload_for_data_dir(&paths.root_data_dir)
                } else {
                    false
                };
                let mut all_backfill_warnings: Vec<String> = Vec::new();
                for rep in &reports {
                    for w in &rep.backfill_warnings {
                        if !all_backfill_warnings.contains(w) {
                            all_backfill_warnings.push(w.clone());
                        }
                    }
                }
                let out = json!({
                    "ok": true,
                    "sanitized": true,
                    "applied": true,
                    "reports": reports,
                    "backfill_warnings": all_backfill_warnings,
                    "saved_rules_count": total_saved_rules,
                    "dropped_dangling_rules_count": total_dropped_dangling,
                    "dropped_missing_rule_provider_count": total_dropped_missing_providers,
                    "live_reload_signaled": live_reload_signaled,
                });
                let mut human = format!("Applied {} migration(s).", reports.len());
                if total_dropped_missing_providers > 0 {
                    human.push_str(&format!(
                        " Auto-dropped {} RULE-SET rule(s) referencing missing rule-providers.",
                        total_dropped_missing_providers
                    ));
                }
                if total_dropped_dangling > 0 {
                    human.push_str(&format!(
                        " Dropped {} dangling group rule(s).",
                        total_dropped_dangling
                    ));
                }
                if !all_backfill_warnings.is_empty() {
                    human.push_str(&format!(
                        " WARNING: {} legacy dialer-proxy backfill warning(s): {}",
                        all_backfill_warnings.len(),
                        all_backfill_warnings.join(" | ")
                    ));
                }
                emit_output(as_json, &out, &human)
            } else {
                let sanitized_previews: Vec<MigrationPreview> = previews
                    .iter()
                    .map(redact_migration_preview)
                    .collect();
                let out = json!({
                    "ok": true,
                    "sanitized": true,
                    "applied": false,
                    "previews": sanitized_previews
                });
                emit_output(
                    as_json,
                    &out,
                    &format!(
                        "Scanned {} readonly migration candidate(s) (sanitized).",
                        sanitized_previews.len()
                    ),
                )
            }
        }

        NodeCommand::AttachProcess(args) => {
            if let Some(pid) = args.pid {
                let candidates = list_process_candidates(false);
                let target = candidates
                    .into_iter()
                    .find(|p| p.pid == pid)
                    .with_context(|| format!("process PID {pid} not found"))?;
                let inspection = inspect_process_source(&target).await;
                let redacted = redact_process_inspection(&inspection);
                let out = json!({
                    "ok": true,
                    "sanitized": true,
                    "inspection": redacted
                });
                emit_output(
                    as_json,
                    &out,
                    &format!("Inspected PID {pid} ({}).", target.name),
                )
            } else {
                let _ = args.list;
                let candidates = list_process_candidates(!args.all);
                let redacted: Vec<ProcessCandidate> = candidates
                    .iter()
                    .map(redact_process_candidate)
                    .collect();
                let out = json!({
                    "ok": true,
                    "sanitized": true,
                    "count": redacted.len(),
                    "processes": redacted
                });
                emit_output(
                    as_json,
                    &out,
                    &format!("Found {} candidate process(es) (sanitized).", redacted.len()),
                )
            }
        }

        NodeCommand::SetChain(args) => {
            let (out, human) = execute_node_set_chain(paths, args)?;
            emit_output(as_json, &out, &human)
        }

        NodeCommand::Clone(args) => {
            let (out, human) = execute_node_clone(paths, args)?;
            emit_output(as_json, &out, &human)
        }

        NodeCommand::Rename(args) => {
            let (out, human) = execute_node_rename(paths, args)?;
            emit_output(as_json, &out, &human)
        }

        NodeCommand::Delete(args) => {
            let (out, human) = execute_node_delete(paths, args)?;
            emit_output(as_json, &out, &human)
        }
    }
}

fn dedup_trimmed_cli_ids(raw: &[String]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::with_capacity(raw.len());
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for item in raw {
        for part in item.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn parse_optional_chain_target(
    relay_node: Option<String>,
    relay_group: Option<String>,
) -> Result<Option<ChainDialerTarget>> {
    match (relay_node, relay_group) {
        (Some(_), Some(_)) => {
            anyhow::bail!("--relay-node 与 --relay-group 不能同时指定");
        }
        (Some(nid), None) => {
            let trimmed = nid.trim();
            if trimmed.is_empty() {
                anyhow::bail!("--relay-node 节点 ID 不能为空");
            }
            Ok(Some(ChainDialerTarget::Node {
                node_id: trimmed.to_string(),
            }))
        }
        (None, Some(gid)) => {
            let trimmed = gid.trim();
            if trimmed.is_empty() {
                anyhow::bail!("--relay-group 分组 ID 不能为空");
            }
            Ok(Some(ChainDialerTarget::Group {
                group_id: trimmed.to_string(),
            }))
        }
        (None, None) => Ok(None),
    }
}

pub(super) fn execute_node_set_chain(
    paths: &AppPaths,
    args: NodeSetChainArgs,
) -> Result<(Value, String)> {
    let clean_ids = dedup_trimmed_cli_ids(&args.node_ids);
    if clean_ids.is_empty() {
        anyhow::bail!("请至少指定一个节点 ID");
    }
    let chain_target = if args.clear {
        if args.relay_node.is_some() || args.relay_group.is_some() {
            anyhow::bail!("--clear 不能与 --relay-node 或 --relay-group 同时使用");
        }
        None
    } else {
        let Some(target) = parse_optional_chain_target(args.relay_node, args.relay_group)? else {
            anyhow::bail!("请指定 --relay-node <ID>、--relay-group <ID> 或 --clear 之一");
        };
        Some(target)
    };

    let db = open_storage(paths)?;
    let all_nodes = db.list_nodes()?;
    let all_groups = db.list_multi_groups()?;
    let existing_ids: HashSet<&str> = all_nodes.iter().map(|n| n.id.as_str()).collect();
    let missing: Vec<&str> = clean_ids
        .iter()
        .map(String::as_str)
        .filter(|id| !existing_ids.contains(id))
        .collect();
    if !missing.is_empty() {
        anyhow::bail!("未找到以下节点：{}", missing.join(", "));
    }

    validate_chain_dialer_bindings(&all_nodes, &all_groups, &clean_ids, chain_target.as_ref())
        .map_err(anyhow::Error::msg)?;

    let updates: Vec<(String, Option<ChainDialerTarget>)> = clean_ids
        .iter()
        .map(|id| (id.clone(), chain_target.clone()))
        .collect();
    let prev = db.set_nodes_chain_dialer_batch(&updates)?;
    drop(db);

    let live_reload_signaled = if !prev.is_empty() {
        signal_config_reload_for_data_dir(&paths.root_data_dir)
    } else {
        false
    };
    let updated_ids: Vec<String> = prev.iter().map(|(id, _)| id.clone()).collect();
    let out = json!({
        "ok": true,
        "updated_count": updated_ids.len(),
        "node_ids": updated_ids,
        "chain_target": chain_target,
        "live_reload_signaled": live_reload_signaled,
    });
    let human = match &chain_target {
        Some(ChainDialerTarget::Node { node_id }) => format!(
            "Updated {} node(s) to chain through relay node `{node_id}`.",
            prev.len()
        ),
        Some(ChainDialerTarget::Group { group_id }) => format!(
            "Updated {} node(s) to chain through relay group `{group_id}`.",
            prev.len()
        ),
        None => format!("Cleared chain relay binding on {} node(s).", prev.len()),
    };
    Ok((out, human))
}

pub(super) fn execute_node_clone(
    paths: &AppPaths,
    args: NodeCloneArgs,
) -> Result<(Value, String)> {
    let src_id = args.source_node_id.trim();
    if src_id.is_empty() {
        anyhow::bail!("源节点 ID 不能为空");
    }
    let chain_target = parse_optional_chain_target(args.relay_node, args.relay_group)?;
    let target_group_ids = dedup_trimmed_cli_ids(&args.group);

    let db = open_storage(paths)?;
    let all_nodes = db.list_nodes()?;
    let all_groups = db.list_multi_groups()?;
    let src = all_nodes
        .iter()
        .find(|n| n.id == src_id)
        .with_context(|| format!("未找到源节点 `{src_id}`"))?;

    let existing_ids: HashSet<&str> = all_nodes.iter().map(|n| n.id.as_str()).collect();
    let src_slug: String = src
        .id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(16)
        .collect();
    let new_id = loop {
        let rand_hex = generate_controller_secret();
        let candidate = if src_slug.is_empty() {
            format!("chain-{}", &rand_hex[..12])
        } else {
            format!("chain-{src_slug}-{}", &rand_hex[..8])
        };
        if !existing_ids.contains(candidate.as_str()) {
            break candidate;
        }
    };

    let final_name = args
        .name
        .as_deref()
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
    if let Value::Object(ref mut map) = cloned.raw_config {
        map.insert("name".to_string(), Value::String(final_name));
    }
    strip_raw_dialer_proxy_keys(&mut cloned.raw_config);
    cloned.chain_dialer = chain_target;
    cloned.preaccel_override = None;
    cloned.entry_direct_verified = false;
    cloned.affinity_relay_ids.clear();
    cloned.enabled = true;

    validate_chain_dialer_bindings(
        &all_nodes,
        &all_groups,
        std::slice::from_ref(&cloned.id),
        cloned.chain_dialer.as_ref(),
    )
    .map_err(anyhow::Error::msg)?;

    let mut updated_groups: Vec<MultiGroup> = Vec::with_capacity(target_group_ids.len());
    if !target_group_ids.is_empty() {
        let mut candidate_nodes = all_nodes.clone();
        candidate_nodes.push(cloned.clone());

        let mut candidate_groups = all_groups.clone();
        let mut modified_indices: Vec<usize> = Vec::with_capacity(target_group_ids.len());
        for gid in &target_group_ids {
            let Some(pos) = candidate_groups.iter().position(|g| g.id == *gid) else {
                anyhow::bail!("未找到目标分组 `{gid}`");
            };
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
            )
            .map_err(anyhow::Error::msg)?;
            updated_groups.push(candidate_groups[pos].clone());
        }
    }

    db.ensure_local_chain_clones_subscription()?;
    db.upsert_node(&cloned)?;
    for group in &updated_groups {
        db.upsert_multi_group(group)?;
    }
    drop(db);

    let live_reload_signaled = signal_config_reload_for_data_dir(&paths.root_data_dir);
    let redacted = redact_node_for_readonly(&cloned);
    let out = json!({
        "ok": true,
        "sanitized": true,
        "node_id": &cloned.id,
        "node": redacted,
        "added_group_ids": target_group_ids,
        "live_reload_signaled": live_reload_signaled,
    });
    let human = format!(
        "Cloned node `{}` -> `{}` (`{}`) in `{}`.",
        src_id, cloned.id, cloned.name, LOCAL_CHAIN_CLONES_SUB_ID
    );
    Ok((out, human))
}

pub(super) fn execute_node_rename(
    paths: &AppPaths,
    args: NodeRenameArgs,
) -> Result<(Value, String)> {
    let node_id = args.node_id.trim();
    if node_id.is_empty() {
        anyhow::bail!("节点 ID 不能为空");
    }
    let new_name = args.name.trim();
    if new_name.is_empty() {
        anyhow::bail!("节点名称不能为空");
    }

    let db = open_storage(paths)?;
    let existing = db
        .get_node(node_id)?
        .with_context(|| format!("未找到节点 `{node_id}`"))?;
    if existing.sub_id != LOCAL_CHAIN_CLONES_SUB_ID {
        anyhow::bail!(
            "仅支持重命名「链式节点副本」（{}）中的本地克隆节点，上游订阅节点请通过原订阅维护",
            LOCAL_CHAIN_CLONES_SUB_ID
        );
    }
    let old_name = existing.name.clone();
    let renamed = db.rename_node(&existing.id, new_name)?;
    drop(db);

    let live_reload_signaled = if renamed {
        signal_config_reload_for_data_dir(&paths.root_data_dir)
    } else {
        false
    };
    let out = json!({
        "ok": true,
        "node_id": existing.id,
        "old_name": old_name,
        "name": new_name,
        "renamed": renamed,
        "live_reload_signaled": live_reload_signaled,
    });
    let human = format!(
        "Renamed local cloned node `{}`: `{}` -> `{}`.",
        existing.id, old_name, new_name
    );
    Ok((out, human))
}

pub(super) fn execute_node_delete(
    paths: &AppPaths,
    args: NodeDeleteArgs,
) -> Result<(Value, String)> {
    let node_id = args.node_id.trim();
    if node_id.is_empty() {
        anyhow::bail!("节点 ID 不能为空");
    }

    let db = open_storage(paths)?;
    let existing = db
        .get_node(node_id)?
        .with_context(|| format!("未找到节点 `{node_id}`"))?;
    if existing.sub_id != LOCAL_CHAIN_CLONES_SUB_ID {
        anyhow::bail!(
            "仅支持删除「链式节点副本」（{}）中的本地克隆节点，上游订阅节点请通过管理对应订阅移除",
            LOCAL_CHAIN_CLONES_SUB_ID
        );
    }
    let all_nodes = db.list_nodes()?;
    let all_groups = db.list_multi_groups()?;
    let prev_affected_groups: Vec<MultiGroup> = all_groups
        .iter()
        .filter(|g| {
            g.member_node_ids.iter().any(|m| m == &existing.id)
                || g.active_node_id.as_deref() == Some(existing.id.as_str())
        })
        .cloned()
        .collect();
    if !prev_affected_groups.is_empty() {
        let remaining_nodes: Vec<ProxyNode> = all_nodes
            .into_iter()
            .filter(|n| n.id != existing.id)
            .map(|mut n| {
                if matches!(
                    n.chain_dialer.as_ref(),
                    Some(ChainDialerTarget::Node { node_id: target_id })
                        if target_id == &existing.id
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
                g.member_node_ids.retain(|m| m != &existing.id);
                if g.active_node_id.as_deref() == Some(existing.id.as_str()) {
                    g.active_node_id = None;
                }
                g
            })
            .collect();
        for affected_group in &prev_affected_groups {
            if let Some(sim_group) = simulated_groups.iter().find(|g| g.id == affected_group.id) {
                validate_group_chain_safety(&remaining_nodes, &simulated_groups, sim_group)
                    .map_err(|reason| {
                        anyhow::anyhow!(
                            "无法删除链式节点副本「{}」：删除后前置多选组「{}」将不满足链式安全约束（{reason}），请先为该前置组补充其他可用静态成员或解除相关节点的链式引用",
                            existing.name,
                            sim_group.name
                        )
                    })?;
            }
        }
    }
    let affected = db.delete_node_with_chain_cleanup(&existing.id)?;
    let _ = sync_active_single_node_after_mutation(paths, &db, &HashMap::new())?;
    drop(db);

    let live_reload_signaled = signal_config_reload_for_data_dir(&paths.root_data_dir);
    let cleaned_ids: Vec<String> = affected.into_iter().map(|(id, _)| id).collect();
    let out = json!({
        "ok": true,
        "deleted_node_id": existing.id,
        "deleted_node_name": existing.name,
        "cleaned_chain_ref_count": cleaned_ids.len(),
        "cleaned_chain_referencers": cleaned_ids,
        "live_reload_signaled": live_reload_signaled,
    });
    let human = format!(
        "Deleted local cloned node `{}` (cleaned {} chain reference(s)).",
        existing.id,
        out["cleaned_chain_ref_count"].as_u64().unwrap_or(0)
    );
    Ok((out, human))
}

pub(super) async fn handle_sub(paths: &AppPaths, as_json: bool, action: SubCommand) -> Result<()> {
    match action {
        SubCommand::List => {
            let db = open_storage(paths)?;
            let subs = db.list_subscriptions()?;
            let all_nodes = db.list_nodes()?;
            let mut counts_by_sub: HashMap<String, usize> = HashMap::new();
            for n in &all_nodes {
                *counts_by_sub.entry(n.sub_id.clone()).or_insert(0) += 1;
            }
            let now_utc = Utc::now();
            let items: Vec<Value> = subs
                .iter()
                .map(|s| {
                    let redacted = redact_subscription_for_readonly(s);
                    let node_count = counts_by_sub.get(&s.id).copied().unwrap_or(0);
                    let availability = match s.unavailable_reason_at(now_utc) {
                        Some(SubscriptionUnavailableReason::Expired) => "expired",
                        Some(SubscriptionUnavailableReason::Exhausted) => "exhausted",
                        None => "healthy",
                    };
                    let mut val = serde_json::to_value(&redacted).unwrap_or_else(|_| json!({}));
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("node_count".to_string(), json!(node_count));
                        obj.insert("availability".to_string(), json!(availability));
                    }
                    val
                })
                .collect();
            let out = json!({
                "ok": true,
                "sanitized": true,
                "count": items.len(),
                "subscriptions": items,
            });
            let human = if subs.is_empty() {
                "No subscriptions configured.".to_string()
            } else {
                subs.iter()
                    .map(|s| {
                        let n = counts_by_sub.get(&s.id).copied().unwrap_or(0);
                        let avail_tag = match s.unavailable_reason_at(now_utc) {
                            Some(SubscriptionUnavailableReason::Expired) => " | status=EXPIRED(auto-avoid)",
                            Some(SubscriptionUnavailableReason::Exhausted) => " | status=EXHAUSTED(auto-avoid)",
                            None => "",
                        };
                        format!(
                            "- {} ({}) | kind={} | nodes={} | enabled={} | locked={}{}",
                            s.id,
                            s.name,
                            s.kind.as_str(),
                            n,
                            s.enabled,
                            s.nodes_locked,
                            avail_tag
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit_output(as_json, &out, &human)
        }

        SubCommand::Refresh {
            sub_id,
            id,
            all,
            force,
        } => {
            let (ok, out, human) = execute_sub_refresh(paths, sub_id, id, all, force).await?;
            if !ok {
                if as_json {
                    emit_output(true, &out, "")?;
                    return Err(AlreadyEmittedJsonError(human).into());
                }
                anyhow::bail!("{human}");
            }
            emit_output(as_json, &out, &human)
        }

        SubCommand::RefreshTraffic { id, all } => {
            let (ok, out, human) = execute_sub_refresh_traffic(paths, id, all).await?;
            if !ok {
                if as_json {
                    emit_output(true, &out, "")?;
                    return Err(AlreadyEmittedJsonError(human).into());
                }
                anyhow::bail!("{human}");
            }
            emit_output(as_json, &out, &human)
        }

        SubCommand::Update {
            sub_id,
            name,
            url,
            lock_nodes,
        } => {
            let (out, human) = execute_sub_update(paths, sub_id, name, url, lock_nodes)?;
            emit_output(as_json, &out, &human)
        }

        SubCommand::Remove { sub_id } => {
            let db = open_storage(paths)?;
            let existing_nodes = db
                .query_nodes(&NodeFilter {
                    sub_ids: Some(vec![sub_id.clone()]),
                    ..NodeFilter::default()
                })?
                .len();
            let removed = db.delete_subscription(&sub_id)?;
            let mut removed_rules = 0usize;
            if removed {
                let _ = sync_active_single_node_after_mutation(paths, &db, &HashMap::new())?;
                if let Ok(mut cfg) = config::load_or_default(paths) {
                    removed_rules = remove_subscription_migrated_rules(&mut cfg, &sub_id);
                    if removed_rules > 0 {
                        config::save_preserving_disk_preaccel_locked(paths, &mut cfg)?;
                    }
                }
            }
            drop(db);
            let live_reload_signaled = if removed {
                signal_config_reload_for_data_dir(&paths.root_data_dir)
            } else {
                false
            };
            let out = json!({
                "ok": true,
                "sub_id": sub_id,
                "removed": removed,
                "removed_nodes": if removed { existing_nodes } else { 0 },
                "removed_rules": removed_rules,
                "live_reload_signaled": live_reload_signaled,
            });
            emit_output(
                as_json,
                &out,
                &format!(
                    "Subscription `{sub_id}` removed={removed} (nodes={}, rules={removed_rules}).",
                    if removed { existing_nodes } else { 0 }
                ),
            )
        }

        SubCommand::Rename { sub_id, name } => {
            let db = open_storage(paths)?;
            let updated = db.rename_subscription(&sub_id, &name)?;
            drop(db);
            let live_reload_signaled =
                signal_config_reload_for_data_dir(&paths.root_data_dir);
            let redacted = redact_subscription_for_readonly(&updated);
            let out = json!({
                "ok": true,
                "sanitized": true,
                "subscription": redacted,
                "live_reload_signaled": live_reload_signaled,
            });
            emit_output(
                as_json,
                &out,
                &format!("Renamed subscription `{}` to `{}`.", updated.id, updated.name),
            )
        }

        SubCommand::Merge {
            source,
            target,
            name,
            no_dedup,
        } => {
            if source.trim() == LOCAL_CHAIN_CLONES_SUB_ID
                || target.trim() == LOCAL_CHAIN_CLONES_SUB_ID
            {
                anyhow::bail!("「链式节点副本」为本地托管订阅，不允许参与订阅合并");
            }
            let db = open_storage(paths)?;
            let report =
                db.merge_subscriptions(&source, &target, name.as_deref(), !no_dedup, false)?;
            let _ = sync_active_single_node_after_mutation(paths, &db, &report.id_remap)?;
            if let Ok(mut cfg) = config::load_or_default(paths) {
                if merge_subscription_migrated_rules(&mut cfg, &source, &target) {
                    config::save_preserving_disk_preaccel_locked(paths, &mut cfg)?;
                }
            }
            drop(db);
            let live_reload_signaled =
                signal_config_reload_for_data_dir(&paths.root_data_dir);
            let out = json!({
                "ok": true,
                "merge": report,
                "live_reload_signaled": live_reload_signaled,
            });
            emit_output(
                as_json,
                &out,
                &format!(
                    "Merged `{}` into `{}`: moved={}, deduplicated={}, total={}.",
                    report.source_sub_id,
                    report.target_sub_id,
                    report.moved_count,
                    report.deduplicated_count,
                    report.total_count
                ),
            )
        }
    }
}

fn build_subscription_proxy_candidates(paths: &AppPaths) -> Vec<Option<String>> {
    let mut proxy_candidates: Vec<Option<String>> = vec![None];
    if let Ok(cfg) = config::load_or_default(paths) {
        if cfg.mixed_port > 0 {
            proxy_candidates.push(Some(format!("http://127.0.0.1:{}", cfg.mixed_port)));
        }
    }
    for env_key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                proxy_candidates.push(Some(trimmed.to_string()));
            }
        }
    }
    proxy_candidates
}

struct SubscriptionRefreshInfo {
    node_count: usize,
    format: String,
    broken_chain_count: usize,
    broken_chain_node_names: Vec<String>,
    warnings: Vec<String>,
    backfill_warnings: Vec<String>,
}

async fn refresh_single_subscription(
    db: &mut Storage,
    sub: &SubscriptionRecord,
    proxy_candidates: &[Option<String>],
) -> Result<SubscriptionRefreshInfo> {
    let parsed_res = match sub.kind {
        SubscriptionKind::Url => {
            fetch_and_parse_subscription_with_fallback(
                sub,
                Duration::from_secs(20),
                proxy_candidates,
                &FetchOptions::default(),
            )
            .await
            .map_err(anyhow::Error::from)
        }
        SubscriptionKind::File => {
            let path = PathBuf::from(&sub.url_or_cmd);
            let bytes = std::fs::read(&path).with_context(|| {
                format!(
                    "failed to read local subscription file `{}`",
                    redact_path_for_display(&path.to_string_lossy())
                )
            })?;
            parse_subscription_payload(&sub.id, &bytes, None).map_err(anyhow::Error::from)
        }
        SubscriptionKind::Migrated => {
            anyhow::bail!(
                "只读迁移快照 `{}` 不含远端订阅链接，请先绑定远端订阅地址后再刷新（例如执行 `catcloud sub update {} --url <订阅地址>`）",
                sub.id,
                sub.id
            );
        }
        SubscriptionKind::ProcessAdapter => {
            anyhow::bail!(
                "subscription `{}` (kind={}) does not support direct refresh",
                sub.id,
                sub.kind.as_str()
            );
        }
    };

    match parsed_res {
        Ok(parsed) => {
            let report = apply_parsed_subscription_with_report(db, sub, &parsed)?;
            let broken_chain_node_names = if report.preserved_broken_chain_landing_ids.is_empty() {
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
                    .map(|id| by_id.get(id.as_str()).copied().unwrap_or(id.as_str()).to_string())
                    .collect()
            };
            let backfill_warnings: Vec<String> = report
                .backfill_warnings
                .iter()
                .map(|w| sanitize_log_line(w))
                .collect();
            let mut warnings: Vec<String> = parsed
                .warnings
                .iter()
                .map(|w| sanitize_log_line(w))
                .collect();
            warnings.extend(backfill_warnings.iter().cloned());
            Ok(SubscriptionRefreshInfo {
                node_count: report.node_count,
                format: format!("{:?}", parsed.format),
                broken_chain_count: broken_chain_node_names.len(),
                broken_chain_node_names,
                warnings,
                backfill_warnings,
            })
        }
        Err(err) => {
            let clean_err = sanitize_subscription_error(&err.to_string());
            let _ = db.update_subscription_refresh_status(
                &sub.id,
                None,
                None,
                Some(&clean_err),
                None,
                None,
                None,
            );
            Err(err)
        }
    }
}

fn validate_url_port(port_str: &str) -> Result<()> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!("订阅链接中的端口号无效");
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| anyhow::anyhow!("订阅链接中的端口号超出范围（需为 1-65535）"))?;
    if port == 0 {
        anyhow::bail!("订阅链接中的端口号不能为 0");
    }
    Ok(())
}

/// Normalize user-provided subscription URLs (including `clash://install-config?url=...` deep links)
/// and validate that the result is a well-formed `http://` or `https://` URL.
pub(super) fn validate_http_subscription_url(raw: &str) -> Result<String> {
    let normalized = normalize_subscription_input_url(raw);
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        anyhow::bail!("订阅链接不能为空，请提供有效的 http:// 或 https:// 订阅地址");
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        anyhow::bail!("订阅链接格式不正确：不能包含空格或控制字符");
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        anyhow::bail!("订阅链接缺少协议头，请确认以 http:// 或 https:// 开头");
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        anyhow::bail!(
            "不支持的订阅链接协议「{}」，请使用 http:// 或 https:// 开头的订阅链接",
            scheme
        );
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        anyhow::bail!("订阅链接缺少服务器域名或地址，请确认完整复制了链接");
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if host_port.is_empty() {
        anyhow::bail!("订阅链接缺少服务器域名或地址，请确认完整复制了链接");
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6_part, tail)) = after_open.split_once(']') else {
            anyhow::bail!("订阅链接中的 IPv6 地址格式无效（缺少闭合括号 `]`）");
        };
        if ipv6_part.parse::<Ipv6Addr>().is_err() {
            anyhow::bail!("订阅链接中的 IPv6 地址格式无效");
        }
        if !tail.is_empty() {
            let Some(port_str) = tail.strip_prefix(':') else {
                anyhow::bail!("订阅链接中的主机端口格式无效");
            };
            validate_url_port(port_str)?;
        }
    } else {
        if host_port.contains('[') || host_port.contains(']') {
            anyhow::bail!("订阅链接中的服务器地址格式无效");
        }
        let host = if let Some((h, port_str)) = host_port.rsplit_once(':') {
            if h.contains(':') {
                anyhow::bail!("订阅链接中的 IPv6 地址需使用方括号包裹，例如 http://[::1]:8080");
            }
            validate_url_port(port_str)?;
            h
        } else {
            host_port
        };
        let host_check = host.trim_end_matches('.');
        if host_check.is_empty()
            || host.starts_with('.')
            || host.contains("..")
            || host_check.chars().any(|c| {
                matches!(
                    c,
                    '<' | '>' | '"' | '{' | '}' | '|' | '\\' | '^' | '`' | '@'
                )
            })
        {
            anyhow::bail!("订阅链接中的服务器域名或地址格式无效");
        }
        let looks_ipv4_numeric = host_check
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.');
        if looks_ipv4_numeric && host_check.parse::<Ipv4Addr>().is_err() {
            anyhow::bail!("订阅链接中的 IPv4 地址格式无效");
        }
    }
    Ok(trimmed.to_string())
}

fn traffic_error_kind(err: &TrafficFetchError) -> &'static str {
    match err {
        TrafficFetchError::InvalidInput { .. } => "invalid_input",
        TrafficFetchError::PermanentAuthOrGone { .. } => "permanent_auth_or_gone",
        TrafficFetchError::NoUserInfo { .. } => "no_userinfo",
        TrafficFetchError::Transient { .. } => "transient",
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_subscription_traffic_summary_zh(sub: &SubscriptionRecord) -> String {
    let usage = if sub.traffic_total_bytes > 0 {
        format!(
            "已用 {} / 总计 {}",
            format_bytes_human(sub.traffic_used_bytes),
            format_bytes_human(sub.traffic_total_bytes)
        )
    } else if sub.traffic_used_bytes > 0 {
        format!(
            "已用 {}（未限总量）",
            format_bytes_human(sub.traffic_used_bytes)
        )
    } else {
        "已用 0 B（未限总量）".to_string()
    };
    let expiry = sub
        .expires_at
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|exp| format!("，到期 {exp}"))
        .unwrap_or_else(|| "，无到期限制".to_string());
    format!("{usage}{expiry}")
}

struct SubscriptionTrafficRefreshInfo {
    subscription: SubscriptionRecord,
    updated: bool,
    no_userinfo: bool,
    used_proxy: Option<String>,
    used_get_fallback: bool,
}

struct SubscriptionTrafficRefreshFailure {
    error_kind: &'static str,
    error_message: String,
    subscription: SubscriptionRecord,
}

async fn refresh_single_subscription_traffic_only(
    db: &mut Storage,
    sub: &SubscriptionRecord,
    proxy_candidates: &[Option<String>],
) -> std::result::Result<SubscriptionTrafficRefreshInfo, SubscriptionTrafficRefreshFailure> {
    const TRAFFIC_TIMEOUT: Duration = Duration::from_secs(15);
    let fetch_res = fetch_subscription_traffic_only_with_fallback(
        &sub.url_or_cmd,
        TRAFFIC_TIMEOUT,
        proxy_candidates,
        &FetchOptions::default(),
    )
    .await;

    match fetch_res {
        Ok(fetched) => {
            let Some(userinfo) = fetched.userinfo.as_ref() else {
                // Headerless subscriptions are valid; never pollute `traffic_error` in SQLite.
                let latest = db
                    .get_subscription(&sub.id)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| sub.clone());
                return Ok(SubscriptionTrafficRefreshInfo {
                    subscription: latest,
                    updated: false,
                    no_userinfo: true,
                    used_proxy: fetched.used_proxy,
                    used_get_fallback: fetched.used_get_fallback,
                });
            };

            let now = Utc::now().to_rfc3339();
            let used = Some(SubscriptionUserInfo::used_bytes(userinfo));
            let total = (userinfo.total_bytes > 0).then_some(userinfo.total_bytes);
            let expires_at = userinfo
                .has_expire_field
                .then_some(userinfo.expires_at.as_deref());

            let updated = match db.update_subscription_traffic_only(
                &sub.id,
                Some(&sub.url_or_cmd),
                used,
                total,
                expires_at,
                Some(&now),
                None,
            ) {
                Ok(changed) => changed,
                Err(err) => {
                    let clean_err = sanitize_subscription_error(&err.to_string());
                    return Err(SubscriptionTrafficRefreshFailure {
                        error_kind: "storage_error",
                        error_message: clean_err,
                        subscription: sub.clone(),
                    });
                }
            };

            let latest = db
                .get_subscription(&sub.id)
                .ok()
                .flatten()
                .unwrap_or_else(|| sub.clone());

            Ok(SubscriptionTrafficRefreshInfo {
                subscription: latest,
                updated,
                no_userinfo: false,
                used_proxy: fetched.used_proxy,
                used_get_fallback: fetched.used_get_fallback,
            })
        }
        Err(TrafficFetchError::NoUserInfo { used_proxy, .. }) => {
            // Headerless subscriptions are valid; keep existing traffic fields untouched and
            // avoid writing a persistent `traffic_error` banner into SQLite.
            let latest = db
                .get_subscription(&sub.id)
                .ok()
                .flatten()
                .unwrap_or_else(|| sub.clone());
            Ok(SubscriptionTrafficRefreshInfo {
                subscription: latest,
                updated: false,
                no_userinfo: true,
                used_proxy,
                used_get_fallback: false,
            })
        }
        Err(err) => {
            let error_kind = traffic_error_kind(&err);
            let clean_err = sanitize_subscription_error(err.message());
            let _ = db.update_subscription_traffic_only(
                &sub.id,
                Some(&sub.url_or_cmd),
                None,
                None,
                None,
                None,
                Some(&clean_err),
            );
            let latest = db
                .get_subscription(&sub.id)
                .ok()
                .flatten()
                .unwrap_or_else(|| sub.clone());
            Err(SubscriptionTrafficRefreshFailure {
                error_kind,
                error_message: clean_err,
                subscription: latest,
            })
        }
    }
}

pub(super) async fn execute_sub_refresh(
    paths: &AppPaths,
    sub_id: Option<String>,
    id: Option<String>,
    all: bool,
    force: bool,
) -> Result<(bool, Value, String)> {
    let proxy_candidates = build_subscription_proxy_candidates(paths);
    execute_sub_refresh_with_candidates(paths, sub_id, id, all, force, &proxy_candidates).await
}

pub(super) async fn execute_sub_refresh_with_candidates(
    paths: &AppPaths,
    sub_id: Option<String>,
    id: Option<String>,
    all: bool,
    force: bool,
    proxy_candidates: &[Option<String>],
) -> Result<(bool, Value, String)> {
    let _ = all;
    let target_id = sub_id.or(id);
    let mut db = open_storage(paths)?;

    if let Some(raw_single_id) = target_id {
        let single_id = raw_single_id.trim();
        if single_id.is_empty() {
            anyhow::bail!("订阅 ID 不能为空");
        }
        let mut sub = db
            .get_subscription(single_id)?
            .with_context(|| format!("subscription `{single_id}` not found"))?;
        if sub.id == LOCAL_CHAIN_CLONES_SUB_ID {
            anyhow::bail!("「链式节点副本」为本地托管订阅，始终保持锁定且无远端源，不支持刷新覆盖");
        }
        if sub.kind == SubscriptionKind::Migrated
            && is_valid_http_subscription_url(&sub.url_or_cmd)
            && let Some(promoted) = db.promote_migrated_subscription_to_url_if_http(&sub.id)?
        {
            sub = promoted;
        }
        if sub.nodes_locked && !force {
            anyhow::bail!(
                "该订阅已锁定节点，如需同步流量请使用 `catcloud sub refresh-traffic --id {}`，如需覆盖节点请加 `--force` 或先 `catcloud sub update {} --lock-nodes false` 解锁",
                sub.id,
                sub.id
            );
        }
        let res = refresh_single_subscription(&mut db, &sub, proxy_candidates).await?;
        drop(db);
        let live_reload_signaled = signal_config_reload_for_data_dir(&paths.root_data_dir);
        let out = json!({
            "ok": true,
            "sanitized": true,
            "sub_id": sub.id,
            "name": sub.name,
            "imported_nodes": res.node_count,
            "format": res.format,
            "nodes_locked": sub.nodes_locked,
            "forced": force,
            "broken_chain_count": res.broken_chain_count,
            "broken_chain_node_names": res.broken_chain_node_names,
            "warnings": res.warnings,
            "backfill_warnings": res.backfill_warnings,
            "live_reload_signaled": live_reload_signaled,
        });
        let mut human = if res.broken_chain_count > 0 {
            format!(
                "Refreshed subscription `{}` ({} node(s)); WARNING: {} chained landing node(s) kept their chain intent after upstream removal (auto-avoided, please rebind front hop): {}.",
                sub.id,
                res.node_count,
                res.broken_chain_count,
                res.broken_chain_node_names.join(", ")
            )
        } else {
            format!(
                "Refreshed subscription `{}` ({} node(s)).",
                sub.id, res.node_count
            )
        };
        if !res.backfill_warnings.is_empty() {
            human.push_str(&format!(
                " WARNING: {} legacy dialer-proxy backfill warning(s): {}",
                res.backfill_warnings.len(),
                res.backfill_warnings.join(" | ")
            ));
        }
        Ok((true, out, human))
    } else {
        if force {
            anyhow::bail!(
                "--force 仅支持单条订阅刷新，请指定订阅 ID 或 --id <sub_id>；批量刷新会自动对锁定节点的订阅跳过节点覆盖"
            );
        }
        let subs = db.list_subscriptions()?;
        let enabled_subs: Vec<SubscriptionRecord> =
            subs.into_iter().filter(|s| s.enabled).collect();
        let mut refreshed = 0usize;
        let mut traffic_only_locked = 0usize;
        let mut traffic_failed = 0usize;
        let mut skipped = 0usize;
        let mut failed = 0usize;
        let mut broken_chain_seen: HashSet<String> = HashSet::new();
        let mut broken_chain_node_names: Vec<String> = Vec::new();
        let mut backfill_warnings_seen: HashSet<String> = HashSet::new();
        let mut backfill_warnings: Vec<String> = Vec::new();
        let mut results = Vec::with_capacity(enabled_subs.len());

        for sub_raw in &enabled_subs {
            if sub_raw.id == LOCAL_CHAIN_CLONES_SUB_ID {
                skipped += 1;
                results.push(json!({
                    "sub_id": sub_raw.id,
                    "name": sub_raw.name,
                    "kind": sub_raw.kind.as_str(),
                    "nodes_locked": true,
                    "status": "skipped",
                    "reason": "local chain clones subscription",
                }));
                continue;
            }
            let promoted_sub = if sub_raw.kind == SubscriptionKind::Migrated
                && is_valid_http_subscription_url(&sub_raw.url_or_cmd)
            {
                db.promote_migrated_subscription_to_url_if_http(&sub_raw.id)?
            } else {
                None
            };
            let sub = promoted_sub.as_ref().unwrap_or(sub_raw);
            if sub.nodes_locked {
                traffic_only_locked += 1;
                if sub.kind == SubscriptionKind::Url {
                    match refresh_single_subscription_traffic_only(
                        &mut db,
                        sub,
                        proxy_candidates,
                    )
                    .await
                    {
                        Ok(info) => {
                            let redacted = redact_subscription_for_readonly(&info.subscription);
                            results.push(json!({
                                "sub_id": sub.id,
                                "name": sub.name,
                                "kind": sub.kind.as_str(),
                                "nodes_locked": true,
                                "status": "traffic_only_locked",
                                "traffic_synced": true,
                                "updated": info.updated,
                                "used_proxy": info.used_proxy.as_deref().map(sanitize_subscription_error),
                                "used_get_fallback": info.used_get_fallback,
                                "subscription": redacted,
                            }));
                        }
                        Err(err_info) => {
                            traffic_failed += 1;
                            let redacted =
                                redact_subscription_for_readonly(&err_info.subscription);
                            results.push(json!({
                                "sub_id": sub.id,
                                "name": sub.name,
                                "kind": sub.kind.as_str(),
                                "nodes_locked": true,
                                "status": "traffic_only_locked",
                                "traffic_synced": false,
                                "error_kind": err_info.error_kind,
                                "traffic_error": err_info.error_message,
                                "subscription": redacted,
                            }));
                        }
                    }
                } else {
                    results.push(json!({
                        "sub_id": sub.id,
                        "name": sub.name,
                        "kind": sub.kind.as_str(),
                        "nodes_locked": true,
                        "status": "traffic_only_locked",
                        "traffic_synced": false,
                        "reason": "nodes locked (non-url subscription skipped)",
                    }));
                }
                continue;
            }

            if !matches!(sub.kind, SubscriptionKind::Url | SubscriptionKind::File) {
                skipped += 1;
                results.push(json!({
                    "sub_id": sub.id,
                    "name": sub.name,
                    "kind": sub.kind.as_str(),
                    "status": "skipped",
                    "reason": "non-refreshable subscription kind",
                }));
                continue;
            }
            match refresh_single_subscription(&mut db, sub, proxy_candidates).await {
                Ok(info) => {
                    refreshed += 1;
                    for name in &info.broken_chain_node_names {
                        if broken_chain_seen.insert(name.clone()) {
                            broken_chain_node_names.push(name.clone());
                        }
                    }
                    for warn_msg in &info.backfill_warnings {
                        if backfill_warnings_seen.insert(warn_msg.clone()) {
                            backfill_warnings.push(warn_msg.clone());
                        }
                    }
                    results.push(json!({
                        "sub_id": sub.id,
                        "name": sub.name,
                        "kind": sub.kind.as_str(),
                        "status": "ok",
                        "imported_nodes": info.node_count,
                        "format": info.format,
                        "broken_chain_count": info.broken_chain_count,
                        "broken_chain_node_names": info.broken_chain_node_names,
                        "warnings": info.warnings,
                        "backfill_warnings": info.backfill_warnings,
                    }));
                }
                Err(err) => {
                    failed += 1;
                    results.push(json!({
                        "sub_id": sub.id,
                        "name": sub.name,
                        "kind": sub.kind.as_str(),
                        "status": "error",
                        "error": sanitize_subscription_error(&err.to_string()),
                    }));
                }
            }
        }

        drop(db);
        // Only trigger live reload when at least one unlocked subscription updated its nodes.
        let live_reload_signaled = if refreshed > 0 {
            signal_config_reload_for_data_dir(&paths.root_data_dir)
        } else {
            false
        };
        let out = json!({
            "ok": failed == 0,
            "sanitized": true,
            "total_enabled": enabled_subs.len(),
            "refreshed": refreshed,
            "traffic_only_locked": traffic_only_locked,
            "traffic_failed": traffic_failed,
            "skipped": skipped,
            "failed": failed,
            "broken_chain_count": broken_chain_node_names.len(),
            "broken_chain_node_names": broken_chain_node_names,
            "backfill_warnings": backfill_warnings,
            "results": results,
            "live_reload_signaled": live_reload_signaled,
        });
        let mut human = if traffic_failed > 0 {
            format!(
                "Subscription refresh finished: refreshed={refreshed}, traffic_only_locked={traffic_only_locked}, traffic_failed={traffic_failed}, skipped={skipped}, failed={failed}."
            )
        } else {
            format!(
                "Subscription refresh finished: refreshed={refreshed}, traffic_only_locked={traffic_only_locked}, skipped={skipped}, failed={failed}."
            )
        };
        if !backfill_warnings.is_empty() {
            human.push_str(&format!(
                " WARNING: {} legacy dialer-proxy backfill warning(s): {}",
                backfill_warnings.len(),
                backfill_warnings.join(" | ")
            ));
        }
        Ok((failed == 0, out, human))
    }
}

pub(super) async fn execute_sub_refresh_traffic(
    paths: &AppPaths,
    id: Option<String>,
    all: bool,
) -> Result<(bool, Value, String)> {
    let proxy_candidates = build_subscription_proxy_candidates(paths);
    execute_sub_refresh_traffic_with_candidates(paths, id, all, &proxy_candidates).await
}

pub(super) async fn execute_sub_refresh_traffic_with_candidates(
    paths: &AppPaths,
    id: Option<String>,
    all: bool,
    proxy_candidates: &[Option<String>],
) -> Result<(bool, Value, String)> {
    let _ = all;
    let mut db = open_storage(paths)?;

    if let Some(raw_id) = id {
        let single_id = raw_id.trim();
        if single_id.is_empty() {
            anyhow::bail!("订阅 ID 不能为空");
        }
        let mut sub = db
            .get_subscription(single_id)?
            .with_context(|| format!("未找到订阅 `{single_id}`"))?;
        if sub.id == LOCAL_CHAIN_CLONES_SUB_ID {
            anyhow::bail!("「链式节点副本」为本地托管订阅，无远端流量统计信息，不支持同步流量");
        }
        if sub.kind == SubscriptionKind::Migrated
            && is_valid_http_subscription_url(&sub.url_or_cmd)
            && let Some(promoted) = db.promote_migrated_subscription_to_url_if_http(&sub.id)?
        {
            sub = promoted;
        }
        if sub.kind != SubscriptionKind::Url {
            anyhow::bail!(
                "订阅 `{}`（类型 {}）不是 URL 订阅，不支持单独同步流量",
                sub.id,
                sub.kind.as_str()
            );
        }

        match refresh_single_subscription_traffic_only(&mut db, &sub, proxy_candidates).await {
            Ok(info) => {
                let has_quota_or_expiry = info.subscription.has_traffic_quota_or_expiry();
                let summary_zh = format_subscription_traffic_summary_zh(&info.subscription);
                let redacted = redact_subscription_for_readonly(&info.subscription);
                let out = json!({
                    "ok": true,
                    "sanitized": true,
                    "sub_id": sub.id,
                    "name": sub.name,
                    "updated": info.updated,
                    "has_traffic_quota_or_expiry": has_quota_or_expiry,
                    "used_proxy": info.used_proxy.as_deref().map(sanitize_subscription_error),
                    "used_get_fallback": info.used_get_fallback,
                    "subscription": redacted,
                    "live_reload_signaled": false,
                });
                let human = if info.no_userinfo {
                    format!(
                        "订阅「{}」（{}）未提供流量统计响应头（已保留原有节点与流量记录）。",
                        sub.name, sub.id
                    )
                } else if info.updated {
                    format!(
                        "已同步订阅「{}」（{}）流量：{}（未改动节点，未触发核心重载）。",
                        sub.name, sub.id, summary_zh
                    )
                } else {
                    format!(
                        "订阅「{}」（{}）链接在同步期间已变更，本次跳过写回旧链接流量（未改动节点）。",
                        sub.name, sub.id
                    )
                };
                Ok((true, out, human))
            }
            Err(err_info) => {
                anyhow::bail!(
                    "同步订阅「{}」（{}）流量失败：{}（原有节点与旧流量数据已保留）",
                    sub.name,
                    sub.id,
                    err_info.error_message
                );
            }
        }
    } else {
        let subs = db.list_subscriptions()?;
        let mut enabled_url_subs = Vec::new();
        let mut skipped_non_url = 0usize;
        for mut sub in subs.into_iter().filter(|s| s.enabled) {
            if sub.id == LOCAL_CHAIN_CLONES_SUB_ID {
                skipped_non_url += 1;
                continue;
            }
            if sub.kind == SubscriptionKind::Migrated
                && is_valid_http_subscription_url(&sub.url_or_cmd)
                && let Some(promoted) = db.promote_migrated_subscription_to_url_if_http(&sub.id)?
            {
                sub = promoted;
            }
            if sub.kind == SubscriptionKind::Url {
                enabled_url_subs.push(sub);
            } else {
                skipped_non_url += 1;
            }
        }

        let mut synced = 0usize;
        let mut failed = 0usize;
        let mut skipped_no_userinfo = 0usize;
        let mut results = Vec::with_capacity(enabled_url_subs.len());
        let mut detail_lines = Vec::new();

        for sub in &enabled_url_subs {
            match refresh_single_subscription_traffic_only(&mut db, sub, proxy_candidates).await {
                Ok(info) if info.no_userinfo => {
                    skipped_no_userinfo += 1;
                    let redacted = redact_subscription_for_readonly(&info.subscription);
                    detail_lines.push(format!("- {}（{}）：未提供流量统计头（已跳过）", sub.name, sub.id));
                    results.push(json!({
                        "sub_id": sub.id,
                        "name": sub.name,
                        "status": "skipped",
                        "skipped_reason": "no_userinfo",
                        "updated": false,
                        "subscription": redacted,
                    }));
                }
                Ok(info) => {
                    synced += 1;
                    let has_quota_or_expiry = info.subscription.has_traffic_quota_or_expiry();
                    let summary_zh = format_subscription_traffic_summary_zh(&info.subscription);
                    let redacted = redact_subscription_for_readonly(&info.subscription);
                    detail_lines.push(format!("- {}（{}）：{}", sub.name, sub.id, summary_zh));
                    results.push(json!({
                        "sub_id": sub.id,
                        "name": sub.name,
                        "status": "ok",
                        "updated": info.updated,
                        "has_traffic_quota_or_expiry": has_quota_or_expiry,
                        "used_proxy": info.used_proxy.as_deref().map(sanitize_subscription_error),
                        "used_get_fallback": info.used_get_fallback,
                        "subscription": redacted,
                    }));
                }
                Err(err_info) => {
                    failed += 1;
                    let redacted = redact_subscription_for_readonly(&err_info.subscription);
                    detail_lines.push(format!(
                        "- {}（{}）：失败（{}）",
                        sub.name, sub.id, err_info.error_message
                    ));
                    results.push(json!({
                        "sub_id": sub.id,
                        "name": sub.name,
                        "status": "error",
                        "error_kind": err_info.error_kind,
                        "error": err_info.error_message,
                        "subscription": redacted,
                    }));
                }
            }
        }

        let out = json!({
            "ok": failed == 0,
            "sanitized": true,
            "total_url_enabled": enabled_url_subs.len(),
            "synced": synced,
            "failed": failed,
            "skipped": skipped_non_url + skipped_no_userinfo,
            "results": results,
            "live_reload_signaled": false,
        });
        let human = if enabled_url_subs.is_empty() {
            format!(
                "当前没有可同步流量的已启用 URL 订阅（已跳过 {skipped_non_url} 个非 URL 订阅，未改动节点）。"
            )
        } else {
            let mut text = format!(
                "订阅流量同步完成：成功 {synced} 个，失败 {failed} 个，跳过非 URL 订阅 {skipped_non_url} 个（未改动节点，未触发核心重载）。"
            );
            if !detail_lines.is_empty() {
                text.push('\n');
                text.push_str(&detail_lines.join("\n"));
            }
            text
        };
        Ok((failed == 0, out, human))
    }
}

pub(super) fn execute_sub_update(
    paths: &AppPaths,
    sub_id: String,
    name: Option<String>,
    url: Option<String>,
    lock_nodes: Option<bool>,
) -> Result<(Value, String)> {
    let clean_id = sub_id.trim();
    if clean_id.is_empty() {
        anyhow::bail!("订阅 ID 不能为空");
    }
    if name.is_none() && url.is_none() && lock_nodes.is_none() {
        anyhow::bail!("请至少提供 --name、--url 或 --lock-nodes 之一");
    }

    let db = open_storage(paths)?;
    let existing = db
        .get_subscription(clean_id)?
        .with_context(|| format!("未找到订阅 `{clean_id}`"))?;
    if existing.id == LOCAL_CHAIN_CLONES_SUB_ID {
        if lock_nodes == Some(false) {
            anyhow::bail!("「链式节点副本」为本地托管订阅，不允许取消节点锁定");
        }
        if let Some(ref raw_url) = url {
            if raw_url.trim() != LOCAL_CHAIN_CLONES_SUB_URL {
                anyhow::bail!("「链式节点副本」为本地托管订阅，不允许修改来源地址");
            }
        }
    }

    let normalized_name = match name {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                anyhow::bail!("订阅名称不能为空");
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let normalized_url = match url {
        Some(raw) => {
            let trimmed = raw.trim();
            let lower = trimmed.to_ascii_lowercase();
            let can_upgrade_http =
                matches!(existing.kind, SubscriptionKind::Migrated | SubscriptionKind::File);
            let wants_http_url = existing.kind == SubscriptionKind::Url
                || (can_upgrade_http
                    && (lower.starts_with("http://")
                        || lower.starts_with("https://")
                        || lower.starts_with("clash://")
                        || lower.starts_with("clashmeta://")
                        || lower.starts_with("mihomo://")));
            if wants_http_url {
                Some(validate_http_subscription_url(&raw)?)
            } else {
                if trimmed.is_empty() {
                    anyhow::bail!("订阅来源路径或命令不能为空");
                }
                Some(trimmed.to_string())
            }
        }
        None => None,
    };

    let (updated, url_changed) = db.update_subscription_settings(
        clean_id,
        normalized_name.as_deref(),
        normalized_url.as_deref(),
        lock_nodes,
    )?;
    let kind_upgraded = existing.kind != updated.kind;
    let redacted = redact_subscription_for_readonly(&updated);
    let out = json!({
        "ok": true,
        "sanitized": true,
        "subscription": redacted,
        "url_changed": url_changed,
        "kind_upgraded": kind_upgraded,
        "nodes_locked": updated.nodes_locked,
        "live_reload_signaled": false,
    });
    let lock_label = if updated.nodes_locked {
        "已锁定"
    } else {
        "未锁定"
    };
    let human = if kind_upgraded {
        format!(
            "已原地更新订阅「{}」（{}，节点状态：{lock_label}），并已自动将订阅类型从 {} 升级为远程订阅（url）（原有节点保持不变；现在可直接运行 `catcloud sub refresh-traffic --id {}` 同步流量，或 `catcloud sub refresh --id {}` 刷新节点）。",
            updated.name,
            updated.id,
            existing.kind.as_str(),
            updated.id,
            updated.id
        )
    } else if url_changed {
        format!(
            "已原地更新订阅「{}」（{}，节点状态：{lock_label}），订阅链接已变更（原有节点保持不变；如需同步流量请运行 `catcloud sub refresh-traffic --id {}`，如需刷新节点请运行 `catcloud sub refresh --id {}`）。",
            updated.name, updated.id, updated.id, updated.id
        )
    } else {
        format!(
            "已原地更新订阅「{}」（{}，节点状态：{lock_label}，原有节点保持不变）。",
            updated.name, updated.id
        )
    };
    Ok((out, human))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cli_paths(tag: &str) -> (AppPaths, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-cli-chain-{tag}-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_data_dir(dir.clone(), true).expect("init temp cli paths");
        (paths, dir)
    }

    fn seed_node(id: &str, sub_id: &str, name: &str, server: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: sub_id.to_string(),
            name: name.to_string(),
            protocol: "anytls".to_string(),
            server: server.to_string(),
            port: 8443,
            raw_config: json!({
                "name": name,
                "type": "anytls",
                "server": server,
                "port": 8443
            }),
            enabled: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn cli_node_chain_commands_and_local_clone_sub_exemptions() {
        let (paths, dir) = temp_cli_paths("commands");
        {
            let db = open_storage(&paths).unwrap();
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-up".to_string(),
                name: "上游订阅".to_string(),
                kind: SubscriptionKind::Url,
                url_or_cmd: "https://sub.example.invalid/feed".to_string(),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
            let hk = seed_node("hk-1", "sub-up", "香港中转", "198.51.100.1");
            let mut tw = seed_node("tw-1", "sub-up", "台湾落地", "203.0.113.2");
            tw.preaccel_override = Some(true);
            tw.entry_direct_verified = true;
            db.upsert_node(&hk).unwrap();
            db.upsert_node(&tw).unwrap();
            db.upsert_multi_group(&MultiGroup {
                id: "g-hk".to_string(),
                name: "香港前置组".to_string(),
                member_node_ids: vec!["hk-1".to_string()],
                ..Default::default()
            })
            .unwrap();
            db.upsert_multi_group(&MultiGroup {
                id: "g-tw".to_string(),
                name: "台湾业务组".to_string(),
                member_node_ids: vec!["tw-1".to_string()],
                ..Default::default()
            })
            .unwrap();
        }

        // 1. node set-chain binds & rejects cycle, then clears.
        let (set_out, _) = execute_node_set_chain(
            &paths,
            NodeSetChainArgs {
                node_ids: vec!["tw-1".to_string()],
                relay_node: Some("hk-1".to_string()),
                relay_group: None,
                clear: false,
            },
        )
        .expect("set-chain tw-1 -> hk-1");
        assert_eq!(set_out["updated_count"], json!(1));

        assert!(
            execute_node_set_chain(
                &paths,
                NodeSetChainArgs {
                    node_ids: vec!["hk-1".to_string()],
                    relay_node: Some("tw-1".to_string()),
                    relay_group: None,
                    clear: false,
                },
            )
            .is_err(),
            "cycle hk-1 -> tw-1 -> hk-1 must fail"
        );

        let (clear_out, _) = execute_node_set_chain(
            &paths,
            NodeSetChainArgs {
                node_ids: vec!["tw-1".to_string()],
                relay_node: None,
                relay_group: None,
                clear: true,
            },
        )
        .expect("clear chain on tw-1");
        assert_eq!(clear_out["updated_count"], json!(1));
        assert!(clear_out["chain_target"].is_null());

        // 2. node clone rejects adding into its own relay group.
        assert!(
            execute_node_clone(
                &paths,
                NodeCloneArgs {
                    source_node_id: "tw-1".to_string(),
                    name: Some("自环副本".to_string()),
                    relay_node: None,
                    relay_group: Some("g-hk".to_string()),
                    group: vec!["g-hk".to_string()],
                },
            )
            .is_err(),
            "cloning into own upstream relay group must fail"
        );

        // 3. Valid node clone populates local locked subscription and resets direct/override flags.
        let (clone_out, _) = execute_node_clone(
            &paths,
            NodeCloneArgs {
                source_node_id: "tw-1".to_string(),
                name: None,
                relay_node: None,
                relay_group: Some("g-hk".to_string()),
                group: vec!["g-tw".to_string()],
            },
        )
        .expect("clone tw-1");
        let cloned_id = clone_out["node_id"].as_str().unwrap().to_string();
        assert_eq!(clone_out["node"]["sub_id"], json!(LOCAL_CHAIN_CLONES_SUB_ID));
        assert_eq!(clone_out["node"]["name"], json!("台湾落地 [链式]"));
        assert!(clone_out["node"]["preaccel_override"].is_null());
        assert_eq!(clone_out["node"]["entry_direct_verified"], json!(false));

        // 4. Local clone subscription is exempted from batch refresh / traffic sync and rejects
        //    single refresh (--force included), single traffic sync, unlock, and URL edit.
        assert!(
            execute_sub_refresh_with_candidates(
                &paths,
                Some(LOCAL_CHAIN_CLONES_SUB_ID.to_string()),
                None,
                false,
                true,
                &[None],
            )
            .await
            .is_err()
        );
        assert!(
            execute_sub_refresh_traffic_with_candidates(
                &paths,
                Some(LOCAL_CHAIN_CLONES_SUB_ID.to_string()),
                false,
                &[None],
            )
            .await
            .is_err()
        );
        assert!(
            execute_sub_update(
                &paths,
                LOCAL_CHAIN_CLONES_SUB_ID.to_string(),
                None,
                None,
                Some(false),
            )
            .is_err()
        );
        assert!(
            execute_sub_update(
                &paths,
                LOCAL_CHAIN_CLONES_SUB_ID.to_string(),
                None,
                Some("https://bad.example/sub".to_string()),
                None,
            )
            .is_err()
        );

        // Disable sub-up so batch refresh / traffic sync only encounters LOCAL_CHAIN_CLONES_SUB_ID.
        {
            let db = open_storage(&paths).unwrap();
            let mut sub_up = db.get_subscription("sub-up").unwrap().unwrap();
            sub_up.enabled = false;
            db.upsert_subscription(&sub_up).unwrap();
        }
        let (batch_ok, batch_out, _) =
            execute_sub_refresh_with_candidates(&paths, None, None, true, false, &[None])
                .await
                .expect("batch refresh with only local clone sub");
        assert!(batch_ok);
        assert_eq!(batch_out["failed"], json!(0));
        assert_eq!(batch_out["traffic_failed"], json!(0));
        assert_eq!(batch_out["skipped"], json!(1));

        let (traffic_ok, traffic_out, _) =
            execute_sub_refresh_traffic_with_candidates(&paths, None, true, &[None])
                .await
                .expect("batch traffic sync with only local clone sub");
        assert!(traffic_ok);
        assert_eq!(traffic_out["failed"], json!(0));
        assert_eq!(traffic_out["total_url_enabled"], json!(0));

        // 5. Rename & delete reject upstream nodes and succeed on cloned nodes.
        assert!(
            execute_node_rename(
                &paths,
                NodeRenameArgs {
                    node_id: "tw-1".to_string(),
                    name: "非法改名".to_string(),
                },
            )
            .is_err()
        );
        assert!(
            execute_node_delete(
                &paths,
                NodeDeleteArgs {
                    node_id: "tw-1".to_string(),
                },
            )
            .is_err()
        );

        let (rename_out, _) = execute_node_rename(
            &paths,
            NodeRenameArgs {
                node_id: cloned_id.clone(),
                name: "香港台湾三跳".to_string(),
            },
        )
        .expect("rename cloned node");
        assert_eq!(rename_out["renamed"], json!(true));
        assert_eq!(rename_out["name"], json!("香港台湾三跳"));

        execute_node_set_chain(
            &paths,
            NodeSetChainArgs {
                node_ids: vec!["tw-1".to_string()],
                relay_node: Some(cloned_id.clone()),
                relay_group: None,
                clear: false,
            },
        )
        .expect("bind tw-1 -> cloned_id");

        let (del_out, _) = execute_node_delete(
            &paths,
            NodeDeleteArgs {
                node_id: cloned_id.clone(),
            },
        )
        .expect("delete cloned node");
        assert_eq!(del_out["cleaned_chain_ref_count"], json!(1));
        let db = open_storage(&paths).unwrap();
        assert!(db.get_node(&cloned_id).unwrap().is_none());
        assert_eq!(db.get_node("tw-1").unwrap().unwrap().chain_dialer, None);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_node_clone_strips_legacy_raw_dialer_proxy_keys() {
        let (paths, dir) = temp_cli_paths("clone-strip-legacy");
        {
            let db = open_storage(&paths).unwrap();
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-legacy".to_string(),
                name: "Legacy Sub".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "legacy.yaml".to_string(),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
            let mut src = seed_node("tw-legacy-src", "sub-legacy", "台湾落地", "203.0.113.55");
            src.raw_config = json!({
                "name": "台湾落地",
                "type": "anytls",
                "server": "203.0.113.55",
                "port": 8443,
                "dialer-proxy": "香港前置",
                "dialer_proxy": "香港前置别名"
            });
            db.upsert_node(&src).unwrap();
        }

        let (clone_out, _) = execute_node_clone(
            &paths,
            NodeCloneArgs {
                source_node_id: "tw-legacy-src".to_string(),
                name: Some("台湾落地无前置副本".to_string()),
                relay_node: None,
                relay_group: None,
                group: Vec::new(),
            },
        )
        .expect("clone legacy dialer-proxy source node");
        let cloned_id = clone_out["node_id"].as_str().unwrap().to_string();

        let db = open_storage(&paths).unwrap();
        let cloned = db
            .get_node(&cloned_id)
            .unwrap()
            .expect("cloned node persisted");
        assert_eq!(cloned.chain_dialer, None);
        assert!(cloned.raw_config.get("dialer-proxy").is_none());
        assert!(cloned.raw_config.get("dialer_proxy").is_none());
        assert!(!cloned.has_effective_chain_dialer());

        // Source node remains untouched.
        let src_after = db
            .get_node("tw-legacy-src")
            .unwrap()
            .expect("source node still present");
        assert_eq!(
            src_after.raw_config.get("dialer-proxy"),
            Some(&json!("香港前置"))
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_node_delete_guards_active_chain_relay_group_and_strips_stale_legacy_key() {
        let (paths, dir) = temp_cli_paths("delete-chain-guard");
        {
            let db = open_storage(&paths).unwrap();
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-up".to_string(),
                name: "Upstream Sub".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: "up.yaml".to_string(),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
            db.upsert_node(&seed_node("hk-1", "sub-up", "香港中转", "203.0.113.61"))
                .unwrap();
            db.upsert_node(&seed_node("tw-1", "sub-up", "台湾落地", "198.51.100.62"))
                .unwrap();
        }

        let (clone_out, _) = execute_node_clone(
            &paths,
            NodeCloneArgs {
                source_node_id: "hk-1".to_string(),
                name: Some("唯一前置副本".to_string()),
                relay_node: None,
                relay_group: None,
                group: Vec::new(),
            },
        )
        .expect("clone hk-1");
        let sole_clone_id = clone_out["node_id"].as_str().unwrap().to_string();

        {
            let db = open_storage(&paths).unwrap();
            db.upsert_multi_group(&MultiGroup {
                id: "g-sole-relay".to_string(),
                name: "单成员前置组".to_string(),
                member_node_ids: vec![sole_clone_id.clone()],
                ..Default::default()
            })
            .unwrap();
        }
        execute_node_set_chain(
            &paths,
            NodeSetChainArgs {
                node_ids: vec!["tw-1".to_string()],
                relay_node: None,
                relay_group: Some("g-sole-relay".to_string()),
                clear: false,
            },
        )
        .expect("bind tw-1 -> g-sole-relay");

        // Deleting the sole static member of an active chain relay group must fail.
        let err = execute_node_delete(
            &paths,
            NodeDeleteArgs {
                node_id: sole_clone_id.clone(),
            },
        )
        .expect_err("must reject deleting sole static member of an active chain relay group");
        assert!(err.to_string().contains("前置多选组"));

        // Rebind tw-1 directly to the clone while leaving a stale legacy raw key pointing at the
        // group name; delete simulation must strip the stale legacy key and allow deletion.
        {
            let db = open_storage(&paths).unwrap();
            let mut tw = db.get_node("tw-1").unwrap().unwrap();
            tw.chain_dialer = Some(ChainDialerTarget::Node {
                node_id: sole_clone_id.clone(),
            });
            tw.raw_config = json!({
                "name": "台湾落地",
                "type": "ss",
                "server": "198.51.100.62",
                "port": 443,
                "dialer-proxy": "单成员前置组"
            });
            db.upsert_node(&tw).unwrap();
        }

        let (del_out, _) = execute_node_delete(
            &paths,
            NodeDeleteArgs {
                node_id: sole_clone_id.clone(),
            },
        )
        .expect("delete must succeed after stripping stale legacy key on cleared referencer");
        assert_eq!(del_out["cleaned_chain_ref_count"], json!(1));
        let db = open_storage(&paths).unwrap();
        assert!(db.get_node(&sole_clone_id).unwrap().is_none());
        let tw_after = db.get_node("tw-1").unwrap().unwrap();
        assert_eq!(tw_after.chain_dialer, None);
        assert!(tw_after.raw_config.get("dialer-proxy").is_none());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cli_sub_refresh_surfaces_legacy_backfill_warnings() {
        let (paths, dir) = temp_cli_paths("refresh-backfill-warn");
        let yaml_path = dir.join("legacy-sub.yaml");
        let yaml = r#"
proxies:
  - name: "TW-Orphan-Landing"
    type: ss
    server: 198.51.100.71
    port: 8443
    cipher: aes-256-gcm
    password: demo
    dialer-proxy: "Missing-Front-Hop"
"#;
        std::fs::write(&yaml_path, yaml).unwrap();
        {
            let db = open_storage(&paths).unwrap();
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-legacy-warn".to_string(),
                name: "Legacy Warn Sub".to_string(),
                kind: SubscriptionKind::File,
                url_or_cmd: yaml_path.to_string_lossy().to_string(),
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        }

        let (ok, out, human) = execute_sub_refresh_with_candidates(
            &paths,
            Some("sub-legacy-warn".to_string()),
            None,
            false,
            false,
            &[None],
        )
        .await
        .expect("single refresh with unresolved legacy dialer-proxy");
        assert!(ok);
        let bw = out["backfill_warnings"]
            .as_array()
            .expect("backfill_warnings array present");
        assert_eq!(bw.len(), 1);
        assert!(bw[0].as_str().unwrap().contains("Missing-Front-Hop"));
        assert!(human.contains("Missing-Front-Hop"));

        let (batch_ok, batch_out, batch_human) =
            execute_sub_refresh_with_candidates(&paths, None, None, true, false, &[None])
                .await
                .expect("batch refresh with unresolved legacy dialer-proxy");
        assert!(batch_ok);
        let batch_bw = batch_out["backfill_warnings"]
            .as_array()
            .expect("batch backfill_warnings array present");
        assert_eq!(batch_bw.len(), 1);
        assert!(batch_bw[0].as_str().unwrap().contains("Missing-Front-Hop"));
        assert!(batch_human.contains("Missing-Front-Hop"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
