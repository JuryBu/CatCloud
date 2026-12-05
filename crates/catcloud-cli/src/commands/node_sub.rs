//! `node` and `sub` subcommand handlers and subscription refresh logic.

use anyhow::{Context, Result};
use catcloud_core::config;
use catcloud_core::models::{NodeFilter, ProxyNode, SubscriptionKind, SubscriptionRecord};
use catcloud_core::process_guard::signal_config_reload_for_data_dir;
use catcloud_core::sanitize::{redact_node_for_readonly, redact_path_for_display, sanitize_log_line};
use catcloud_core::storage::Storage;
use catcloud_core::subscription::migrator::{
    MigrationDanglingRulePolicy, MigrationImportOptions, MigrationPreview,
    apply_migration_rules_for_subscription, generate_migration_subscription_id,
    import_migration_preview, merge_subscription_migrated_rules,
    remove_subscription_migrated_rules, scan_custom_path_readonly, scan_local_clients,
};
use catcloud_core::subscription::parser::{
    FetchOptions, SubscriptionUserInfo, TrafficFetchError, apply_parsed_subscription,
    fetch_and_parse_subscription_with_fallback, fetch_subscription_traffic_only_with_fallback,
    normalize_subscription_input_url, parse_subscription_payload,
};
use catcloud_core::subscription::process_attach::{
    ProcessCandidate, inspect_process_source, list_process_candidates,
};
use catcloud_core::AppPaths;
use chrono::Utc;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::Duration;
use super::args::{AlreadyEmittedJsonError, NodeCommand, SubCommand};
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
            let count = parsed.nodes.len();
            apply_parsed_subscription(&mut db, &sub_rec, &parsed)?;
            let _ = db.ensure_default_group_if_empty();
            drop(db);
            let live_reload_signaled = signal_config_reload_for_data_dir(&paths.root_data_dir);
            let out = json!({
                "ok": true,
                "sub_id": args.sub_id,
                "imported_nodes": count,
                "format": format!("{:?}", parsed.format),
                "live_reload_signaled": live_reload_signaled,
            });
            emit_output(
                as_json,
                &out,
                &format!("Imported {count} node(s) into subscription `{}`.", args.sub_id),
            )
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
                let mut cfg = config::load_or_init(paths)?;
                let mut cfg_dirty = false;
                let mut reports = Vec::new();
                let mut total_saved_rules = 0usize;
                let mut total_dropped_dangling = 0usize;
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
                            if rule_outcome.added_prepend > 0 || rule_outcome.added_append > 0 {
                                cfg_dirty = true;
                            }
                        }
                        rep.warnings = rep
                            .warnings
                            .iter()
                            .map(|w| sanitize_log_line(w))
                            .collect();
                        reports.push(rep);
                    }
                }
                if cfg_dirty {
                    config::save(paths, &cfg)?;
                }
                drop(db);
                let live_reload_signaled = if !reports.is_empty() {
                    signal_config_reload_for_data_dir(&paths.root_data_dir)
                } else {
                    false
                };
                let out = json!({
                    "ok": true,
                    "sanitized": true,
                    "applied": true,
                    "reports": reports,
                    "saved_rules_count": total_saved_rules,
                    "dropped_dangling_rules_count": total_dropped_dangling,
                    "live_reload_signaled": live_reload_signaled,
                });
                emit_output(as_json, &out, &format!("Applied {} migration(s).", reports.len()))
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
    }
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
            let items: Vec<Value> = subs
                .iter()
                .map(|s| {
                    let redacted = redact_subscription_for_readonly(s);
                    let node_count = counts_by_sub.get(&s.id).copied().unwrap_or(0);
                    let mut val = serde_json::to_value(&redacted).unwrap_or_else(|_| json!({}));
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("node_count".to_string(), json!(node_count));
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
                        format!(
                            "- {} ({}) | kind={} | nodes={} | enabled={} | locked={}",
                            s.id,
                            s.name,
                            s.kind.as_str(),
                            n,
                            s.enabled,
                            s.nodes_locked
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
                if let Ok(mut cfg) = config::load_or_init(paths) {
                    removed_rules = remove_subscription_migrated_rules(&mut cfg, &sub_id);
                    if removed_rules > 0 {
                        config::save(paths, &cfg)?;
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
            let db = open_storage(paths)?;
            let report =
                db.merge_subscriptions(&source, &target, name.as_deref(), !no_dedup, false)?;
            let _ = sync_active_single_node_after_mutation(paths, &db, &report.id_remap)?;
            if let Ok(mut cfg) = config::load_or_init(paths) {
                if merge_subscription_migrated_rules(&mut cfg, &source, &target) {
                    config::save(paths, &cfg)?;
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
    if let Ok(cfg) = config::load_or_init(paths) {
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
        SubscriptionKind::Migrated | SubscriptionKind::ProcessAdapter => {
            anyhow::bail!(
                "subscription `{}` (kind={}) does not support direct refresh",
                sub.id,
                sub.kind.as_str()
            );
        }
    };

    match parsed_res {
        Ok(parsed) => {
            let count = apply_parsed_subscription(db, sub, &parsed)?;
            Ok(SubscriptionRefreshInfo {
                node_count: count,
                format: format!("{:?}", parsed.format),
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
        let sub = db
            .get_subscription(single_id)?
            .with_context(|| format!("subscription `{single_id}` not found"))?;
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
            "live_reload_signaled": live_reload_signaled,
        });
        let human = format!(
            "Refreshed subscription `{}` ({} node(s)).",
            sub.id, res.node_count
        );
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
        let mut results = Vec::with_capacity(enabled_subs.len());

        for sub in &enabled_subs {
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
                    results.push(json!({
                        "sub_id": sub.id,
                        "name": sub.name,
                        "kind": sub.kind.as_str(),
                        "status": "ok",
                        "imported_nodes": info.node_count,
                        "format": info.format,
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
            "results": results,
            "live_reload_signaled": live_reload_signaled,
        });
        let human = if traffic_failed > 0 {
            format!(
                "Subscription refresh finished: refreshed={refreshed}, traffic_only_locked={traffic_only_locked}, traffic_failed={traffic_failed}, skipped={skipped}, failed={failed}."
            )
        } else {
            format!(
                "Subscription refresh finished: refreshed={refreshed}, traffic_only_locked={traffic_only_locked}, skipped={skipped}, failed={failed}."
            )
        };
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
        let sub = db
            .get_subscription(single_id)?
            .with_context(|| format!("未找到订阅 `{single_id}`"))?;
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
        for sub in subs.into_iter().filter(|s| s.enabled) {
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
            if existing.kind == SubscriptionKind::Url {
                Some(validate_http_subscription_url(&raw)?)
            } else {
                let trimmed = raw.trim();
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
    let redacted = redact_subscription_for_readonly(&updated);
    let out = json!({
        "ok": true,
        "sanitized": true,
        "subscription": redacted,
        "url_changed": url_changed,
        "nodes_locked": updated.nodes_locked,
        "live_reload_signaled": false,
    });
    let lock_label = if updated.nodes_locked {
        "已锁定"
    } else {
        "未锁定"
    };
    let human = if url_changed {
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
