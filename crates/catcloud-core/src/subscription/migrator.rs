use crate::error::{CatError, CatResult};
use crate::models::{AppConfig, ProxyNode, SubscriptionKind, SubscriptionRecord};
use crate::storage::Storage;
use crate::subscription::parser::{
    MAX_SUBSCRIPTION_BYTES, build_proxy_node, extract_nodes_from_clash_yaml, json_to_u16,
    looks_like_clash_yaml, normalize_protocol, parse_clash_yaml_value, parse_subscription_payload,
    stable_node_id,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Maximum number of files inspected inside a single third-party profile directory.
const MAX_SCAN_FILES_PER_DIR: usize = 64;

/// Maximum `profiles.yaml` metadata index file size (2 MiB).
const MAX_PROFILES_YAML_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum recursion depth below a user-selected directory for `scan_custom_path_readonly`.
const MAX_CUSTOM_SCAN_DEPTH: usize = 2;

/// Maximum total directory entries visited during a recursive custom scan to avoid hangs
/// when a user accidentally picks a large system/project directory.
const MAX_CUSTOM_SCAN_ENTRIES: usize = 4096;

/// Directory names skipped during recursive custom migration scans (case-insensitive).
const IGNORED_SCAN_DIRS: &[&str] = &[
    "cache",
    "logs",
    "ebwebview",
    "webview2",
    "node_modules",
    ".git",
];

/// Source category for a read-only configuration migration preview.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MigrationSourceKind {
    ClashVerge,
    FlClash,
    V2rayN,
    LocalFile,
    ClipboardText,
}

impl MigrationSourceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ClashVerge => "clash_verge",
            Self::FlClash => "flclash",
            Self::V2rayN => "v2rayn",
            Self::LocalFile => "local_file",
            Self::ClipboardText => "clipboard_text",
        }
    }
}

/// Read-only migration preview extracted from an existing client config, file, or clipboard text.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MigrationPreview {
    pub source_kind: MigrationSourceKind,
    pub source_path: Option<PathBuf>,
    #[serde(default)]
    pub display_name: Option<String>,
    /// Optional validated remote `http(s)://` subscription URL discovered in client metadata
    /// (such as Clash Verge `profiles.yaml`), enabling direct subscription refresh after import.
    #[serde(default)]
    pub remote_url: Option<String>,
    pub nodes: Vec<ProxyNode>,
    pub prepend_rules: Vec<String>,
    pub append_rules: Vec<String>,
    pub warnings: Vec<String>,
}

/// Parameters controlling how a `MigrationPreview` is persisted into CatCloud storage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationImportOptions {
    pub subscription_id: String,
    pub subscription_name: String,
    /// When `true`, replace existing nodes belonging to `subscription_id`; otherwise upsert.
    pub replace_existing: bool,
}

impl MigrationImportOptions {
    pub fn new(subscription_id: impl Into<String>, subscription_name: impl Into<String>) -> Self {
        Self {
            subscription_id: subscription_id.into(),
            subscription_name: subscription_name.into(),
            replace_existing: true,
        }
    }
}

/// Summary returned after importing a `MigrationPreview` into SQLite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationImportReport {
    pub subscription_id: String,
    pub imported_node_count: usize,
    pub prepend_rules_count: usize,
    pub append_rules_count: usize,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub backfill_warnings: Vec<String>,
}

/// Return standard read-only candidate plaintext configuration locations for common
/// open-source proxy clients (Clash Verge / Clash Verge Rev, Mihomo Party, Clash Party,
/// Clash Nyanpasu, FlClash, v2rayN).
///
/// This function never creates directories or writes to any third-party path.
pub fn discover_known_client_paths() -> Vec<(MigrationSourceKind, PathBuf)> {
    let mut candidates = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let base = PathBuf::from(&appdata);
            candidates.push((
                MigrationSourceKind::ClashVerge,
                base.join("io.github.clash-verge-rev.clash-verge-rev")
                    .join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                base.join("clash-verge").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                base.join("mihomo-party").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                base.join("clash-party").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                base.join("clash-nyanpasu").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                base.join("io.github.clash-verge-rev.clash-verge-rev")
                    .join("clash-verge.yaml"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                base.join("com.follow.clash").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                base.join("com.follow.clash").join("config.yaml"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                base.join("FlClash").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                base.join("FlClash").join("config.yaml"),
            ));
            candidates.push((
                MigrationSourceKind::V2rayN,
                base.join("v2rayN").join("guiConfigs").join("config.json"),
            ));
        }
        if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
            let base = PathBuf::from(&local_appdata);
            candidates.push((
                MigrationSourceKind::V2rayN,
                base.join("v2rayN").join("guiConfigs").join("config.json"),
            ));
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let app_support = PathBuf::from(&home)
                .join("Library")
                .join("Application Support");
            candidates.push((
                MigrationSourceKind::ClashVerge,
                app_support
                    .join("io.github.clash-verge-rev.clash-verge-rev")
                    .join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                app_support.join("clash-verge").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                app_support.join("mihomo-party").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                app_support.join("clash-party").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                app_support.join("clash-nyanpasu").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                app_support.join("com.follow.clash").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                app_support.join("com.follow.clash").join("config.yaml"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                app_support.join("FlClash").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                app_support.join("FlClash").join("config.yaml"),
            ));
            candidates.push((
                MigrationSourceKind::V2rayN,
                app_support
                    .join("v2rayN")
                    .join("guiConfigs")
                    .join("config.json"),
            ));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let home_path = PathBuf::from(&home);
            let cfg_root = std::env::var("XDG_CONFIG_HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home_path.join(".config"));
            let data_root = std::env::var("XDG_DATA_HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home_path.join(".local").join("share"));

            candidates.push((
                MigrationSourceKind::ClashVerge,
                data_root
                    .join("io.github.clash-verge-rev.clash-verge-rev")
                    .join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                cfg_root.join("clash-verge").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                cfg_root.join("mihomo-party").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                cfg_root.join("clash-party").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                cfg_root.join("clash-nyanpasu").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::ClashVerge,
                data_root.join("clash-nyanpasu").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                data_root.join("com.follow.clash").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                data_root.join("com.follow.clash").join("config.yaml"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                cfg_root.join("FlClash").join("profiles"),
            ));
            candidates.push((
                MigrationSourceKind::FlClash,
                cfg_root.join("FlClash").join("config.yaml"),
            ));
            candidates.push((
                MigrationSourceKind::V2rayN,
                cfg_root
                    .join("v2rayN")
                    .join("guiConfigs")
                    .join("config.json"),
            ));
        }
    }

    candidates
}

/// Generate a unique subscription ID for an applied migration so repeated imports never
/// overwrite previously imported nodes.
pub fn generate_migration_subscription_id() -> String {
    format!("migrated-{}", uuid::Uuid::new_v4())
}

/// Perform a one-click read-only scan across known open-source proxy client paths on this machine.
/// Never writes or modifies any file in third-party directories.
pub fn scan_local_clients() -> Vec<MigrationPreview> {
    let mut previews = Vec::new();
    let mut seen_paths = HashSet::new();

    for (kind, candidate) in discover_known_client_paths() {
        if !candidate.exists() {
            continue;
        }
        let found = scan_path_readonly(kind, &candidate);
        for preview in found {
            if let Some(ref p) = preview.source_path {
                let key = normalize_dedup_path(p);
                if !seen_paths.insert(key) {
                    continue;
                }
            }
            previews.push(preview);
        }
    }

    previews
}

/// Read-only scan of a specific directory or config file attributed to `kind`.
pub fn scan_path_readonly(kind: MigrationSourceKind, path: &Path) -> Vec<MigrationPreview> {
    let mut profiles_cache: HashMap<PathBuf, HashMap<String, ProfileYamlMeta>> = HashMap::new();

    if path.is_file() {
        return preview_from_file(path, Some(kind))
            .ok()
            .filter(|p| {
                !p.nodes.is_empty() || !p.prepend_rules.is_empty() || !p.append_rules.is_empty()
            })
            .map(|mut p| {
                if let Some(meta) = resolve_profile_meta_for_file(path, &mut profiles_cache) {
                    p.display_name = meta.display_name;
                    p.remote_url = meta.remote_url;
                }
                p
            })
            .into_iter()
            .collect();
    }

    if !path.is_dir() {
        return Vec::new();
    }

    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };

    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    let mut seen_candidates: HashSet<PathBuf> = HashSet::new();
    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        if !p.is_file() || !is_supported_config_extension(&p) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&p) else {
            continue;
        };
        let len = meta.len();
        if len == 0 || len > MAX_SUBSCRIPTION_BYTES as u64 {
            continue;
        }
        if seen_candidates.insert(normalize_dedup_path(&p)) {
            files.push((p, len));
        }
    }
    sort_files_by_size_desc(&mut files);
    files.truncate(MAX_SCAN_FILES_PER_DIR);

    let mut previews = Vec::new();
    let mut seen_paths = HashSet::new();
    for (file, _) in files {
        if !seen_paths.insert(normalize_dedup_path(&file)) {
            continue;
        }
        if let Ok(mut preview) = preview_from_file(&file, Some(kind)) {
            if !preview.nodes.is_empty()
                || !preview.prepend_rules.is_empty()
                || !preview.append_rules.is_empty()
            {
                if let Some(meta) = resolve_profile_meta_for_file(&file, &mut profiles_cache) {
                    preview.display_name = meta.display_name;
                    preview.remote_url = meta.remote_url;
                }
                previews.push(preview);
            }
        }
    }
    previews
}

/// Read-only scan of an arbitrary single plaintext config file or custom directory.
///
/// Recurses at most 2 levels below `path` (bounded by `MAX_CUSTOM_SCAN_ENTRIES`), skips
/// cache/log/webview/VCS subdirectories (`cache`, `logs`, `ebwebview`, `webview2`,
/// `node_modules`, `.git`), filters out empty or oversized (`> MAX_SUBSCRIPTION_BYTES`) files,
/// deduplicates canonicalized paths, ranks candidate YAML/JSON/TXT files by descending byte size
/// (tie-breaking by filename) before applying `MAX_SCAN_FILES_PER_DIR`, and automatically resolves
/// `profiles.yaml` / `profile.yaml` display names and validated remote subscription URLs.
pub fn scan_custom_path_readonly(path: &Path) -> Vec<MigrationPreview> {
    let mut profiles_cache: HashMap<PathBuf, HashMap<String, ProfileYamlMeta>> = HashMap::new();

    if path.is_file() {
        return preview_from_file(path, Some(MigrationSourceKind::LocalFile))
            .ok()
            .filter(|p| {
                !p.nodes.is_empty() || !p.prepend_rules.is_empty() || !p.append_rules.is_empty()
            })
            .map(|mut p| {
                if let Some(meta) = resolve_profile_meta_for_file(path, &mut profiles_cache) {
                    p.display_name = meta.display_name;
                    p.remote_url = meta.remote_url;
                }
                p
            })
            .into_iter()
            .collect();
    }

    if !path.is_dir() {
        return Vec::new();
    }

    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    let mut visited_entries: usize = 0;
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    collect_custom_scan_files(
        path,
        0,
        &mut visited_entries,
        &mut seen_dirs,
        &mut seen_files,
        &mut files,
    );
    sort_files_by_size_desc(&mut files);
    files.truncate(MAX_SCAN_FILES_PER_DIR);

    let mut previews = Vec::new();
    let mut seen_paths = HashSet::new();
    for (file, _) in files {
        let key = normalize_dedup_path(&file);
        if !seen_paths.insert(key) {
            continue;
        }
        if let Ok(mut preview) = preview_from_file(&file, Some(MigrationSourceKind::LocalFile)) {
            if !preview.nodes.is_empty()
                || !preview.prepend_rules.is_empty()
                || !preview.append_rules.is_empty()
            {
                if let Some(meta) = resolve_profile_meta_for_file(&file, &mut profiles_cache) {
                    preview.display_name = meta.display_name;
                    preview.remote_url = meta.remote_url;
                }
                previews.push(preview);
            }
        }
    }
    previews
}

/// Deterministically re-bind every migrated node to `sub_id` and recompute its collision-free
/// primary key via `parser::stable_node_id`.
pub fn rebind_migration_nodes(sub_id: &str, nodes: &mut [ProxyNode]) {
    let mut used_ids = HashSet::with_capacity(nodes.len());
    for node in nodes.iter_mut() {
        node.sub_id = sub_id.to_string();
        node.id = stable_node_id(
            sub_id,
            &node.protocol,
            &node.server,
            node.port,
            &node.name,
            &mut used_ids,
        );
    }
}

/// Parse a user-selected local plaintext configuration file in read-only mode.
pub fn preview_from_file(
    path: &Path,
    kind_hint: Option<MigrationSourceKind>,
) -> CatResult<MigrationPreview> {
    let raw = read_file_bounded(path, MAX_SUBSCRIPTION_BYTES as u64)?;
    let text = std::str::from_utf8(&raw).map_err(|e| {
        CatError::Validation(format!(
            "migration file `{}` is not valid UTF-8 plaintext: {e}",
            path.display()
        ))
    })?;

    let source_kind = kind_hint.unwrap_or(MigrationSourceKind::LocalFile);
    let mut preview = parse_migration_text(source_kind, text)?;
    preview.source_path = Some(path.to_path_buf());
    Ok(preview)
}

/// Parse clipboard text (Clash YAML, v2rayN plaintext JSON, Base64, or plain proxy URIs)
/// into a read-only `MigrationPreview`.
pub fn preview_from_text(text: &str) -> CatResult<MigrationPreview> {
    if text.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(CatError::Validation(format!(
            "clipboard text size {} bytes exceeds maximum allowed {} bytes",
            text.len(),
            MAX_SUBSCRIPTION_BYTES
        )));
    }
    parse_migration_text(MigrationSourceKind::ClipboardText, text)
}

/// Persist a reviewed `MigrationPreview` into CatCloud SQLite storage.
///
/// Always ensures the parent `SubscriptionRecord` exists before inserting nodes,
/// re-binds all node `sub_id`s deterministically, and rejects empty node sets.
pub fn import_migration_preview(
    storage: &mut Storage,
    preview: &MigrationPreview,
    options: &MigrationImportOptions,
) -> CatResult<MigrationImportReport> {
    let sub_id = options.subscription_id.trim();
    if sub_id.is_empty() {
        return Err(CatError::Validation(
            "migration subscription_id cannot be empty".to_string(),
        ));
    }
    if preview.nodes.is_empty() {
        return Err(CatError::Validation(
            "cannot import migration preview with 0 valid nodes".to_string(),
        ));
    }

    let sub_name = if options.subscription_name.trim().is_empty() {
        format!("Migrated ({})", preview.source_kind.as_str())
    } else {
        options.subscription_name.trim().to_string()
    };

    let validated_remote = preview
        .remote_url
        .as_deref()
        .and_then(validate_migrated_remote_url);

    let (kind, url_or_cmd) = if let Some(remote_url) = validated_remote {
        (SubscriptionKind::Url, remote_url)
    } else {
        (SubscriptionKind::Migrated, "local://migrated".to_string())
    };

    let sub_record = SubscriptionRecord {
        id: sub_id.to_string(),
        name: sub_name,
        kind,
        url_or_cmd,
        refresh_interval_sec: 0,
        traffic_used_bytes: 0,
        traffic_total_bytes: 0,
        expires_at: None,
        etag: None,
        last_ok_at: Some(Utc::now().to_rfc3339()),
        last_error: None,
        enabled: true,
        traffic_updated_at: None,
        traffic_error: None,
        nodes_locked: false,
    };

    let mut rebound_nodes = preview.nodes.clone();
    rebind_migration_nodes(sub_id, &mut rebound_nodes);

    storage.upsert_subscription(&sub_record)?;
    let (imported_node_count, backfill_warnings) = if options.replace_existing {
        let rep = storage.replace_subscription_nodes_with_chain_policy(
            sub_id,
            &rebound_nodes,
            false,
        )?;
        (rep.node_count, rep.backfill_warnings)
    } else {
        let count = storage.upsert_nodes_batch(&rebound_nodes)?;
        let imported_ids: std::collections::HashSet<String> =
            rebound_nodes.iter().map(|n| n.id.clone()).collect();
        let bf = if rebound_nodes
            .iter()
            .any(|n| n.legacy_raw_dialer_proxy().is_some())
        {
            storage.backfill_legacy_chain_dialers(Some(&imported_ids))?
        } else {
            crate::storage::LegacyChainBackfillReport::default()
        };
        (count, bf.warnings)
    };

    let mut warnings = preview.warnings.clone();
    for w in &backfill_warnings {
        if !warnings.contains(w) {
            warnings.push(w.clone());
        }
    }

    Ok(MigrationImportReport {
        subscription_id: sub_id.to_string(),
        imported_node_count,
        prepend_rules_count: preview.prepend_rules.len(),
        append_rules_count: preview.append_rules.len(),
        warnings,
        backfill_warnings,
    })
}

/// Policy for handling migrated rules whose target references a proxy/group not present in CatCloud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationDanglingRulePolicy {
    /// Drop rules targeting non-existent third-party groups (safe default; keeps `DIRECT`/`REJECT`/valid groups).
    Drop,
    /// Rewrite dangling rule targets to the specified existing CatCloud group name.
    RewriteTo(String),
}

/// Structured summary of migrated rule sanitization, persistence, and subscription binding.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationRuleApplyOutcome {
    pub added_prepend: usize,
    pub added_append: usize,
    pub dropped_dangling_count: usize,
    pub rewritten_dangling_count: usize,
    pub dropped_targets: Vec<(String, usize)>,
    #[serde(default)]
    pub dropped_missing_rule_provider_count: usize,
    #[serde(default)]
    pub dropped_missing_rule_providers: Vec<(String, usize)>,
}

/// Sanitize and merge migrated prepend/append rules into `AppConfig.rules_override` while
/// recording per-subscription ownership (`subscription_rule_bindings`) so deleting that
/// subscription cleanly cascades and removes the rules it brought in.
///
/// Automatically strips `RULE-SET` rules (top-level or nested inside `AND`/`OR`/`NOT`) that
/// reference `rule-providers` not declared in `cfg.rules_override` so imported rules never break
/// `mihomo -t` startup pre-flight validation.
pub fn apply_migration_rules_for_subscription(
    cfg: &mut AppConfig,
    sub_id: &str,
    prepend_rules: &[String],
    append_rules: &[String],
    groups: &[crate::models::MultiGroup],
    nodes: &[ProxyNode],
    policy: MigrationDanglingRulePolicy,
) -> MigrationRuleApplyOutcome {
    use crate::core_adapter::{
        collect_declared_rule_providers_checked, collect_valid_rule_target_names,
        extract_mihomo_rule_target, extract_rule_set_provider_names, rewrite_mihomo_rule_target,
    };
    use std::collections::BTreeMap;

    let valid_targets = collect_valid_rule_target_names(groups, nodes);
    let declared_providers = collect_declared_rule_providers_checked(cfg);
    let mut outcome = MigrationRuleApplyOutcome::default();
    let mut dropped_by_target: BTreeMap<String, usize> = BTreeMap::new();
    let mut dropped_by_provider: BTreeMap<String, usize> = BTreeMap::new();

    let mut existing_prepend: HashSet<String> = cfg
        .rules_override
        .global_prepend_rules
        .iter()
        .map(|r| r.trim().to_string())
        .collect();
    let mut existing_append: HashSet<String> = cfg
        .rules_override
        .global_append_rules
        .iter()
        .map(|r| r.trim().to_string())
        .collect();

    let mut bound_prepend: Vec<String> = Vec::new();
    let mut bound_append: Vec<String> = Vec::new();

    let mut sanitize_one = |raw: &str| -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return None;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper == "MATCH" || upper.starts_with("MATCH,") {
            return None;
        }
        if !declared_providers.uncertain {
            let missing_providers: Vec<String> = extract_rule_set_provider_names(trimmed)
                .into_iter()
                .filter(|p| !declared_providers.names.contains(p))
                .collect();
            if !missing_providers.is_empty() {
                outcome.dropped_missing_rule_provider_count += 1;
                for p in missing_providers {
                    *dropped_by_provider.entry(p).or_insert(0) += 1;
                }
                return None;
            }
        }
        if let Some(target) = extract_mihomo_rule_target(trimmed) {
            if !valid_targets.contains(target) {
                match &policy {
                    MigrationDanglingRulePolicy::Drop => {
                        outcome.dropped_dangling_count += 1;
                        *dropped_by_target.entry(target.to_string()).or_insert(0) += 1;
                        return None;
                    }
                    MigrationDanglingRulePolicy::RewriteTo(dest) => {
                        let dest_trimmed = dest.trim();
                        if dest_trimmed.is_empty() {
                            outcome.dropped_dangling_count += 1;
                            *dropped_by_target.entry(target.to_string()).or_insert(0) += 1;
                            return None;
                        }
                        if let Some(rebuilt) = rewrite_mihomo_rule_target(trimmed, dest_trimmed) {
                            outcome.rewritten_dangling_count += 1;
                            return Some(rebuilt);
                        }
                        outcome.dropped_dangling_count += 1;
                        *dropped_by_target.entry(target.to_string()).or_insert(0) += 1;
                        return None;
                    }
                }
            }
        }
        Some(trimmed.to_string())
    };

    for raw in prepend_rules {
        if let Some(cleaned) = sanitize_one(raw) {
            if existing_prepend.insert(cleaned.clone()) {
                cfg.rules_override.global_prepend_rules.push(cleaned.clone());
                outcome.added_prepend += 1;
                bound_prepend.push(cleaned);
            } else if !sub_id.trim().is_empty() && !bound_prepend.contains(&cleaned) {
                // Only record provenance for rules not already user-authored if another binding owns it,
                // or track freshly imported rules strictly.
                let owned_by_other_sub = cfg
                    .rules_override
                    .subscription_rule_bindings
                    .values()
                    .any(|b| b.prepend_rules.iter().any(|r| r.trim() == cleaned));
                if owned_by_other_sub {
                    bound_prepend.push(cleaned);
                }
            }
        }
    }

    for raw in append_rules {
        if let Some(cleaned) = sanitize_one(raw) {
            if existing_append.insert(cleaned.clone()) {
                cfg.rules_override.global_append_rules.push(cleaned.clone());
                outcome.added_append += 1;
                bound_append.push(cleaned);
            } else if !sub_id.trim().is_empty() && !bound_append.contains(&cleaned) {
                let owned_by_other_sub = cfg
                    .rules_override
                    .subscription_rule_bindings
                    .values()
                    .any(|b| b.append_rules.iter().any(|r| r.trim() == cleaned));
                if owned_by_other_sub {
                    bound_append.push(cleaned);
                }
            }
        }
    }

    let trimmed_sub = sub_id.trim();
    if !trimmed_sub.is_empty() && (!bound_prepend.is_empty() || !bound_append.is_empty()) {
        let entry = cfg
            .rules_override
            .subscription_rule_bindings
            .entry(trimmed_sub.to_string())
            .or_default();
        for r in bound_prepend {
            if !entry.prepend_rules.contains(&r) {
                entry.prepend_rules.push(r);
            }
        }
        for r in bound_append {
            if !entry.append_rules.contains(&r) {
                entry.append_rules.push(r);
            }
        }
    }

    let mut dropped_targets: Vec<(String, usize)> = dropped_by_target.into_iter().collect();
    dropped_targets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    outcome.dropped_targets = dropped_targets;
    let mut dropped_providers: Vec<(String, usize)> = dropped_by_provider.into_iter().collect();
    dropped_providers.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    outcome.dropped_missing_rule_providers = dropped_providers;
    outcome
}

/// Cascade-delete global prepend/append rules bound exclusively to `sub_id`, preserving any rule
/// still referenced by another surviving subscription or authored manually by the user.
pub fn remove_subscription_migrated_rules(cfg: &mut AppConfig, sub_id: &str) -> usize {
    let key = sub_id.trim();
    if key.is_empty() {
        return 0;
    }
    let Some(removed_binding) = cfg
        .rules_override
        .subscription_rule_bindings
        .remove(key)
    else {
        return 0;
    };

    let still_owned_prepend: HashSet<String> = cfg
        .rules_override
        .subscription_rule_bindings
        .values()
        .flat_map(|b| b.prepend_rules.iter().map(|r| r.trim().to_string()))
        .collect();
    let still_owned_append: HashSet<String> = cfg
        .rules_override
        .subscription_rule_bindings
        .values()
        .flat_map(|b| b.append_rules.iter().map(|r| r.trim().to_string()))
        .collect();

    let drop_prepend: HashSet<String> = removed_binding
        .prepend_rules
        .into_iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty() && !still_owned_prepend.contains(r))
        .collect();
    let drop_append: HashSet<String> = removed_binding
        .append_rules
        .into_iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty() && !still_owned_append.contains(r))
        .collect();

    let before_pre = cfg.rules_override.global_prepend_rules.len();
    cfg.rules_override
        .global_prepend_rules
        .retain(|r| !drop_prepend.contains(r.trim()));
    let before_app = cfg.rules_override.global_append_rules.len();
    cfg.rules_override
        .global_append_rules
        .retain(|r| !drop_append.contains(r.trim()));

    (before_pre - cfg.rules_override.global_prepend_rules.len())
        + (before_app - cfg.rules_override.global_append_rules.len())
}

/// Transfer migrated rule provenance from `source_sub_id` to `target_sub_id` when merging
/// subscriptions so a future delete of `target_sub_id` still cascades cleanly.
pub fn merge_subscription_migrated_rules(
    cfg: &mut AppConfig,
    source_sub_id: &str,
    target_sub_id: &str,
) -> bool {
    let src = source_sub_id.trim();
    let dst = target_sub_id.trim();
    if src.is_empty() || dst.is_empty() || src == dst {
        return false;
    }
    let Some(src_binding) = cfg
        .rules_override
        .subscription_rule_bindings
        .remove(src)
    else {
        return false;
    };
    let dst_binding = cfg
        .rules_override
        .subscription_rule_bindings
        .entry(dst.to_string())
        .or_default();
    for r in src_binding.prepend_rules {
        if !dst_binding.prepend_rules.contains(&r) {
            dst_binding.prepend_rules.push(r);
        }
    }
    for r in src_binding.append_rules {
        if !dst_binding.append_rules.contains(&r) {
            dst_binding.append_rules.push(r);
        }
    }
    true
}

/// Merge migrated prepend/append rules into `AppConfig.rules_override` without duplicating
/// or overwriting existing user-defined rules. Returns `(added_prepend, added_append)`.
pub fn apply_migration_rules_to_config(
    cfg: &mut AppConfig,
    preview: &MigrationPreview,
) -> (usize, usize) {
    let outcome = apply_migration_rules_for_subscription(
        cfg,
        "",
        &preview.prepend_rules,
        &preview.append_rules,
        &[],
        &preview.nodes,
        MigrationDanglingRulePolicy::Drop,
    );
    (outcome.added_prepend, outcome.added_append)
}

// ============================================================================
// Internal plaintext parsers for Clash YAML, v2rayN/Xray JSON, and URI lists
// ============================================================================

fn parse_migration_text(
    source_kind: MigrationSourceKind,
    raw_text: &str,
) -> CatResult<MigrationPreview> {
    let text = raw_text.strip_prefix('\u{FEFF}').unwrap_or(raw_text).trim();
    if text.is_empty() {
        return Err(CatError::Validation(
            "migration source content is empty".to_string(),
        ));
    }

    let preview_sub_id = format!("preview_{}", source_kind.as_str());

    // 1. JSON configuration (v2rayN / Xray / sing-box plaintext JSON)
    if text.starts_with('{') {
        if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(text) {
            if json_val.get("outbounds").and_then(serde_json::Value::as_array).is_some() {
                return parse_v2ray_json_preview(source_kind, &preview_sub_id, &json_val);
            }
        }
    }

    // 2. Clash / Mihomo YAML (including Clash Verge / FlClash profiles & merge rules)
    if looks_like_clash_yaml(text) {
        return parse_clash_yaml_preview(source_kind, &preview_sub_id, text);
    }

    // 3. Fallback to generic subscription payload parser (Base64 / plain URI list / YAML)
    let parsed = parse_subscription_payload(&preview_sub_id, text.as_bytes(), None)?;
    Ok(MigrationPreview {
        source_kind,
        source_path: None,
        display_name: None,
        remote_url: None,
        nodes: parsed.nodes,
        prepend_rules: Vec::new(),
        append_rules: Vec::new(),
        warnings: parsed.warnings,
    })
}

fn parse_clash_yaml_preview(
    source_kind: MigrationSourceKind,
    preview_sub_id: &str,
    text: &str,
) -> CatResult<MigrationPreview> {
    let yaml_val = parse_clash_yaml_value(text)?;
    let Some(root_map) = yaml_val.as_mapping() else {
        return Err(CatError::Validation(
            "expected YAML mapping in migration config".to_string(),
        ));
    };

    let mut warnings = Vec::new();
    let has_proxies = root_map.contains_key(serde_yaml_ng::Value::String("proxies".into()))
        || root_map.contains_key(serde_yaml_ng::Value::String("Proxy".into()));

    let nodes = if has_proxies {
        let (extracted, mut w) = extract_nodes_from_clash_yaml(preview_sub_id, &yaml_val)?;
        warnings.append(&mut w);
        extracted
    } else {
        Vec::new()
    };

    let mut prepend_rules = extract_yaml_string_list(root_map, "prepend-rules");
    let mut append_rules = extract_yaml_string_list(root_map, "append-rules");

    let general_rules = extract_yaml_string_list(root_map, "rules");
    let mut skipped_match_count = 0usize;

    for rule in general_rules {
        let trimmed = rule.trim();
        if trimmed.is_empty() {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("MATCH,") || upper == "MATCH" {
            skipped_match_count += 1;
            continue;
        }
        if is_high_priority_rule(&upper) {
            prepend_rules.push(trimmed.to_string());
        } else {
            append_rules.push(trimmed.to_string());
        }
    }

    if skipped_match_count > 0 {
        warnings.push(format!(
            "skipped {skipped_match_count} legacy MATCH catch-all rule(s) to preserve CatCloud default routing"
        ));
    }

    if nodes.is_empty() && prepend_rules.is_empty() && append_rules.is_empty() {
        return Err(CatError::Validation(
            "YAML file contains neither valid proxy nodes nor importable rules".to_string(),
        ));
    }

    Ok(MigrationPreview {
        source_kind,
        source_path: None,
        display_name: None,
        remote_url: None,
        nodes,
        prepend_rules,
        append_rules,
        warnings,
    })
}

fn parse_v2ray_json_preview(
    source_kind: MigrationSourceKind,
    preview_sub_id: &str,
    root: &serde_json::Value,
) -> CatResult<MigrationPreview> {
    let outbounds = root
        .get("outbounds")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| CatError::Validation("v2rayN JSON missing `outbounds` array".to_string()))?;

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    let mut used_ids = HashSet::new();
    let mut skipped_builtins = 0usize;

    for (idx, outbound) in outbounds.iter().enumerate() {
        let Some(obj) = outbound.as_object() else {
            continue;
        };

        let raw_proto = obj
            .get("protocol")
            .or_else(|| obj.get("type"))
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        if matches!(
            raw_proto.as_str(),
            "" | "freedom"
                | "blackhole"
                | "dns"
                | "direct"
                | "block"
                | "selector"
                | "urltest"
                | "loopback"
        ) {
            skipped_builtins += 1;
            continue;
        }

        let tag = obj
            .get("tag")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        match convert_v2ray_outbound(preview_sub_id, &raw_proto, tag, obj, &mut used_ids) {
            Ok(node) => nodes.push(node),
            Err(reason) => warnings.push(format!("skipped outbounds[{idx}] ({raw_proto}): {reason}")),
        }
    }

    if skipped_builtins > 0 {
        warnings.push(format!(
            "ignored {skipped_builtins} built-in non-proxy outbound(s) (freedom/blackhole/dns/direct)"
        ));
    }

    let (prepend_rules, append_rules, mut routing_warnings) = extract_v2ray_routing_rules(root);
    warnings.append(&mut routing_warnings);

    if nodes.is_empty() && prepend_rules.is_empty() && append_rules.is_empty() {
        return Err(CatError::Validation(
            "v2rayN JSON parsed 0 valid proxy nodes and 0 importable rules".to_string(),
        ));
    }

    Ok(MigrationPreview {
        source_kind,
        source_path: None,
        display_name: None,
        remote_url: None,
        nodes,
        prepend_rules,
        append_rules,
        warnings,
    })
}

fn convert_v2ray_outbound(
    sub_id: &str,
    raw_proto: &str,
    tag: Option<String>,
    obj: &serde_json::Map<String, serde_json::Value>,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let protocol = normalize_protocol(raw_proto);

    // Flat sing-box style outbound (`server` + `server_port`)
    if let (Some(server), Some(port)) = (
        obj.get("server")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        obj.get("server_port").and_then(json_to_u16).filter(|&p| p > 0),
    ) {
        let name = tag.unwrap_or_else(|| format!("{protocol}-{server}:{port}"));
        let mut cfg = obj.clone();
        cfg.insert("name".into(), serde_json::json!(name));
        cfg.insert("type".into(), serde_json::json!(protocol));
        cfg.insert("server".into(), serde_json::json!(server));
        cfg.insert("port".into(), serde_json::json!(port));
        if let Some(tls_obj) = obj.get("tls").and_then(serde_json::Value::as_object) {
            if let Some(enabled) = tls_obj.get("enabled").and_then(serde_json::Value::as_bool) {
                cfg.insert("tls".into(), serde_json::json!(enabled));
            }
            if let Some(sni) = tls_obj.get("server_name").and_then(serde_json::Value::as_str) {
                cfg.insert("servername".into(), serde_json::json!(sni));
            }
        }
        return Ok(build_proxy_node(
            sub_id,
            name,
            protocol,
            server.to_string(),
            port,
            serde_json::Value::Object(cfg),
            used_ids,
        ));
    }

    let settings = obj
        .get("settings")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "missing `settings` object".to_string())?;
    let stream = obj
        .get("streamSettings")
        .and_then(serde_json::Value::as_object);

    let (server, port, mut cfg) = match protocol.as_str() {
        "vless" | "vmess" => {
            let vnext = settings
                .get("vnext")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_object)
                .ok_or_else(|| "missing `settings.vnext[0]`".to_string())?;
            let server = vnext
                .get("address")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing `vnext[0].address`".to_string())?
                .to_string();
            let port = vnext
                .get("port")
                .and_then(json_to_u16)
                .filter(|&p| p > 0)
                .ok_or_else(|| "missing valid `vnext[0].port`".to_string())?;
            let user = vnext
                .get("users")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_object)
                .ok_or_else(|| "missing `vnext[0].users[0]`".to_string())?;
            let uuid = user
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing user `id`".to_string())?;

            let mut map = serde_json::Map::new();
            map.insert("uuid".into(), serde_json::json!(uuid));
            if protocol == "vmess" {
                let aid = user
                    .get("alterId")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let cipher = user
                    .get("security")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("auto");
                map.insert("alterId".into(), serde_json::json!(aid));
                map.insert("cipher".into(), serde_json::json!(cipher));
            } else if let Some(flow) = user
                .get("flow")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                map.insert("flow".into(), serde_json::json!(flow));
            }
            (server, port, map)
        }
        "trojan" | "ss" => {
            let srv = settings
                .get("servers")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_object)
                .ok_or_else(|| "missing `settings.servers[0]`".to_string())?;
            let server = srv
                .get("address")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing `servers[0].address`".to_string())?
                .to_string();
            let port = srv
                .get("port")
                .and_then(json_to_u16)
                .filter(|&p| p > 0)
                .ok_or_else(|| "missing valid `servers[0].port`".to_string())?;
            let password = srv
                .get("password")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let mut map = serde_json::Map::new();
            map.insert("password".into(), serde_json::json!(password));
            if protocol == "ss" {
                let cipher = srv
                    .get("method")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("aes-256-gcm");
                map.insert("cipher".into(), serde_json::json!(cipher));
            }
            (server, port, map)
        }
        other => {
            return Err(format!("unsupported v2rayN outbound protocol `{other}`"));
        }
    };

    let name = tag.unwrap_or_else(|| format!("{protocol}-{server}:{port}"));
    cfg.insert("name".into(), serde_json::json!(name));
    cfg.insert("type".into(), serde_json::json!(protocol));
    cfg.insert("server".into(), serde_json::json!(server));
    cfg.insert("port".into(), serde_json::json!(port));
    cfg.insert("udp".into(), serde_json::json!(true));

    if let Some(ss) = stream {
        apply_v2ray_stream_settings(&mut cfg, ss);
    }

    Ok(build_proxy_node(
        sub_id,
        name,
        protocol,
        server,
        port,
        serde_json::Value::Object(cfg),
        used_ids,
    ))
}

fn apply_v2ray_stream_settings(
    cfg: &mut serde_json::Map<String, serde_json::Value>,
    stream: &serde_json::Map<String, serde_json::Value>,
) {
    if let Some(net) = stream
        .get("network")
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
    {
        if !net.is_empty() && net != "tcp" {
            cfg.insert("network".into(), serde_json::json!(net));
        }
        if net == "ws" {
            if let Some(ws) = stream
                .get("wsSettings")
                .and_then(serde_json::Value::as_object)
            {
                let mut ws_opts = serde_json::Map::new();
                if let Some(path) = ws.get("path").and_then(serde_json::Value::as_str) {
                    ws_opts.insert("path".into(), serde_json::json!(path));
                }
                if let Some(headers) = ws.get("headers") {
                    ws_opts.insert("headers".into(), headers.clone());
                }
                if !ws_opts.is_empty() {
                    cfg.insert("ws-opts".into(), serde_json::Value::Object(ws_opts));
                }
            }
        } else if net == "grpc" {
            if let Some(svc) = stream
                .get("grpcSettings")
                .and_then(|g| g.get("serviceName"))
                .and_then(serde_json::Value::as_str)
            {
                cfg.insert(
                    "grpc-opts".into(),
                    serde_json::json!({ "grpc-service-name": svc }),
                );
            }
        }
    }

    let security = stream
        .get("security")
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    match security.as_str() {
        "tls" => {
            cfg.insert("tls".into(), serde_json::json!(true));
            if let Some(tls_s) = stream
                .get("tlsSettings")
                .and_then(serde_json::Value::as_object)
            {
                if let Some(sni) = tls_s
                    .get("serverName")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    cfg.insert("servername".into(), serde_json::json!(sni));
                }
                if let Some(allow) = tls_s
                    .get("allowInsecure")
                    .and_then(serde_json::Value::as_bool)
                {
                    cfg.insert("skip-cert-verify".into(), serde_json::json!(allow));
                }
                if let Some(fp) = tls_s
                    .get("fingerprint")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    cfg.insert("client-fingerprint".into(), serde_json::json!(fp));
                }
            }
        }
        "reality" => {
            cfg.insert("tls".into(), serde_json::json!(true));
            if let Some(rs) = stream
                .get("realitySettings")
                .and_then(serde_json::Value::as_object)
            {
                if let Some(sni) = rs
                    .get("serverName")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    cfg.insert("servername".into(), serde_json::json!(sni));
                }
                if let Some(fp) = rs
                    .get("fingerprint")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    cfg.insert("client-fingerprint".into(), serde_json::json!(fp));
                }
                let mut reality_opts = serde_json::Map::new();
                if let Some(pbk) = rs.get("publicKey").and_then(serde_json::Value::as_str) {
                    reality_opts.insert("public-key".into(), serde_json::json!(pbk));
                }
                if let Some(sid) = rs.get("shortId").and_then(serde_json::Value::as_str) {
                    reality_opts.insert("short-id".into(), serde_json::json!(sid));
                }
                if !reality_opts.is_empty() {
                    cfg.insert("reality-opts".into(), serde_json::Value::Object(reality_opts));
                }
            }
        }
        _ => {}
    }
}

fn extract_v2ray_routing_rules(
    root: &serde_json::Value,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut prepend = Vec::new();
    let mut append = Vec::new();
    let mut warnings = Vec::new();

    let Some(rules) = root
        .get("routing")
        .and_then(|r| r.get("rules"))
        .and_then(serde_json::Value::as_array)
    else {
        return (prepend, append, warnings);
    };

    for rule in rules {
        let Some(obj) = rule.as_object() else {
            continue;
        };
        let target_raw = obj
            .get("outboundTag")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("PROXY");
        let target = match target_raw.to_ascii_lowercase().as_str() {
            "direct" | "freedom" => "DIRECT",
            "block" | "blackhole" | "reject" => "REJECT",
            _ => "PROXY",
        };
        let dest = if matches!(target, "DIRECT" | "REJECT") {
            &mut prepend
        } else {
            &mut append
        };

        let mut mapped_any = false;
        if let Some(domains) = obj.get("domain").and_then(serde_json::Value::as_array) {
            for d in domains.iter().filter_map(serde_json::Value::as_str) {
                if let Some(rest) = d.strip_prefix("domain:") {
                    dest.push(format!("DOMAIN-SUFFIX,{rest},{target}"));
                    mapped_any = true;
                } else if let Some(rest) = d.strip_prefix("full:") {
                    dest.push(format!("DOMAIN,{rest},{target}"));
                    mapped_any = true;
                } else if let Some(rest) = d.strip_prefix("geosite:") {
                    dest.push(format!("GEOSITE,{rest},{target}"));
                    mapped_any = true;
                } else if !d.starts_with("regexp:") && !d.trim().is_empty() {
                    dest.push(format!("DOMAIN-KEYWORD,{},{target}", d.trim()));
                    mapped_any = true;
                }
            }
        }
        if let Some(ips) = obj.get("ip").and_then(serde_json::Value::as_array) {
            for ip in ips.iter().filter_map(serde_json::Value::as_str) {
                if let Some(rest) = ip.strip_prefix("geoip:") {
                    dest.push(format!("GEOIP,{rest},{target}"));
                    mapped_any = true;
                } else if ip.contains('/') {
                    dest.push(format!("IP-CIDR,{ip},{target},no-resolve"));
                    mapped_any = true;
                }
            }
        }
        if !mapped_any {
            warnings.push(format!(
                "skipped non-mappable v2rayN routing rule targeting `{target_raw}`"
            ));
        }
    }

    (prepend, append, warnings)
}

fn extract_yaml_string_list(map: &serde_yaml_ng::Mapping, key: &str) -> Vec<String> {
    let Some(seq) = map
        .get(serde_yaml_ng::Value::String(key.to_string()))
        .and_then(serde_yaml_ng::Value::as_sequence)
    else {
        return Vec::new();
    };
    seq.iter()
        .filter_map(serde_yaml_ng::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn is_high_priority_rule(rule_upper: &str) -> bool {
    rule_upper.starts_with("PROCESS-NAME,")
        || rule_upper.starts_with("PROCESS-PATH,")
        || rule_upper.ends_with(",DIRECT")
        || rule_upper.ends_with(",DIRECT,NO-RESOLVE")
        || rule_upper.ends_with(",REJECT")
        || rule_upper.ends_with(",REJECT,NO-RESOLVE")
}

fn is_supported_config_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .is_some_and(|ext| matches!(ext.as_str(), "yaml" | "yml" | "json" | "txt"))
}

fn sort_files_by_size_desc(files: &mut [(PathBuf, u64)]) {
    files.sort_by(|(pa, sa), (pb, sb)| {
        sb.cmp(sa).then_with(|| {
            let na = pa.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let nb = pb.file_name().and_then(|n| n.to_str()).unwrap_or("");
            na.cmp(nb).then_with(|| pa.cmp(pb))
        })
    });
}

fn is_ignored_scan_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            IGNORED_SCAN_DIRS
                .iter()
                .any(|ignored| name.eq_ignore_ascii_case(ignored))
        })
}

fn normalize_dedup_path(path: &Path) -> PathBuf {
    let canonical = crate::paths::normalize_os_path(
        &std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
    );
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(canonical.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(target_os = "windows"))]
    {
        canonical
    }
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> CatResult<Vec<u8>> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CatError::NotFound(format!("migration source file not found: {}", path.display()))
        } else {
            CatError::Io(e)
        }
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CatError::NotFound(format!(
            "migration source file not found: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(CatError::Validation(format!(
            "migration file `{}` ({} bytes) exceeds maximum allowed {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        )));
    }

    let mut raw = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut raw)?;
    if raw.len() as u64 > max_bytes {
        return Err(CatError::Validation(format!(
            "migration file `{}` exceeded maximum allowed {} bytes during read",
            path.display(),
            max_bytes
        )));
    }
    Ok(raw)
}

fn collect_custom_scan_files(
    dir: &Path,
    depth: usize,
    visited_entries: &mut usize,
    seen_dirs: &mut HashSet<PathBuf>,
    seen_files: &mut HashSet<PathBuf>,
    out: &mut Vec<(PathBuf, u64)>,
) {
    if *visited_entries >= MAX_CUSTOM_SCAN_ENTRIES {
        return;
    }
    if !seen_dirs.insert(normalize_dedup_path(dir)) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        if *visited_entries >= MAX_CUSTOM_SCAN_ENTRIES {
            break;
        }
        *visited_entries += 1;

        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let p = entry.path();
        if ft.is_dir() {
            if depth < MAX_CUSTOM_SCAN_DEPTH && !is_ignored_scan_dir(&p) {
                collect_custom_scan_files(
                    &p,
                    depth + 1,
                    visited_entries,
                    seen_dirs,
                    seen_files,
                    out,
                );
            }
            continue;
        }
        if (ft.is_file() || (ft.is_symlink() && p.is_file())) && is_supported_config_extension(&p) {
            let Ok(meta) = std::fs::metadata(&p) else {
                continue;
            };
            let len = meta.len();
            if len == 0 || len > MAX_SUBSCRIPTION_BYTES as u64 {
                continue;
            }
            if seen_files.insert(normalize_dedup_path(&p)) {
                out.push((p, len));
            }
        }
    }
}

fn is_profiles_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("profiles"))
}

fn normalize_filename_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed.rsplit(['/', '\\']).next()?.trim();
    if base.is_empty() {
        return None;
    }
    Some(base.to_ascii_lowercase())
}

fn yaml_scalar_to_trimmed_string(v: &serde_yaml_ng::Value) -> Option<String> {
    match v {
        serde_yaml_ng::Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        serde_yaml_ng::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else if let Some(i) = n.as_i64() {
                Some(i.to_string())
            } else {
                n.as_f64().filter(|f| f.is_finite()).map(|f| f.to_string())
            }
        }
        serde_yaml_ng::Value::Tagged(tagged) => yaml_scalar_to_trimmed_string(&tagged.value),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
struct ProfileYamlMeta {
    display_name: Option<String>,
    remote_url: Option<String>,
}

fn is_public_routable_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b); // RFC 6598 CGNAT (/10)
    let is_ietf_protocol = a == 192 && b == 0 && c == 0; // RFC 6890 IETF protocol assignments (/24)
    let is_benchmark = a == 198 && (b == 18 || b == 19); // RFC 2544 benchmarking (/15)
    let is_doc = (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113);
    let is_reserved = a >= 240 || a == 0;
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_cgnat
        || is_ietf_protocol
        || is_benchmark
        || is_doc
        || is_reserved)
}

/// Validate a remote subscription URL extracted from third-party client metadata
/// (`profiles.yaml`). Only accepts well-formed `http://` or `https://` URLs with a non-empty
/// public host and zero embedded userinfo (rejecting `file://`, `user:pass@`, `localhost`,
/// loopback, CGNAT, IPv4-mapped IPv6, and private/link-local/reserved IPs).
pub fn validate_migrated_remote_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host()?;
    match host {
        url::Host::Domain(domain) => {
            let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if d.is_empty()
                || !d.contains('.')
                || d == "localhost"
                || [
                    ".localhost",
                    ".local",
                    ".localdomain",
                    ".home.arpa",
                    ".lan",
                    ".internal",
                    ".intranet",
                    ".corp",
                    ".home",
                ]
                .iter()
                .any(|suffix| d.ends_with(suffix))
            {
                return None;
            }
        }
        url::Host::Ipv4(ip) => {
            if !is_public_routable_ipv4(ip) {
                return None;
            }
        }
        url::Host::Ipv6(ip) => {
            if let Some(mapped_v4) = ip.to_ipv4_mapped() {
                if !is_public_routable_ipv4(mapped_v4) {
                    return None;
                }
            } else {
                if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                    return None;
                }
                let segs = ip.segments();
                let seg0 = segs[0];
                // Reject IPv4-compatible (::/96) and NAT64 (64:ff9b::/96, 64:ff9b:1::/48) wrapping non-public IPv4
                if segs[..6] == [0, 0, 0, 0, 0, 0]
                    || (seg0 == 0x0064 && segs[1] == 0xff9b && (segs[2] == 0 || segs[2] == 1))
                {
                    let embedded = std::net::Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        segs[6] as u8,
                        (segs[7] >> 8) as u8,
                        segs[7] as u8,
                    );
                    if !is_public_routable_ipv4(embedded) {
                        return None;
                    }
                }
                // Reject 6to4 (2002::/16) wrapping non-public IPv4
                if seg0 == 0x2002 {
                    let embedded = std::net::Ipv4Addr::new(
                        (segs[1] >> 8) as u8,
                        segs[1] as u8,
                        (segs[2] >> 8) as u8,
                        segs[2] as u8,
                    );
                    if !is_public_routable_ipv4(embedded) {
                        return None;
                    }
                }
                let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
                let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
                let is_site_local = (seg0 & 0xffc0) == 0xfec0; // fec0::/10
                let is_doc = seg0 == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32
                let is_global_unicast = (seg0 & 0xe000) == 0x2000; // 2000::/3
                if is_ula || is_link_local || is_site_local || is_doc || !is_global_unicast {
                    return None;
                }
            }
        }
    }
    Some(trimmed.to_string())
}

fn load_profiles_yaml_meta_map(profiles_yaml_path: &Path) -> HashMap<String, ProfileYamlMeta> {
    use std::io::Read as _;

    let mut map = HashMap::new();
    let Ok(file) = std::fs::File::open(profiles_yaml_path) else {
        return map;
    };
    let Ok(meta) = file.metadata() else {
        return map;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_PROFILES_YAML_BYTES {
        return map;
    }
    let mut raw = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    let mut limited = file.take(MAX_PROFILES_YAML_BYTES.saturating_add(1));
    if limited.read_to_end(&mut raw).is_err() || raw.len() as u64 > MAX_PROFILES_YAML_BYTES {
        return map;
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return map;
    };
    let clean = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let Ok(mut val) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(clean) else {
        return map;
    };
    let _ = val.apply_merge();

    let Some(items) = val
        .as_mapping()
        .and_then(|root| root.get("items"))
        .and_then(serde_yaml_ng::Value::as_sequence)
    else {
        return map;
    };

    let mut ambiguous_keys: HashSet<String> = HashSet::new();
    for item in items {
        let Some(item_map) = item.as_mapping() else {
            continue;
        };
        let display_name = item_map
            .get("name")
            .and_then(yaml_scalar_to_trimmed_string);
        let item_type = item_map
            .get("type")
            .and_then(yaml_scalar_to_trimmed_string)
            .map(|t| t.to_ascii_lowercase());
        let remote_url = if item_type.as_deref().is_none_or(|t| t == "remote") {
            item_map
                .get("url")
                .and_then(yaml_scalar_to_trimmed_string)
                .and_then(|u| validate_migrated_remote_url(&u))
        } else {
            None
        };
        if display_name.is_none() && remote_url.is_none() {
            continue;
        }
        let file_ref = item_map
            .get("file")
            .and_then(yaml_scalar_to_trimmed_string)
            .or_else(|| {
                item_map
                    .get("id")
                    .and_then(yaml_scalar_to_trimmed_string)
                    .map(|id| {
                        let lower = id.to_ascii_lowercase();
                        if lower.ends_with(".yaml")
                            || lower.ends_with(".yml")
                            || lower.ends_with(".json")
                            || lower.ends_with(".txt")
                        {
                            id
                        } else {
                            format!("{id}.yaml")
                        }
                    })
            });
        let Some(file_str) = file_ref else {
            continue;
        };
        if let Some(norm_file) = normalize_filename_key(&file_str) {
            if ambiguous_keys.contains(&norm_file) {
                continue;
            }
            if let Some(prev) = map.get(&norm_file) {
                if prev.remote_url != remote_url || prev.display_name != display_name {
                    map.remove(&norm_file);
                    ambiguous_keys.insert(norm_file);
                }
                continue;
            }
            map.insert(
                norm_file,
                ProfileYamlMeta {
                    display_name,
                    remote_url,
                },
            );
        }
    }
    map
}

fn lookup_profile_meta(
    map: &HashMap<String, ProfileYamlMeta>,
    file_path: &Path,
) -> Option<ProfileYamlMeta> {
    let key = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(normalize_filename_key)?;
    map.get(&key).cloned()
}

fn resolve_profile_meta_for_file(
    file_path: &Path,
    cache: &mut HashMap<PathBuf, HashMap<String, ProfileYamlMeta>>,
) -> Option<ProfileYamlMeta> {
    const PROFILE_INDEX_FILENAMES: &[&str] = &["profiles.yaml", "profile.yaml"];

    let parent = file_path.parent()?;
    let mut candidates = Vec::with_capacity(4);
    if is_profiles_dir(parent) {
        if let Some(grandparent) = parent.parent() {
            for index_name in PROFILE_INDEX_FILENAMES {
                candidates.push(grandparent.join(index_name));
            }
        }
    }
    for index_name in PROFILE_INDEX_FILENAMES {
        candidates.push(parent.join(index_name));
    }

    for cand in candidates {
        let map = cache
            .entry(cand.clone())
            .or_insert_with(|| load_profiles_yaml_meta_map(&cand));
        if let Some(meta) = lookup_profile_meta(map, file_path) {
            return Some(meta);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_large_clash_subscription(sub_idx: usize) -> String {
        let mut yaml = String::from("proxies:\n");
        for n in 0..16 {
            yaml.push_str(&format!(
                "  - name: \"JP Tokyo Sub{sub_idx:02} Node{n:02} 1x\"\n    type: trojan\n    server: 203.0.113.{}\n    port: {}\n    password: \"placeholder-secret-token-{sub_idx:02}-{n:02}\"\n    sni: edge-{sub_idx:02}-{n:02}.example.invalid\n    udp: true\n",
                (sub_idx * 16 + n) % 240 + 1,
                443 + (n % 5)
            ));
        }
        yaml
    }

    fn build_single_node_yaml(label: &str, octet: u8) -> String {
        format!(
            "proxies:\n  - name: \"{label}\"\n    type: trojan\n    server: 198.51.100.{octet}\n    port: 443\n    password: \"placeholder-pass\"\n"
        )
    }

    #[test]
    fn clash_verge_52_files_descending_size_and_profiles_yaml_display_names() {
        let root = std::env::temp_dir().join(format!(
            "catcloud-migrator-52files-{}",
            uuid::Uuid::new_v4()
        ));
        let profiles_dir = root.join("profiles");
        std::fs::create_dir_all(&profiles_dir).expect("create profiles dir");

        // 42 small ~80-byte empty templates with alphabetically earlier filenames.
        let empty_template =
            "# Clash Verge empty merge template placeholder\nproxies: []\nrules: []\n# pad_80b!\n";
        assert_eq!(empty_template.len(), 80);
        for i in 0..42 {
            let path = profiles_dir.join(format!("a_{i:02}_empty.yaml"));
            std::fs::write(path, empty_template).expect("write empty template");
        }

        // 10 realistic >2KB subscriptions with alphabetically later filenames.
        let mut profiles_index = String::from("current: z_sub_00\nitems:\n");
        for i in 0..10 {
            let filename = format!("z_sub_{i:02}.yaml");
            let content = build_large_clash_subscription(i);
            assert!(
                content.len() >= 2048,
                "expected >= 2KB subscription fixture, got {} bytes",
                content.len()
            );
            std::fs::write(profiles_dir.join(&filename), content).expect("write real subscription");
            let file_ref = if i == 9 {
                format!("profiles/{filename}")
            } else {
                filename
            };
            profiles_index.push_str(&format!(
                "  - uid: sub_{i:02}\n    type: remote\n    name: \"真实订阅 {i:02}\"\n    file: {file_ref}\n"
            ));
        }
        std::fs::write(root.join("profiles.yaml"), profiles_index).expect("write profiles.yaml");

        let scanned = scan_path_readonly(MigrationSourceKind::ClashVerge, &profiles_dir);
        assert_eq!(
            scanned.len(),
            10,
            "all 10 real subscriptions must be discovered without truncation"
        );
        let names: HashSet<String> = scanned
            .iter()
            .filter_map(|p| p.display_name.clone())
            .collect();
        for i in 0..10 {
            let expected = format!("真实订阅 {i:02}");
            assert!(
                names.contains(&expected),
                "missing display_name `{expected}` in {names:?}"
            );
        }

        // Even when total files exceed MAX_SCAN_FILES_PER_DIR (64), descending-size ordering
        // still keeps all 10 large subscriptions ahead of 67 small empty templates.
        for i in 42..67 {
            let path = profiles_dir.join(format!("a_{i:02}_empty.yaml"));
            std::fs::write(path, empty_template).expect("write extra empty template");
        }
        let scanned_over_cap = scan_path_readonly(MigrationSourceKind::ClashVerge, &profiles_dir);
        assert_eq!(scanned_over_cap.len(), 10);
        for i in 0..10 {
            let expected = format!("真实订阅 {i:02}");
            assert!(
                scanned_over_cap
                    .iter()
                    .any(|p| p.display_name.as_deref() == Some(expected.as_str()))
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_custom_path_readonly_recurses_two_levels_skips_ignored_dirs_and_maps_names() {
        let root = std::env::temp_dir().join(format!(
            "catcloud-migrator-custom-{}",
            uuid::Uuid::new_v4()
        ));
        let level1_dir = root.join("client_a");
        let level2_profiles = level1_dir.join("profiles");
        let level3_dir = level1_dir.join("nested").join("too_deep");
        std::fs::create_dir_all(&level2_profiles).expect("mkdir level2");
        std::fs::create_dir_all(&level3_dir).expect("mkdir level3");

        let level0_file = root.join("top_level.yaml");
        let level1_file = level1_dir.join("mid_level.yaml");
        let level2_file = level2_profiles.join("R406R4CRgJ3h.yaml");
        let level3_file = level3_dir.join("depth3_ignored.yaml");

        std::fs::write(&level0_file, build_single_node_yaml("HK Depth0 1x", 10)).unwrap();
        std::fs::write(&level1_file, build_single_node_yaml("SG Depth1 1x", 11)).unwrap();
        std::fs::write(&level2_file, build_single_node_yaml("JP Depth2 1x", 12)).unwrap();
        std::fs::write(&level3_file, build_single_node_yaml("US Depth3 1x", 13)).unwrap();
        std::fs::write(
            level1_dir.join("profiles.yaml"),
            "items:\n  - name: \"二层目录真实名称\"\n    file: R406R4CRgJ3h.yaml\n",
        )
        .unwrap();

        for (idx, ignored) in [
            "cache",
            "logs",
            "EBWebView",
            "WebView2",
            "node_modules",
            ".git",
        ]
        .iter()
        .enumerate()
        {
            let dir = root.join(ignored);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("should_skip.yaml"),
                build_single_node_yaml("Ignored Node", 50 + idx as u8),
            )
            .unwrap();
        }

        let scanned = scan_custom_path_readonly(&root);
        let found_names: HashSet<String> = scanned
            .iter()
            .filter_map(|p| {
                p.source_path
                    .as_ref()
                    .and_then(|sp| sp.file_name())
                    .and_then(|n| n.to_str())
                    .map(ToOwned::to_owned)
            })
            .collect();

        assert_eq!(scanned.len(), 3, "expected exactly depth 0/1/2 valid files");
        assert!(found_names.contains("top_level.yaml"));
        assert!(found_names.contains("mid_level.yaml"));
        assert!(found_names.contains("R406R4CRgJ3h.yaml"));
        assert!(!found_names.contains("depth3_ignored.yaml"));
        assert!(!found_names.contains("should_skip.yaml"));

        let mapped_preview = scanned
            .iter()
            .find(|p| {
                p.source_path
                    .as_ref()
                    .and_then(|sp| sp.file_name())
                    .and_then(|n| n.to_str())
                    == Some("R406R4CRgJ3h.yaml")
            })
            .expect("level2 profile present");
        assert_eq!(
            mapped_preview.display_name.as_deref(),
            Some("二层目录真实名称")
        );

        // Single-file custom scan also resolves parent `profiles.yaml` display_name.
        let single = scan_custom_path_readonly(&level2_file);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].display_name.as_deref(), Some("二层目录真实名称"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn migrator_filters_empty_and_oversized_files_and_caps_custom_scan_entries() {
        let root = std::env::temp_dir().join(format!(
            "catcloud-migrator-bounds-{}",
            uuid::Uuid::new_v4()
        ));
        let profiles_dir = root.join("profiles");
        std::fs::create_dir_all(&profiles_dir).unwrap();

        // Create 64 oversized (>16 MiB) files and 8 empty files; none should consume scan slots.
        for i in 0..MAX_SCAN_FILES_PER_DIR {
            let huge = profiles_dir.join(format!("huge_{i:02}.yaml"));
            let f = std::fs::File::create(&huge).unwrap();
            f.set_len(MAX_SUBSCRIPTION_BYTES as u64 + 1).unwrap();
        }
        for i in 0..8 {
            std::fs::write(profiles_dir.join(format!("empty_{i:02}.yaml")), b"").unwrap();
        }
        let valid_file = profiles_dir.join("real_small.yaml");
        std::fs::write(&valid_file, build_single_node_yaml("TW Valid 1x", 22)).unwrap();

        // Both scan_path_readonly and scan_custom_path_readonly must still discover `real_small.yaml`.
        let via_known = scan_path_readonly(MigrationSourceKind::ClashVerge, &profiles_dir);
        assert_eq!(via_known.len(), 1);
        assert_eq!(via_known[0].nodes.len(), 1);

        let via_custom = scan_custom_path_readonly(&root);
        assert_eq!(via_custom.len(), 1);
        assert_eq!(via_custom[0].nodes.len(), 1);

        // `preview_from_file` must reject oversized files cleanly via bounded read.
        let huge_err = preview_from_file(&profiles_dir.join("huge_00.yaml"), None)
            .expect_err("oversized file must be rejected");
        assert!(matches!(huge_err, CatError::Validation(_)));

        // Entry-visit cap stops collection cleanly when budget is nearly exhausted.
        let mut out = Vec::new();
        let mut visited = MAX_CUSTOM_SCAN_ENTRIES - 1;
        let mut seen_dirs = HashSet::new();
        let mut seen_files = HashSet::new();
        collect_custom_scan_files(
            &profiles_dir,
            0,
            &mut visited,
            &mut seen_dirs,
            &mut seen_files,
            &mut out,
        );
        assert_eq!(visited, MAX_CUSTOM_SCAN_ENTRIES);
        assert!(out.len() <= 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn load_profiles_yaml_supports_merge_numeric_names_and_singular_profile_yaml_id_fallback() {
        let root = std::env::temp_dir().join(format!(
            "catcloud-migrator-profile-yaml-{}",
            uuid::Uuid::new_v4()
        ));
        let profiles_dir = root.join("profiles");
        std::fs::create_dir_all(&profiles_dir).unwrap();

        let numeric_sub = profiles_dir.join("num_sub.yaml");
        let party_sub = profiles_dir.join("party_193a.yaml");
        let merged_sub = profiles_dir.join("merged_sub.yaml");
        std::fs::write(&numeric_sub, build_single_node_yaml("HK Num 1x", 31)).unwrap();
        std::fs::write(&party_sub, build_single_node_yaml("JP Party 1x", 32)).unwrap();
        std::fs::write(&merged_sub, build_single_node_yaml("SG Merge 1x", 33)).unwrap();

        // Mihomo/Clash Party singular `profile.yaml` using YAML anchor merge, numeric `name`,
        // and `id` without explicit `file` field.
        let profile_yaml = "\
defaults: &base_item
  name: \"锚点继承订阅\"
items:
  - id: party_193a
    name: \"Clash Party 订阅\"
  - file: num_sub.yaml
    name: 202601
  - <<: *base_item
    id: merged_sub
";
        std::fs::write(root.join("profile.yaml"), profile_yaml).unwrap();

        let scanned = scan_path_readonly(MigrationSourceKind::ClashVerge, &profiles_dir);
        assert_eq!(scanned.len(), 3);

        let by_file: HashMap<String, Option<String>> = scanned
            .iter()
            .filter_map(|p| {
                let fname = p
                    .source_path
                    .as_ref()?
                    .file_name()?
                    .to_str()?
                    .to_string();
                Some((fname, p.display_name.clone()))
            })
            .collect();

        assert_eq!(
            by_file.get("party_193a.yaml").and_then(|o| o.as_deref()),
            Some("Clash Party 订阅")
        );
        assert_eq!(
            by_file.get("num_sub.yaml").and_then(|o| o.as_deref()),
            Some("202601")
        );
        assert_eq!(
            by_file.get("merged_sub.yaml").and_then(|o| o.as_deref()),
            Some("锚点继承订阅")
        );

        let id1 = generate_migration_subscription_id();
        let id2 = generate_migration_subscription_id();
        assert!(id1.starts_with("migrated-"));
        assert!(id2.starts_with("migrated-"));
        assert_ne!(id1, id2);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn issue4_dirty_clash_migration_filters_dangling_rules_cascades_delete_and_repairs_legacy() {
        use crate::core_adapter::{
            CompileInput, CoreAllocatedPorts, DanglingRuleRepairAction,
            audit_dangling_global_rules, compile_mihomo_config,
            format_static_validation_summary_zh, repair_dangling_global_rules,
        };
        use crate::models::ProxyMode;

        // Build a dirty third-party Clash YAML replicating Issue #4:
        // 74 DIRECT rules + 165 rules targeting non-existent third-party group "节点列表" + MATCH
        let mut yaml = String::from(
            "proxies:\n  - name: Dirty-HK-01\n    type: ss\n    server: 198.51.100.10\n    port: 443\n    cipher: aes-128-gcm\n    password: demo\nproxy-groups:\n  - name: 节点列表\n    type: select\n    proxies: [Dirty-HK-01]\nrules:\n",
        );
        for i in 0..74 {
            yaml.push_str(&format!("  - DOMAIN-SUFFIX,cn-site-{i}.cn,DIRECT\n"));
        }
        for i in 0..165 {
            yaml.push_str(&format!("  - DOMAIN-SUFFIX,ai-site-{i}.example.com,节点列表\n"));
        }
        yaml.push_str("  - MATCH,节点列表\n");

        let preview = preview_from_text(&yaml).expect("parse dirty clash yaml");
        assert_eq!(preview.nodes.len(), 1);
        assert_eq!(preview.prepend_rules.len() + preview.append_rules.len(), 239);

        let mut storage = Storage::open_in_memory().expect("in-memory db");
        let rep = import_migration_preview(
            &mut storage,
            &preview,
            &MigrationImportOptions::new("sub-dirty-1", "Dirty Old Client"),
        )
        .expect("import dirty preview");
        assert_eq!(rep.imported_node_count, 1);
        let _ = storage.ensure_default_group_if_empty().expect("default group");

        let mut cfg = AppConfig::default();
        cfg.proxy_mode = ProxyMode::Global;
        // User also has 1 hand-authored rule that MUST survive deleting the migrated sub.
        cfg.rules_override
            .global_append_rules
            .push("DOMAIN-SUFFIX,hand-authored.example.org,DIRECT".to_string());

        let groups = storage.list_multi_groups().unwrap();
        let nodes = storage.list_nodes().unwrap();
        let rule_out = apply_migration_rules_for_subscription(
            &mut cfg,
            "sub-dirty-1",
            &preview.prepend_rules,
            &preview.append_rules,
            &groups,
            &nodes,
            MigrationDanglingRulePolicy::Drop,
        );
        assert_eq!(rule_out.dropped_dangling_count, 165);
        assert_eq!(rule_out.added_prepend + rule_out.added_append, 74);
        assert_eq!(rule_out.dropped_targets, vec![("节点列表".to_string(), 165)]);

        // Immediately compiles cleanly with 0 unknown_rule_target!
        let ports = CoreAllocatedPorts {
            bind_host: "127.0.0.1".to_string(),
            mixed_port: 17890,
            controller_port: 19090,
            dns_port: 11053,
            shifted: Vec::new(),
        };
        let empty_filter = HashMap::new();
        let compiled_ok = compile_mihomo_config(&CompileInput {
            config: &cfg,
            nodes: &nodes,
            groups: &groups,
            relays: &[],
            controller_secret: "test-secret",
            allocated_ports: &ports,
            extra_prepend_rules: &[],
            extra_fake_ip_filters: &[],
            group_filtered_members: &empty_filter,
        })
        .expect("compile after sanitized migration");
        assert!(
            compiled_ok.validation.ok,
            "sanitized migration must pass static validation: {:?}",
            compiled_ok.validation.issues
        );

        // Deleting the subscription cascades cleanly and removes all 74 migrated rules
        // while keeping the user's hand-authored rule intact.
        assert!(storage.delete_subscription("sub-dirty-1").unwrap());
        let removed_rules = remove_subscription_migrated_rules(&mut cfg, "sub-dirty-1");
        assert_eq!(removed_rules, 74);
        assert_eq!(
            cfg.rules_override.global_append_rules,
            vec!["DOMAIN-SUFFIX,hand-authored.example.org,DIRECT".to_string()]
        );
        assert!(cfg.rules_override.subscription_rule_bindings.is_empty());

        // Legacy v0.1.1 dirty config self-healing test: simulate 165 pre-existing dangling rules
        let mut legacy_cfg = AppConfig::default();
        legacy_cfg.proxy_mode = ProxyMode::Global;
        for i in 0..165 {
            legacy_cfg
                .rules_override
                .global_append_rules
                .push(format!("DOMAIN-SUFFIX,legacy-{i}.example.com,节点列表"));
        }
        let audit = audit_dangling_global_rules(&legacy_cfg, &groups, &nodes);
        assert_eq!(audit.total_dangling, 165);
        assert_eq!(audit.groups.len(), 1);
        assert_eq!(audit.groups[0].target, "节点列表");
        assert_eq!(audit.groups[0].count, 165);

        let compiled_bad = compile_mihomo_config(&CompileInput {
            config: &legacy_cfg,
            nodes: &nodes,
            groups: &groups,
            relays: &[],
            controller_secret: "test-secret",
            allocated_ports: &ports,
            extra_prepend_rules: &[],
            extra_fake_ip_filters: &[],
            group_filtered_members: &empty_filter,
        })
        .expect("compile legacy dirty config");
        assert!(!compiled_bad.validation.ok);
        let summary_zh =
            format_static_validation_summary_zh(&compiled_bad.validation, Some(&audit.default_fallback_group));
        assert!(
            summary_zh.contains("165 条") && summary_zh.contains("节点列表") && summary_zh.len() < 300,
            "summary must aggregate 165 errors into concise zh-CN message, got: {summary_zh}"
        );

        // Test RewriteToGroup repair mode
        let mut rewrite_cfg = legacy_cfg.clone();
        let rw_rep = repair_dangling_global_rules(
            &mut rewrite_cfg,
            &groups,
            &nodes,
            DanglingRuleRepairAction::RewriteToGroup {
                target_group: audit.default_fallback_group.clone(),
            },
            None,
        );
        assert_eq!(rw_rep.rewritten_count, 165);
        assert_eq!(rw_rep.removed_count, 0);
        assert_eq!(
            audit_dangling_global_rules(&rewrite_cfg, &groups, &nodes).total_dangling,
            0
        );

        // Test Remove repair mode
        let rm_rep = repair_dangling_global_rules(
            &mut legacy_cfg,
            &groups,
            &nodes,
            DanglingRuleRepairAction::Remove,
            None,
        );
        assert_eq!(rm_rep.removed_count, 165);
        assert_eq!(
            audit_dangling_global_rules(&legacy_cfg, &groups, &nodes).total_dangling,
            0
        );
    }

    #[test]
    fn migration_strips_undeclared_rule_sets_and_extracts_safe_remote_url_from_profiles_yaml() {
        let root = std::env::temp_dir().join(format!(
            "catcloud-migrator-v0332-{}",
            uuid::Uuid::new_v4()
        ));
        let profiles_dir = root.join("profiles");
        std::fs::create_dir_all(&profiles_dir).expect("create profiles dir");

        let sub_yaml = concat!(
            "proxies:\n",
            "  - name: \"TW-01\"\n",
            "    type: trojan\n",
            "    server: 198.51.100.11\n",
            "    port: 443\n",
            "    password: \"placeholder-pass\"\n",
            "rules:\n",
            "  - RULE-SET,private,DIRECT\n",
            "  - RULE-SET,ads,REJECT\n",
            "  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,non-cn)),REJECT\n",
            "  - DOMAIN-SUFFIX,safe-keep.example,DIRECT\n",
        );
        std::fs::write(profiles_dir.join("remote_ok.yaml"), sub_yaml).expect("write remote yaml");
        std::fs::write(profiles_dir.join("local_ssrf.yaml"), sub_yaml).expect("write ssrf yaml");

        let profiles_index = concat!(
            "items:\n",
            "  - uid: remote_ok\n",
            "    type: remote\n",
            "    name: MyRemoteSub\n",
            "    file: remote_ok.yaml\n",
            "    url: https://sub.example.invalid/sub/aBcDeF123456/clash_meta?flag=meta\n",
            "  - uid: local_ssrf\n",
            "    type: remote\n",
            "    name: UnsafeLocal\n",
            "    file: local_ssrf.yaml\n",
            "    url: http://127.0.0.1:8080/internal.yaml\n",
        );
        std::fs::write(root.join("profiles.yaml"), profiles_index).expect("write profiles.yaml");

        let previews = scan_path_readonly(MigrationSourceKind::ClashVerge, &profiles_dir);
        let remote_preview = previews
            .iter()
            .find(|p| p.display_name.as_deref() == Some("MyRemoteSub"))
            .expect("must find remote preview");
        assert_eq!(
            remote_preview.remote_url.as_deref(),
            Some("https://sub.example.invalid/sub/aBcDeF123456/clash_meta?flag=meta")
        );

        let ssrf_preview = previews
            .iter()
            .find(|p| p.display_name.as_deref() == Some("UnsafeLocal"))
            .expect("must find ssrf preview");
        assert!(
            ssrf_preview.remote_url.is_none(),
            "loopback URL in profiles.yaml must be rejected, got: {:?}",
            ssrf_preview.remote_url
        );

        // Verify rule sanitization strips all 3 undeclared RULE-SET rules (including nested AND)
        // while keeping `DOMAIN-SUFFIX,safe-keep.example,DIRECT`.
        let mut cfg = AppConfig::default();
        let outcome = apply_migration_rules_for_subscription(
            &mut cfg,
            "sub-mig-1",
            &remote_preview.prepend_rules,
            &remote_preview.append_rules,
            &[],
            &remote_preview.nodes,
            MigrationDanglingRulePolicy::Drop,
        );
        assert_eq!(outcome.dropped_missing_rule_provider_count, 3);
        assert_eq!(outcome.added_prepend + outcome.added_append, 1);
        assert_eq!(
            cfg.rules_override
                .global_prepend_rules
                .iter()
                .chain(cfg.rules_override.global_append_rules.iter())
                .cloned()
                .collect::<Vec<_>>(),
            vec!["DOMAIN-SUFFIX,safe-keep.example,DIRECT".to_string()]
        );

        // Verify `import_migration_preview` upgrades validated remote_url into `SubscriptionKind::Url`.
        let mut storage = Storage::open_in_memory().expect("open memory storage");
        import_migration_preview(
            &mut storage,
            remote_preview,
            &MigrationImportOptions::new("sub-mig-url", "MyRemoteSub"),
        )
        .expect("import remote preview");
        let subs = storage.list_subscriptions().expect("list subs");
        let imported_url_sub = subs.iter().find(|s| s.id == "sub-mig-url").expect("sub exists");
        assert_eq!(imported_url_sub.kind, SubscriptionKind::Url);
        assert_eq!(
            imported_url_sub.url_or_cmd,
            "https://sub.example.invalid/sub/aBcDeF123456/clash_meta?flag=meta"
        );

        import_migration_preview(
            &mut storage,
            ssrf_preview,
            &MigrationImportOptions::new("sub-mig-offline", "UnsafeLocal"),
        )
        .expect("import offline preview");
        let subs2 = storage.list_subscriptions().expect("list subs 2");
        let offline_sub = subs2
            .iter()
            .find(|s| s.id == "sub-mig-offline")
            .expect("offline sub exists");
        assert_eq!(offline_sub.kind, SubscriptionKind::Migrated);
        assert_eq!(offline_sub.url_or_cmd, "local://migrated");

        // P1-4 SSRF hardening vectors: single-label hosts, LAN suffixes, IPv4-compat/NAT64/6to4/site-local IPv6
        for blocked in [
            "http://metadata/computeMetadata/v1/",
            "http://router/config.yaml",
            "http://router.lan/admin/export.yaml",
            "http://nas.home.arpa/sub.yaml",
            "http://box.localdomain/sub.yaml",
            "http://[::127.0.0.1]/sub",
            "http://[64:ff9b::10.0.0.1]/sub",
            "http://[2002:0a00:0001::1]/sub",
            "http://[fec0::1]/sub",
        ] {
            assert!(
                validate_migrated_remote_url(blocked).is_none(),
                "expected SSRF URL to be rejected: {blocked}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
