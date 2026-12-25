use std::collections::HashSet;
use std::sync::Arc;
use catcloud_core::core_adapter::CoreRuntimeStatus;
use catcloud_core::models::AppConfig;
use catcloud_core::models::MultiGroup;
use catcloud_core::models::PreAccelRelay;
use catcloud_core::models::ProxyNode;
use catcloud_core::models::SubscriptionRecord;
use catcloud_core::platform::default_platform;
use catcloud_core::preaccel::global_tunnel::GlobalPreAccelStatus;
use catcloud_core::AppPaths;
use serde::Deserialize;
use serde::Serialize;
use tauri::AppHandle;
use tauri::State;
use crate::app_log;

use crate::commands::diagnostics::report::DIAGNOSTICS_DISK_SCAN_LIMIT;
use crate::commands::diagnostics::report::format_geodata_brief_localized;
use crate::commands::diagnostics::report::merge_diagnostic_key_events;
use crate::commands::diagnostics::report::merge_sanitized_recent_logs;
use crate::commands::diagnostics::report::resolve_effective_doc_lang;
use crate::commands::diagnostics::report::resolve_local_cli_path;
use crate::commands::diagnostics::report::sanitize_log_text;
use crate::commands::geo_backup::collect_geodata_status;
use crate::commands::state::AppState;
use crate::commands::state::percent_encode_query_value;
use crate::commands::state::sanitize_dialog_filename_stem;
use crate::commands::tray_runtime::is_tun_privilege_ready;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentModuleDocDto {
    pub id: String,
    pub module_id: String,
    pub file_name: String,
    pub lang: String,
    pub title: String,
    pub summary: String,
    pub when_to_use_and_signals: Vec<String>,
    pub external_prereqs_and_schema: Vec<String>,
    pub gui_and_cli_verification: Vec<String>,
    pub rollback_and_troubleshooting: Vec<String>,
    pub contract_example: String,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentBootstrapPromptDto {
    pub prompt: String,
    pub cli_path: String,
    pub data_dir: String,
    pub docs_index_path: String,
    pub lang: String,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportAgentDocOutcome {
    pub cancelled: bool,
    pub path: Option<String>,
    pub bytes: usize,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubIssueDraftDto {
    pub issue_url: String,
    pub clipboard_markdown: String,
    pub title: String,
}


fn canonical_agent_doc_filename(module_id: &str) -> &'static str {
    match catcloud_core::agent_docs::resolve_canonical_doc_id(module_id)
        .unwrap_or(module_id)
    {
        catcloud_core::agent_docs::TROUBLESHOOTING_DOC_ID => "00-general-troubleshooting.md",
        catcloud_core::agent_docs::ONBOARDING_DOC_ID => "01-onboarding.md",
        catcloud_core::agent_docs::PREACCEL_DOC_ID => "02-domestic-preaccel.md",
        catcloud_core::agent_docs::MULTIGROUP_DOC_ID => "03-multigroup.md",
        catcloud_core::agent_docs::NODES_PROBES_DOC_ID => "04-nodes-and-probes.md",
        catcloud_core::agent_docs::ROUTING_CONNS_DOC_ID => "05-routing-and-connections.md",
        catcloud_core::agent_docs::NETWORK_LIFECYCLE_DOC_ID => "06-network-and-lifecycle.md",
        catcloud_core::agent_docs::SHARE_BUNDLE_DOC_ID => "07-share-bundle.md",
        _ => "00-general-troubleshooting.md",
    }
}


#[tauri::command]
pub fn list_agent_docs(
    state: State<'_, AppState>,
    lang: Option<String>,
) -> Vec<AgentModuleDocDto> {
    let norm_lang = resolve_effective_doc_lang(&state, lang.as_deref());
    catcloud_core::agent_docs::list_agent_docs_for_lang(norm_lang)
        .into_iter()
        .map(|doc| {
            let file_name = canonical_agent_doc_filename(&doc.module_id).to_string();
            AgentModuleDocDto {
                id: doc.module_id.clone(),
                module_id: doc.module_id,
                file_name,
                lang: norm_lang.to_string(),
                title: doc.title,
                summary: doc.summary,
                when_to_use_and_signals: doc.when_to_use_and_signals,
                external_prereqs_and_schema: doc.external_prereqs_and_schema,
                gui_and_cli_verification: doc.gui_and_cli_verification,
                rollback_and_troubleshooting: doc.rollback_and_troubleshooting,
                contract_example: doc.contract_example,
            }
        })
        .collect()
}


#[tauri::command]
pub fn export_agent_docs(
    state: State<'_, AppState>,
    module_id: String,
    as_json: bool,
    lang: Option<String>,
) -> Result<String, String> {
    let norm_lang = resolve_effective_doc_lang(&state, lang.as_deref());
    catcloud_core::agent_docs::export_agent_docs_with_lang(&module_id, as_json, norm_lang)
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub async fn build_agent_bootstrap_prompt(
    state: State<'_, AppState>,
    lang: Option<String>,
    current_page: Option<String>,
    mode: Option<String>,
) -> Result<AgentBootstrapPromptDto, String> {
    let norm_lang = resolve_effective_doc_lang(&state, lang.as_deref());
    let cli_path = resolve_local_cli_path(&state).to_string_lossy().to_string();
    let data_dir_pb = catcloud_core::paths::normalize_os_path(&state.paths.root_data_dir);
    let data_dir = data_dir_pb.to_string_lossy().to_string();
    let docs_index_pb = data_dir_pb.join("agent_docs").join(norm_lang).join("INDEX.md");

    if !docs_index_pb.is_file() {
        let sync_root = data_dir_pb.clone();
        let _ = tokio::task::spawn_blocking(move || {
            catcloud_core::agent_docs::sync_agent_docs_to_disk(&sync_root)
        })
        .await;
    }

    let docs_index_path = docs_index_pb.to_string_lossy().to_string();
    let page = current_page.as_deref().unwrap_or("overview");
    let prompt_mode = catcloud_core::agent_docs::AgentPromptMode::from_opt_str(mode.as_deref());
    let prompt = catcloud_core::agent_docs::render_agent_bootstrap_prompt_with_mode(
        &cli_path,
        &data_dir,
        &docs_index_path,
        page,
        norm_lang,
        prompt_mode,
    );

    Ok(AgentBootstrapPromptDto {
        prompt,
        cli_path,
        data_dir,
        docs_index_path,
        lang: norm_lang.to_string(),
    })
}


#[tauri::command]
pub async fn export_agent_doc_file_dialog(
    app: AppHandle,
    state: State<'_, AppState>,
    module_id: String,
    lang: Option<String>,
) -> Result<ExportAgentDocOutcome, String> {
    use tauri_plugin_dialog::DialogExt;

    let norm_lang = resolve_effective_doc_lang(&state, lang.as_deref());
    let content = catcloud_core::agent_docs::export_agent_docs_with_lang(
        &module_id,
        false,
        norm_lang,
    )
    .map_err(|e| e.to_string())?;

    let trimmed_mod = module_id.trim().to_ascii_lowercase();
    let default_filename = if trimmed_mod.is_empty() || trimmed_mod == "all" {
        format!("catcloud-guide-all-{norm_lang}.md")
    } else if let Some(canonical) = catcloud_core::agent_docs::resolve_canonical_doc_id(&trimmed_mod)
    {
        canonical_agent_doc_filename(canonical).to_string()
    } else {
        format!(
            "catcloud-guide-{}-{norm_lang}.md",
            sanitize_dialog_filename_stem(&trimmed_mod, "doc")
        )
    };

    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("导出猫猫云梯权威手册 (.md)")
        .set_file_name(&default_filename)
        .add_filter("Markdown 文档", &["md"])
        .save_file(move |file_path| {
            let _ = tx.send(file_path);
        });

    let picked = rx.await.map_err(|_| "导出手册已取消".to_string())?;
    let Some(file_path) = picked else {
        return Ok(ExportAgentDocOutcome {
            cancelled: true,
            path: None,
            bytes: 0,
        });
    };
    let mut target_path = file_path
        .into_path()
        .map_err(|e| format!("无法解析所选保存路径：{e}"))?;
    if target_path
        .extension()
        .and_then(|e| e.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("md"))
    {
        target_path.set_extension("md");
    }

    let bytes = content.len();
    let write_path = target_path.clone();
    tokio::task::spawn_blocking(move || AppPaths::atomic_write(&write_path, content.as_bytes()))
        .await
        .map_err(|e| format!("保存手册文件任务异常：{e}"))?
        .map_err(|e| format!("写入手册文件失败：{e}"))?;

    Ok(ExportAgentDocOutcome {
        cancelled: false,
        path: Some(target_path.to_string_lossy().to_string()),
        bytes,
    })
}


pub(in crate::commands) const GITHUB_ISSUE_URL_BODY_MAX_CHARS: usize = 600;

const GITHUB_ISSUE_KEY_EVENTS_LIMIT: usize = 12;


fn is_generic_protocol_or_mode_token(token: &str) -> bool {
    matches!(
        token.trim().to_ascii_lowercase().as_str(),
        "rule"
            | "global"
            | "direct"
            | "reject"
            | "proxy"
            | "auto"
            | "default"
            | "group"
            | "single"
            | "ok"
            | "warn"
            | "error"
            | "idle"
            | "http"
            | "https"
            | "socks"
            | "socks5"
            | "tcp"
            | "udp"
            | "tun"
            | "dns"
            | "ip"
            | "cn"
            | "us"
            | "jp"
            | "hk"
            | "sg"
            | "tw"
            | "uk"
            | "de"
            | "fr"
            | "kr"
            | "mihomo"
            | "catcloud"
            | "windows"
            | "macos"
            | "linux"
    )
}


const REDACTED_NAME_PLACEHOLDER: &str = "<REDACTED_NAME>";

#[inline]
fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_non_ascii_word_char(ch: char) -> bool {
    !ch.is_ascii() && ch.is_alphabetic()
}

fn is_single_char_label_eligible(ch: char) -> bool {
    if ch.is_whitespace() || ch.is_control() || ch.is_ascii_punctuation() || ch.is_ascii_digit() {
        return false;
    }
    !matches!(
        ch,
        '「' | '」'
            | '『'
            | '』'
            | '【'
            | '】'
            | '（'
            | '）'
            | '《'
            | '》'
            | '〈'
            | '〉'
            | '，'
            | '。'
            | '！'
            | '？'
            | '、'
            | '；'
            | '：'
            | '…'
            | '—'
            | '·'
            | '“'
            | '”'
            | '‘'
            | '’'
            | '～'
            | '￥'
            | '　'
    )
}

/// High-frequency CJK function / quantifier / diagnostic template single characters that should
/// only be redacted when appearing inside explicit structured label delimiters or field prefixes
/// (e.g. `「云」`, `节点 云`, `node=云`) rather than arbitrary free-text occurrences.
fn is_common_cjk_function_char(ch: char) -> bool {
    matches!(
        ch,
        '的' | '了'
            | '是'
            | '在'
            | '不'
            | '有'
            | '和'
            | '与'
            | '或'
            | '为'
            | '中'
            | '上'
            | '下'
            | '前'
            | '后'
            | '内'
            | '外'
            | '里'
            | '到'
            | '从'
            | '至'
            | '向'
            | '对'
            | '由'
            | '被'
            | '把'
            | '将'
            | '以'
            | '及'
            | '等'
            | '个'
            | '条'
            | '次'
            | '项'
            | '段'
            | '行'
            | '页'
            | '台'
            | '名'
            | '种'
            | '类'
            | '组'
            | '点'
            | '线'
            | '面'
            | '年'
            | '月'
            | '日'
            | '时'
            | '分'
            | '秒'
            | '周'
            | '天'
            | '号'
            | '版'
            | '级'
            | '层'
            | '步'
            | '轮'
            | '批'
            | '端'
            | '侧'
            | '区'
            | '国'
            | '省'
            | '市'
            | '共'
            | '约'
            | '仅'
            | '仍'
            | '均'
            | '已'
            | '未'
            | '无'
            | '非'
            | '可'
            | '能'
            | '会'
            | '要'
            | '多'
            | '少'
            | '大'
            | '小'
            | '高'
            | '低'
            | '快'
            | '慢'
            | '新'
            | '旧'
            | '好'
            | '坏'
            | '真'
            | '假'
            | '开'
            | '关'
            | '启'
            | '停'
            | '第'
            | '每'
            | '各'
            | '该'
            | '此'
            | '其'
            | '本'
            | '所'
            | '而'
            | '但'
            | '却'
            | '若'
            | '如'
            | '则'
            | '因'
            | '故'
            | '且'
            | '并'
            | '又'
            | '再'
            | '更'
            | '最'
            | '很'
            | '太'
            | '较'
            | '都'
            | '全'
            | '半'
            | '一'
            | '二'
            | '三'
            | '四'
            | '五'
            | '六'
            | '七'
            | '八'
            | '九'
            | '十'
            | '百'
            | '千'
            | '万'
            | '零'
            | '两'
            | '按'
            | '用'
            | '经'
            | '于'
            | '之'
            | '着'
            | '过'
            | '得'
            | '地'
            | '们'
            | '我'
            | '你'
            | '他'
            | '她'
            | '它'
            | '这'
            | '那'
            | '哪'
            | '谁'
            | '何'
            | '请'
            | '见'
            | '看'
            | '读'
            | '写'
            | '查'
            | '切'
            | '换'
            | '走'
            | '出'
            | '入'
            | '来'
            | '去'
            | '回'
            | '做'
            | '作'
            | '云'
            | '网'
            | '卡'
    )
}

fn is_in_structured_single_label_context(
    haystack: &str,
    start: usize,
    end: usize,
    is_ascii_target: bool,
) -> bool {
    let before = &haystack[..start];
    let after = &haystack[end..];
    let prev_char = before.chars().next_back();
    let next_char = after.chars().next();

    if matches!(
        (prev_char, next_char),
        (Some('「'), Some('」'))
            | (Some('『'), Some('』'))
            | (Some('【'), Some('】'))
            | (Some('['), Some(']'))
            | (Some('（'), Some('）'))
            | (Some('('), Some(')'))
            | (Some('“'), Some('”'))
            | (Some('‘'), Some('’'))
            | (Some('"'), Some('"'))
            | (Some('\''), Some('\''))
            | (Some('`'), Some('`'))
    ) {
        return true;
    }

    let right_boundary_ok = if is_ascii_target {
        next_char.is_none_or(|n| !n.is_ascii() || !is_ascii_word_byte(n as u8))
    } else {
        next_char.is_none_or(|n| !is_non_ascii_word_char(n))
    };
    if !right_boundary_ok {
        return false;
    }

    let before_trim_ws = before.trim_end();
    let mut had_sep = before_trim_ws.len() < before.len();
    let before_trim_sep = before_trim_ws.trim_end_matches(|c: char| matches!(c, ':' | '：' | '='));
    if before_trim_sep.len() < before_trim_ws.len() {
        had_sep = true;
    }
    let prefix_part = before_trim_sep.trim_end();
    if prefix_part.is_empty() {
        return false;
    }

    if prefix_part.ends_with("-->") || prefix_part.ends_with("->") || prefix_part.ends_with('→') {
        return true;
    }
    if !had_sep {
        return false;
    }

    const ZH_LABEL_PREFIXES: &[&str] = &[
        "节点", "分组", "多选组", "订阅", "中转", "线路", "出口", "代理", "机场", "备注",
    ];
    if ZH_LABEL_PREFIXES
        .iter()
        .any(|prefix| prefix_part.ends_with(prefix))
    {
        return true;
    }

    const EN_LABEL_PREFIXES: &[&str] = &[
        "subscription",
        "provider",
        "group",
        "proxy",
        "relay",
        "using",
        "node",
        "dial",
        "sub",
    ];
    let prefix_bytes = prefix_part.as_bytes();
    for en_prefix in EN_LABEL_PREFIXES {
        let p_bytes = en_prefix.as_bytes();
        if prefix_bytes.len() >= p_bytes.len()
            && prefix_bytes[prefix_bytes.len() - p_bytes.len()..].eq_ignore_ascii_case(p_bytes)
        {
            let boundary_pos = prefix_bytes.len() - p_bytes.len();
            if boundary_pos == 0 || !is_ascii_word_byte(prefix_bytes[boundary_pos - 1]) {
                return true;
            }
        }
    }
    false
}

fn replace_single_char_label(haystack: &str, ch: char, replacement: &str) -> String {
    let mut out = String::with_capacity(haystack.len());
    let mut idx = 0usize;
    let is_ascii_target = ch.is_ascii();
    let target_ascii_byte = if is_ascii_target { ch as u8 } else { 0 };
    while idx < haystack.len() {
        if haystack[idx..].starts_with(REDACTED_NAME_PLACEHOLDER) {
            out.push_str(REDACTED_NAME_PLACEHOLDER);
            idx += REDACTED_NAME_PLACEHOLDER.len();
            continue;
        }
        let Some(c) = haystack[idx..].chars().next() else {
            break;
        };
        let next_idx = idx + c.len_utf8();
        let matched = if is_ascii_target {
            c.is_ascii()
                && (c as u8).eq_ignore_ascii_case(&target_ascii_byte)
                && is_in_structured_single_label_context(haystack, idx, next_idx, true)
        } else if c == ch {
            if is_in_structured_single_label_context(haystack, idx, next_idx, false) {
                true
            } else if !is_common_cjk_function_char(ch) {
                let prev_ok = haystack[..idx]
                    .chars()
                    .next_back()
                    .is_none_or(|p| !is_non_ascii_word_char(p));
                let next_ok = haystack[next_idx..]
                    .chars()
                    .next()
                    .is_none_or(|n| !is_non_ascii_word_char(n));
                prev_ok && next_ok
            } else {
                false
            }
        } else {
            false
        };
        if matched {
            out.push_str(replacement);
        } else {
            out.push(c);
        }
        idx = next_idx;
    }
    out
}

fn replace_ascii_case_insensitive(
    haystack: &str,
    needle: &str,
    replacement: &str,
    require_word_boundaries: bool,
) -> String {
    if needle.is_empty() || !needle.is_ascii() {
        return haystack.replace(needle, replacement);
    }
    let needle_bytes = needle.as_bytes();
    let h_bytes = haystack.as_bytes();
    if needle_bytes.len() > h_bytes.len() {
        return haystack.to_string();
    }
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i < h_bytes.len() {
        if haystack[i..].starts_with(REDACTED_NAME_PLACEHOLDER) {
            out.push_str(REDACTED_NAME_PLACEHOLDER);
            i += REDACTED_NAME_PLACEHOLDER.len();
            continue;
        }
        if i + needle_bytes.len() <= h_bytes.len()
            && h_bytes[i..i + needle_bytes.len()].eq_ignore_ascii_case(needle_bytes)
        {
            let boundary_ok = if require_word_boundaries {
                let prev_ok = i == 0 || !is_ascii_word_byte(h_bytes[i - 1]);
                let next_idx = i + needle_bytes.len();
                let next_ok = next_idx == h_bytes.len() || !is_ascii_word_byte(h_bytes[next_idx]);
                prev_ok && next_ok
            } else {
                true
            };
            if boundary_ok {
                out.push_str(replacement);
                i += needle_bytes.len();
                continue;
            }
        }
        let ch = haystack[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}


/// Strip all user-defined node / multi-group / relay / subscription remark names from text
/// and apply full `sanitize_log_line` redaction so public GitHub Issues never leak private names.
///
/// - Multi-character labels (`>= 2` chars) are redacted first (longest-first), enforcing ASCII
///   word boundaries (including `_` so `snake_case` identifiers like `us_east` are never damaged)
///   for short ASCII labels (`len <= 3`).
/// - Single-character custom labels (such as single-hanzi node/subscription remarks like `岚`)
///   are redacted in structured contexts and standalone non-CJK-word boundaries without corrupting
///   ordinary multi-character words or common prose/template characters.
fn strip_user_custom_labels(raw: &str, custom_labels: &[String]) -> String {
    let mut multi_labels: Vec<String> = Vec::with_capacity(custom_labels.len() * 2);
    let mut single_labels: Vec<char> = Vec::new();
    let mut seen_multi: HashSet<String> = HashSet::new();
    let mut seen_single: HashSet<char> = HashSet::new();

    let mut push_candidate = |candidate: &str| {
        let trimmed = candidate.trim();
        if trimmed.is_empty() || is_generic_protocol_or_mode_token(trimmed) {
            return;
        }
        let mut chars = trimmed.chars();
        let Some(first) = chars.next() else {
            return;
        };
        if chars.next().is_none() {
            if is_single_char_label_eligible(first) {
                let dedupe_key = if first.is_ascii() {
                    first.to_ascii_lowercase()
                } else {
                    first
                };
                if seen_single.insert(dedupe_key) {
                    single_labels.push(first);
                }
            }
        } else if seen_multi.insert(trimmed.to_string()) {
            multi_labels.push(trimmed.to_string());
        }
    };

    for raw_label in custom_labels {
        push_candidate(raw_label);
        let sanitized_variant = app_log::sanitize_log_line(raw_label.trim());
        push_candidate(&sanitized_variant);
    }
    multi_labels.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    let mut out = raw.to_string();
    for label in &multi_labels {
        if label.is_ascii() {
            let require_word_boundaries = label.len() <= 3;
            out = replace_ascii_case_insensitive(
                &out,
                label,
                REDACTED_NAME_PLACEHOLDER,
                require_word_boundaries,
            );
        } else {
            out = out.replace(label.as_str(), REDACTED_NAME_PLACEHOLDER);
        }
    }
    for &ch in &single_labels {
        out = replace_single_char_label(&out, ch, REDACTED_NAME_PLACEHOLDER);
    }
    sanitize_log_text(&out)
}


fn sanitize_github_repo_slug(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    let mut parts = trimmed.split('/');
    let owner = parts.next().unwrap_or("");
    let repo = parts.next().unwrap_or("");
    let extra = parts.next();
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 80
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if extra.is_none() && valid_part(owner) && valid_part(repo) {
        format!("{owner}/{repo}")
    } else {
        "JuryBu/CatCloud".to_string()
    }
}


fn truncate_chars_with_ellipsis(raw: &str, max_chars: usize) -> String {
    let count = raw.chars().count();
    if count <= max_chars {
        return raw.to_string();
    }
    if max_chars <= 1 {
        return "…".to_string();
    }
    let prefix: String = raw.chars().take(max_chars - 1).collect();
    format!("{prefix}…")
}


#[allow(clippy::too_many_arguments)]
pub(in crate::commands) fn build_github_issue_draft(
    repo_slug: &str,
    app_version: &str,
    os_label: &str,
    is_elevated: bool,
    tun_privilege_ready: bool,
    is_portable: bool,
    cfg: &AppConfig,
    rt: &CoreRuntimeStatus,
    global_status: &GlobalPreAccelStatus,
    counts: (usize, usize, usize, usize),
    geodata_status: &serde_json::Value,
    last_error: Option<&str>,
    key_event_logs: &[String],
    custom_labels: &[String],
    summary: Option<&str>,
    lang: &str,
) -> GithubIssueDraftDto {
    let norm_lang = catcloud_core::agent_docs::normalize_doc_lang(Some(lang));
    let repo = sanitize_github_repo_slug(repo_slug);
    let (sub_count, node_count, group_count, relay_count) = counts;

    let clean_summary = summary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            strip_user_custom_labels(s, custom_labels)
                .replace(['\r', '\n'], " ")
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty());

    let title = match (&clean_summary, norm_lang) {
        (Some(s), "en") => format!("[Feedback] {}", truncate_chars_with_ellipsis(s, 64)),
        (Some(s), "ja") => format!("[報告] {}", truncate_chars_with_ellipsis(s, 64)),
        (Some(s), "ru") => format!("[Отзыв] {}", truncate_chars_with_ellipsis(s, 64)),
        (Some(s), _) => format!("[反馈] {}", truncate_chars_with_ellipsis(s, 64)),
        (None, "en") => "[Feedback] CatCloud issue report".to_string(),
        (None, "ja") => "[報告] CatCloud 不具合・質問レポート".to_string(),
        (None, "ru") => "[Отзыв] Сообщение о проблеме CatCloud".to_string(),
        (None, _) => "[反馈] 猫猫云梯使用问题反馈".to_string(),
    };

    let eff_tun = if rt.running {
        cfg.tun.enabled && tun_privilege_ready && rt.tun_active_in_core
    } else {
        cfg.tun.enabled && tun_privilege_ready
    };
    let tun_need_elev =
        cfg.tun.enabled && !tun_privilege_ready && !(rt.running && rt.tun_active_in_core);
    let tun_active = rt.running && eff_tun && rt.tun_active_in_core;
    let effective_proxy_mode = if rt.running {
        &rt.proxy_mode
    } else {
        &cfg.proxy_mode
    };
    let tun_display_zh = if eff_tun {
        "true"
    } else if tun_need_elev {
        "false (已勾选但需管理员权限)"
    } else {
        "false"
    };
    let tun_display_en = if eff_tun {
        "true"
    } else if tun_need_elev {
        "false (configured, needs_elevation)"
    } else {
        "false"
    };
    let tun_url_flag = if eff_tun {
        "true"
    } else if tun_need_elev {
        "needs_elevation"
    } else {
        "false"
    };
    let preaccel_state = if !cfg.preaccel.enabled && !global_status.running {
        "off"
    } else if global_status.is_windivert_active {
        "windivert_active"
    } else if global_status.running {
        "socks5_running"
    } else if tun_active {
        "managed_by_tun"
    } else {
        "enabled_idle"
    };
    let core_version = rt.version.as_deref().unwrap_or("unknown");
    let clean_last_error = last_error
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| strip_user_custom_labels(s, custom_labels))
        .unwrap_or_else(|| "none".to_string());

    let clean_events: Vec<String> = key_event_logs
        .iter()
        .rev()
        .take(GITHUB_ISSUE_KEY_EVENTS_LIMIT)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|line| strip_user_custom_labels(line, custom_labels))
        .collect();
    let events_block = if clean_events.is_empty() {
        "(no recent non-traffic key events)".to_string()
    } else {
        clean_events.join("\n")
    };
    let is_zh = norm_lang == "zh-CN";
    let geodata_brief = format_geodata_brief_localized(geodata_status, is_zh);
    let core_state = if rt.running { "running" } else { "stopped" };

    let clipboard_markdown = if is_zh {
        let summary_section = clean_summary
            .as_deref()
            .unwrap_or("（请简述遇到的问题、预期结果与复现步骤）");
        format!(
            "### 环境信息（已自动脱敏，已剥离自定义节点/分组/中转备注名）\n\
             - CatCloud 版本：`v{app_version}`（便携模式：`{is_portable}` · 管理员权限：`{is_elevated}`）\n\
             - 操作系统：`{os_label}`\n\
             - 代理核心：`{core_state}`（Mihomo `{core_version}`）\n\
             - 代理模式 / 路由方式：`{}` / `{}`\n\
             - 流量接管：系统代理=`{}` · 虚拟网卡(TUN)=`{}`（协议栈 `{}`）\n\
             - 国内提速：开关=`{}` · 状态=`{preaccel_state}` · 探测=`{}`\n\
             - 本地资产数量：订阅 `{sub_count}` · 节点 `{node_count}` · 多选组 `{group_count}` · 中转 `{relay_count}`\n\
             - GeoData：{geodata_brief}\n\
             \n\
             ### 问题描述与复现步骤\n\
             {summary_section}\n\
             \n\
             ### 最近脱敏异常\n\
             ```text\n\
             {clean_last_error}\n\
             ```\n\
             \n\
             ### 最近关键事件（最多 {GITHUB_ISSUE_KEY_EVENTS_LIMIT} 条，已脱敏并剥离自定义备注名）\n\
             ```text\n\
             {events_block}\n\
             ```\n",
            effective_proxy_mode.as_str(),
            cfg.route_mode.as_str(),
            cfg.system_proxy.enabled,
            tun_display_zh,
            cfg.tun.stack_mode.as_str(),
            cfg.preaccel.enabled,
            global_status.verify_state,
        )
    } else {
        let summary_section = clean_summary
            .as_deref()
            .unwrap_or("(Please describe the issue, expected behavior, and reproduction steps)");
        format!(
            "### Environment (auto-sanitized; custom node/group/relay/provider labels stripped)\n\
             - CatCloud version: `v{app_version}` (portable: `{is_portable}`, elevated: `{is_elevated}`)\n\
             - OS: `{os_label}`\n\
             - Proxy core: `{core_state}` (Mihomo `{core_version}`)\n\
             - Proxy / Route mode: `{}` / `{}`\n\
             - Traffic takeover: system_proxy=`{}` · TUN=`{}` (stack `{}`)\n\
             - Domestic acceleration: enabled=`{}` · state=`{preaccel_state}` · verify=`{}`\n\
             - Local asset counts: subscriptions `{sub_count}` · nodes `{node_count}` · groups `{group_count}` · relays `{relay_count}`\n\
             - GeoData: {geodata_brief}\n\
             \n\
             ### Issue Summary & Reproduction Steps\n\
             {summary_section}\n\
             \n\
             ### Recent Sanitized Error\n\
             ```text\n\
             {clean_last_error}\n\
             ```\n\
             \n\
             ### Recent Key Events (up to {GITHUB_ISSUE_KEY_EVENTS_LIMIT}, sanitized & stripped of custom labels)\n\
             ```text\n\
             {events_block}\n\
             ```\n",
            effective_proxy_mode.as_str(),
            cfg.route_mode.as_str(),
            cfg.system_proxy.enabled,
            tun_display_en,
            cfg.tun.stack_mode.as_str(),
            cfg.preaccel.enabled,
            global_status.verify_state,
        )
    };

    // Keep URL `body` strictly <= 600 chars (both raw char count and URL-encoded length)
    // to prevent Windows ShellExecuteW URL truncation.
    let build_short_url_body = |sum_limit: usize| -> String {
        let sum_line = match &clean_summary {
            Some(s) if sum_limit > 0 => truncate_chars_with_ellipsis(s, sum_limit),
            _ => {
                if is_zh {
                    "(请简述复现步骤)".to_string()
                } else {
                    "(Briefly describe steps to reproduce)".to_string()
                }
            }
        };
        let env_line = format!(
            "Env: CatCloud v{app_version} | {os_label} | mode={} | core={core_state} | tun={} | preaccel={preaccel_state}",
            effective_proxy_mode.as_str(),
            tun_url_flag,
        );
        if is_zh {
            format!(
                "### Issue\n{sum_line}\n\n### Diagnostics\n{env_line}\n(详细脱敏摘要已复制到剪贴板，请直接 Ctrl+V 粘贴)"
            )
        } else {
            format!(
                "### Summary\n{sum_line}\n\n### Sanitized Diagnostics\n{env_line}\n(Detailed sanitized report copied to clipboard - press Ctrl+V here)"
            )
        }
    };

    let mut sum_limit = 40usize;
    let mut url_body = build_short_url_body(sum_limit);
    while url_body.chars().count() > GITHUB_ISSUE_URL_BODY_MAX_CHARS
        || percent_encode_query_value(&url_body).len() > GITHUB_ISSUE_URL_BODY_MAX_CHARS
    {
        if sum_limit == 0 {
            url_body = format!(
                "Env: CatCloud v{app_version} | {os_label} | mode={} | core={}\n(Paste sanitized report from clipboard via Ctrl+V)",
                effective_proxy_mode.as_str(),
                if rt.running { "running" } else { "stopped" },
            );
            if url_body.chars().count() > GITHUB_ISSUE_URL_BODY_MAX_CHARS {
                url_body = truncate_chars_with_ellipsis(&url_body, GITHUB_ISSUE_URL_BODY_MAX_CHARS);
            }
            break;
        }
        sum_limit = sum_limit.saturating_sub(8);
        url_body = build_short_url_body(sum_limit);
    }

    let issue_url = format!(
        "https://github.com/{repo}/issues/new?title={}&body={}",
        percent_encode_query_value(&title),
        percent_encode_query_value(&url_body),
    );

    GithubIssueDraftDto {
        issue_url,
        clipboard_markdown,
        title,
    }
}


pub(in crate::commands) fn collect_github_issue_custom_labels(
    subs: &[SubscriptionRecord],
    nodes: &[ProxyNode],
    groups: &[MultiGroup],
    relays: &[PreAccelRelay],
) -> Vec<String> {
    let mut labels: Vec<String> = Vec::with_capacity(
        subs.len() + nodes.len() + groups.len() + relays.len() * 2,
    );
    labels.extend(subs.iter().map(|s| s.name.clone()));
    labels.extend(nodes.iter().map(|n| n.name.clone()));
    labels.extend(groups.iter().map(|g| g.name.clone()));
    labels.extend(relays.iter().map(|r| r.name.clone()));
    labels.extend(
        relays
            .iter()
            .map(|r| r.provider.trim())
            .filter(|p| !p.is_empty())
            .map(str::to_string),
    );
    labels
}


#[tauri::command]
pub async fn build_github_issue_url(
    state: State<'_, AppState>,
    summary: Option<String>,
    lang: Option<String>,
) -> Result<GithubIssueDraftDto, String> {
    let norm_lang = resolve_effective_doc_lang(&state, lang.as_deref());
    let cfg = state.snapshot_config();
    let rt = state.snapshot_runtime();
    let plat = default_platform();
    let caps = plat.capabilities();
    let global_status = state.snapshot_global_preaccel();
    let geodata_status = collect_geodata_status(&state.paths.runtime_dir);

    let (counts, custom_labels) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let subs = db.list_subscriptions().unwrap_or_default();
        let nodes = db.list_nodes().unwrap_or_default();
        let groups = db.list_multi_groups().unwrap_or_default();
        let relays = db.list_preaccel_relays(false).unwrap_or_default();

        let labels = collect_github_issue_custom_labels(&subs, &nodes, &groups, &relays);
        ((subs.len(), nodes.len(), groups.len(), relays.len()), labels)
    };

    let last_error = rt
        .last_error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(app_log::sanitize_log_line)
        .or_else(|| state.last_app_error_snapshot());

    let ring_events = state
        .app_logger
        .read_recent_key_events(app_log::MAX_KEY_EVENT_RING_LEN);
    let logger = Arc::clone(&state.app_logger);
    let disk_logs = tokio::task::spawn_blocking(move || {
        logger.read_recent_lines(DIAGNOSTICS_DISK_SCAN_LIMIT)
    })
    .await
    .unwrap_or_default();
    let mem_logs = state.telemetry.logs_snapshot();
    let merged_logs = merge_sanitized_recent_logs(disk_logs, mem_logs, DIAGNOSTICS_DISK_SCAN_LIMIT);
    let key_events =
        merge_diagnostic_key_events(ring_events, &merged_logs, GITHUB_ISSUE_KEY_EVENTS_LIMIT);

    let os_label = format!("{} {}", caps.os, caps.arch);
    let tun_privilege_ready = is_tun_privilege_ready(&state);
    Ok(build_github_issue_draft(
        &cfg.update.repo,
        env!("CARGO_PKG_VERSION"),
        &os_label,
        caps.is_elevated,
        tun_privilege_ready,
        state.paths.is_portable,
        &cfg,
        &rt,
        &global_status,
        counts,
        &geodata_status,
        last_error.as_deref(),
        &key_events,
        &custom_labels,
        summary.as_deref(),
        norm_lang,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_user_custom_labels_enforces_word_boundaries_for_short_ascii_labels() {
        let labels = vec!["BO".to_string(), "AR".to_string(), "in".to_string()];
        let sample = "[warning] request body failed in BO-01 and [AR] during startup";
        let redacted = strip_user_custom_labels(sample, &labels);

        // Must preserve English words containing short substrings ("warning", "body").
        assert!(redacted.contains("[warning]"), "corrupted warning: {redacted}");
        assert!(redacted.contains("request body"), "corrupted body: {redacted}");
        // Standalone / delimiter-bounded short labels are still redacted.
        assert!(
            redacted.contains("<REDACTED_NAME>-01"),
            "expected BO to be redacted: {redacted}"
        );
        assert!(
            redacted.contains("[<REDACTED_NAME>]"),
            "expected AR to be redacted: {redacted}"
        );
        assert!(
            redacted.contains("failed <REDACTED_NAME> <REDACTED_NAME>-01"),
            "expected standalone `in` and `BO` redacted: {redacted}"
        );
    }

    #[test]
    fn p2_2_redacts_single_char_custom_labels_and_protects_snake_case_and_common_words() {
        // 1. Short ASCII word-boundary matching treats `_` as an intra-word character so
        //    `snake_case` field names (`us_east`, `my_us_01`, `bo_west`) are never corrupted.
        let direct_us = replace_ascii_case_insensitive(
            "region=us_east backup=my_us_01 target=us-01 [US] us",
            "us",
            REDACTED_NAME_PLACEHOLDER,
            true,
        );
        assert_eq!(
            direct_us,
            "region=us_east backup=my_us_01 target=<REDACTED_NAME>-01 [<REDACTED_NAME>] <REDACTED_NAME>"
        );

        let labels = vec![
            "岚".to_string(),
            "云".to_string(),
            "BO".to_string(),
            "eu".to_string(),
            "X".to_string(),
            "a".to_string(),
            "1".to_string(),
        ];

        // 2. Single-hanzi custom node/group/subscription labels are redacted while preserving
        //    ordinary Chinese words (`山岚`, `猫猫云梯`) and `snake_case` identifiers (`bo_west`, `eu_central`).
        let sample = "节点 岚 连接超时，分组「岚」回退；dial 岚-01 via BO-01 (node=岚, [BO])；\
                      山岚雾气正常，猫猫云梯正常，分组「云」异常，订阅 云 刷新失败；\
                      fields bo_west eu_central my_eu_01 and standalone eu-02；\
                      a request failed on 节点 X and 分组「a」, x_axis and a_b untouched；\
                      本地资产数量：订阅 1 · 节点 2";
        let redacted = strip_user_custom_labels(sample, &labels);

        assert!(redacted.contains("节点 <REDACTED_NAME> 连接超时"), "missed 节点 岚: {redacted}");
        assert!(redacted.contains("分组「<REDACTED_NAME>」回退"), "missed 分组「岚」: {redacted}");
        assert!(
            redacted.contains("dial <REDACTED_NAME>-01 via <REDACTED_NAME>-01 (node=<REDACTED_NAME>, [<REDACTED_NAME>])"),
            "mixed CJK+ASCII redaction mismatch: {redacted}"
        );
        assert!(redacted.contains("山岚雾气正常"), "corrupted ordinary word 山岚: {redacted}");
        assert!(redacted.contains("猫猫云梯正常"), "corrupted ordinary word 猫猫云梯: {redacted}");
        assert!(redacted.contains("分组「<REDACTED_NAME>」异常"), "missed structured 「云」: {redacted}");
        assert!(redacted.contains("订阅 <REDACTED_NAME> 刷新失败"), "missed prefixed 订阅 云: {redacted}");
        assert!(
            redacted.contains("fields bo_west eu_central my_eu_01 and standalone <REDACTED_NAME>-02"),
            "snake_case protection failed: {redacted}"
        );
        assert!(
            redacted.contains("a request failed on 节点 <REDACTED_NAME> and 分组「<REDACTED_NAME>」, x_axis and a_b untouched"),
            "single-char ASCII context isolation failed: {redacted}"
        );
        assert!(
            redacted.contains("本地资产数量：订阅 1 · 节点 2"),
            "numeric single-char label must not corrupt counts: {redacted}"
        );
    }

    #[test]
    fn github_issue_draft_requires_live_tun_active_in_core_when_running() {
        let mut cfg = AppConfig::default();
        cfg.tun.enabled = true;
        cfg.preaccel.enabled = true;
        let rt = CoreRuntimeStatus {
            running: true,
            tun_active_in_core: false,
            version: Some("v1.19.0".into()),
            ..Default::default()
        };
        let geodata = serde_json::json!({});
        let draft = build_github_issue_draft(
            "JuryBu/CatCloud",
            "0.1.0",
            "windows x86_64",
            true,
            true,
            true,
            &cfg,
            &rt,
            &GlobalPreAccelStatus::default(),
            (1, 2, 1, 1),
            &geodata,
            None,
            &[],
            &[],
            None,
            "en",
        );

        assert!(
            draft.clipboard_markdown.contains("TUN=`false`"),
            "failed TUN must not report true: {}",
            draft.clipboard_markdown
        );
        assert!(
            !draft.clipboard_markdown.contains("state=`managed_by_tun`"),
            "failed TUN must not report managed_by_tun: {}",
            draft.clipboard_markdown
        );
    }
}

