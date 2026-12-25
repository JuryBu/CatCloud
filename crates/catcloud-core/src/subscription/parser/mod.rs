mod clash_singbox;
mod fetcher;
mod helpers;
mod meta;
mod uri;

#[cfg(test)]
mod tests;

pub use meta::{
    detect_is_443_native, detect_region_code, extract_auto_tags, extract_multiplier,
    node_dedup_fingerprint, normalize_protocol, parse_userinfo_header,
};

pub use fetcher::{
    fetch_and_parse_subscription, fetch_and_parse_subscription_with_fallback,
    fetch_and_parse_subscription_with_fallback_meta, fetch_and_parse_subscription_with_options,
    fetch_subscription_traffic_only_with_fallback,
    fetch_subscription_traffic_single_head_conservative, fetch_subscription_url,
    fetch_subscription_url_with_fallback, fetch_subscription_url_with_fallback_timeout,
    normalize_subscription_input_url,
};

pub(crate) use clash_singbox::{
    build_proxy_node, extract_nodes_from_clash_yaml, extract_nodes_from_singbox_json,
    node_from_clash_json, node_from_singbox_outbound, normalize_ws_headers_map,
    parse_clash_yaml_value, stable_node_id,
};
#[allow(unused_imports)]
pub(crate) use clash_singbox::yaml_value_to_json;

pub(crate) use uri::parse_proxy_uri_line;

pub(crate) use helpers::{
    contains_ascii_token, decode_base64_flexible, has_supported_uri_scheme, json_to_u16,
    json_to_u64, looks_like_clash_yaml, looks_like_html_document, looks_like_uri_list,
};

use clash_singbox::extract_nodes_from_clash_json_root;
use uri::parse_uri_lines;

use crate::error::{CatError, CatResult};
use crate::models::{ProxyNode, SubscriptionRecord};
use crate::storage::Storage;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Maximum accepted subscription payload size (16 MiB).
pub const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;

/// Default HTTP timeout used when fetching remote subscription URLs.
pub const DEFAULT_SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(20);

/// Default User-Agent advertised when fetching remote subscription URLs.
/// Includes `clash-verge/v2.2.3` + `mihomo` compatibility tokens so modern Xboard/V2Board/AnyTLS
/// panels emit full Clash Meta/Mihomo node lists (including AnyTLS/VLESS-Reality/Hysteria2)
/// instead of returning an empty legacy `proxies: []` template.
pub const DEFAULT_SUBSCRIPTION_USER_AGENT: &str = "CatCloud/0.1 (clash-verge/v2.2.3; mihomo)";

/// Ordered compatibility User-Agent fallbacks tried automatically only when the primary UA yields
/// an empty node list (`proxies: []`) or an unparseable client-filtered payload.
pub const COMPAT_FALLBACK_USER_AGENTS: &[&str] = &[
    "clash-verge/v2.2.3",
    "FlClash/v0.8.80",
    "clash.meta/1.19.1",
    "v2rayN/7.0",
];

/// Parsed quota and expiration metadata from the `Subscription-Userinfo` HTTP header.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionUserInfo {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub expire_timestamp: Option<i64>,
    pub expires_at: Option<String>,
    /// True when the `expire=` field was explicitly present in the header (even when `expire=0`),
    /// distinguishing an explicit "unlimited / cleared expiry" from an omitted field.
    #[serde(default)]
    pub has_expire_field: bool,
}

impl SubscriptionUserInfo {
    /// Combined upload + download traffic in bytes (saturating).
    pub fn used_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }
}

/// Lightweight traffic-only probe result obtained via `HEAD` (or header-only `GET` fallback)
/// without reading or parsing proxy nodes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FetchedSubscriptionTraffic {
    pub userinfo: Option<SubscriptionUserInfo>,
    pub userinfo_header: Option<String>,
    pub used_proxy: Option<String>,
    pub used_get_fallback: bool,
}

/// Structured failure taxonomy for lightweight traffic-only subscription probes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrafficFetchError {
    /// Invalid URL or missing parameters (non-network).
    InvalidInput { message: String },
    /// Confirmed permanent auth/gone status (e.g., 401/410, or proxy-confirmed 404).
    /// Callers may place `(sub_id, url)` into long backoff (e.g., 12h) until URL changes or manual refresh.
    PermanentAuthOrGone { status: u16, message: String },
    /// Reached a valid 2xx response on the final candidate route, but no parseable `Subscription-Userinfo`
    /// header was provided by the upstream server.
    NoUserInfo {
        message: String,
        used_proxy: Option<String>,
    },
    /// Transient network, timeout, 5xx, rate-limit, or direct-only 403/404 failure.
    Transient {
        message: String,
        /// True when only direct route(s) were tried (no proxy candidate available);
        /// callers should clear short backoff once the proxy core becomes active.
        direct_only: bool,
    },
}

impl TrafficFetchError {
    pub fn message(&self) -> &str {
        match self {
            Self::InvalidInput { message }
            | Self::PermanentAuthOrGone { message, .. }
            | Self::NoUserInfo { message, .. }
            | Self::Transient { message, .. } => message.as_str(),
        }
    }

    pub fn should_long_backoff(&self) -> bool {
        matches!(self, Self::PermanentAuthOrGone { .. } | Self::NoUserInfo { .. })
    }

    pub fn is_direct_only_transient(&self) -> bool {
        matches!(self, Self::Transient { direct_only: true, .. })
    }
}

impl std::fmt::Display for TrafficFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for TrafficFetchError {}

/// Detected wire format of a subscription payload.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionPayloadFormat {
    ClashYaml,
    SingBoxJson,
    Base64UriList,
    PlainUriList,
}

/// Raw HTTP payload and metadata returned from fetching a subscription URL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FetchedSubscription {
    pub body: Vec<u8>,
    pub userinfo_header: Option<String>,
    pub etag: Option<String>,
    pub used_proxy: Option<String>,
}

impl FetchedSubscription {
    /// Parse the fetched raw body into normalized proxy nodes and preserve `etag`.
    pub fn parse(&self, sub_id: &str) -> CatResult<ParsedSubscription> {
        let mut parsed =
            parse_subscription_payload(sub_id, &self.body, self.userinfo_header.as_deref())?;
        parsed.etag = self.etag.clone();
        Ok(parsed)
    }
}

/// Normalized output from parsing a subscription payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParsedSubscription {
    pub format: SubscriptionPayloadFormat,
    pub nodes: Vec<ProxyNode>,
    pub userinfo: Option<SubscriptionUserInfo>,
    pub etag: Option<String>,
    pub warnings: Vec<String>,
}

/// Network transport options for fetching remote subscriptions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FetchOptions {
    /// When `true`, configure `reqwest` with `.no_proxy()` to bypass system proxies.
    pub no_proxy: bool,
    /// Optional explicit proxy URL used only when `no_proxy` is `false`.
    pub proxy_url: Option<String>,
    /// HTTP User-Agent header sent during fetch.
    pub user_agent: String,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            no_proxy: true,
            proxy_url: None,
            user_agent: DEFAULT_SUBSCRIPTION_USER_AGENT.to_string(),
        }
    }
}

/// Parse a raw subscription payload (Clash/Mihomo YAML, sing-box JSON, Base64 URI list, or plain URI list).
///
/// Enforces strict refresh protection:
/// - Rejects payloads exceeding `MAX_SUBSCRIPTION_BYTES` (16 MiB)
/// - Rejects HTML interception / login / error pages with clear Chinese guidance
/// - Rejects malformed YAML/JSON
/// - Rejects payloads that yield zero valid proxy nodes
pub fn parse_subscription_payload(
    sub_id: &str,
    raw: &[u8],
    userinfo_header: Option<&str>,
) -> CatResult<ParsedSubscription> {
    if sub_id.trim().is_empty() {
        return Err(CatError::Validation("订阅标识不能为空".to_string()));
    }
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(CatError::Validation(format!(
            "订阅内容过大（{} 字节，超过 16 MiB 上限），请确认链接指向的是代理订阅而非大文件",
            raw.len()
        )));
    }

    let text_raw = std::str::from_utf8(raw).map_err(|_| {
        CatError::Validation(
            "订阅内容不是有效的 UTF-8 文本，可能是压缩包或损坏文件".to_string(),
        )
    })?;
    let text = text_raw.strip_prefix('\u{FEFF}').unwrap_or(text_raw).trim();
    if text.is_empty() {
        return Err(CatError::Validation(
            "订阅返回内容为空，请确认订阅链接未过期且账号下有可用节点".to_string(),
        ));
    }

    // 0. Detect HTML login/interception/error pages before any YAML/URI heuristics
    if looks_like_html_document(text) {
        return Err(CatError::Validation(
            "订阅链接返回了网页而非节点列表（可能链接已失效、需要登录或被防火墙拦截）"
                .to_string(),
        ));
    }

    let userinfo = userinfo_header.and_then(parse_userinfo_header);

    // 1. Plain URI list check (before YAML so URI lines with colons are never misclassified as YAML)
    if looks_like_uri_list(text) {
        let (nodes, warnings) = parse_uri_lines(sub_id, text);
        if nodes.is_empty() {
            return Err(CatError::Validation(
                "节点链接列表中未解析到任何有效节点，请检查链接格式是否完整".to_string(),
            ));
        }
        return Ok(ParsedSubscription {
            format: SubscriptionPayloadFormat::PlainUriList,
            nodes,
            userinfo,
            etag: None,
            warnings,
        });
    }

    // 2. JSON subscription payload (sing-box `outbounds` or Clash JSON `proxies`)
    if text.starts_with('{') {
        if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(text) {
            if let Some((nodes, warnings)) = extract_nodes_from_singbox_json(sub_id, &json_val) {
                if nodes.is_empty() {
                    return Err(CatError::Validation(
                        "sing-box JSON 订阅中未找到任何可用的代理节点（outbounds 为空）"
                            .to_string(),
                    ));
                }
                return Ok(ParsedSubscription {
                    format: SubscriptionPayloadFormat::SingBoxJson,
                    nodes,
                    userinfo,
                    etag: None,
                    warnings,
                });
            }
            if let Some((nodes, warnings)) = extract_nodes_from_clash_json_root(sub_id, &json_val) {
                if nodes.is_empty() {
                    return Err(CatError::Validation(
                        "JSON 订阅配置中未找到任何可用节点（proxies 为空）".to_string(),
                    ));
                }
                return Ok(ParsedSubscription {
                    format: SubscriptionPayloadFormat::ClashYaml,
                    nodes,
                    userinfo,
                    etag: None,
                    warnings,
                });
            }
        }
    }

    // 3. Explicit Clash/Mihomo YAML structure check (malformed YAML must return Err immediately)
    if looks_like_clash_yaml(text) {
        let yaml_val = parse_clash_yaml_value(text)?;
        let (nodes, warnings) = extract_nodes_from_clash_yaml(sub_id, &yaml_val)?;
        if nodes.is_empty() {
            return Err(CatError::Validation(
                "订阅配置中未找到任何可用节点（proxies 为空），请确认订阅套餐未到期".to_string(),
            ));
        }
        return Ok(ParsedSubscription {
            format: SubscriptionPayloadFormat::ClashYaml,
            nodes,
            userinfo,
            etag: None,
            warnings,
        });
    }

    // 4. Base64-encoded URI list (or Base64-wrapped Clash YAML / sing-box JSON)
    if let Some(decoded_bytes) = decode_base64_flexible(text) {
        if decoded_bytes.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(CatError::Validation(format!(
                "解码后的订阅内容过大（{} 字节，超过 16 MiB 上限）",
                decoded_bytes.len()
            )));
        }
        if let Ok(decoded_raw) = std::str::from_utf8(&decoded_bytes) {
            let decoded = decoded_raw.strip_prefix('\u{FEFF}').unwrap_or(decoded_raw).trim();
            if looks_like_html_document(decoded) {
                return Err(CatError::Validation(
                    "订阅链接返回了网页而非节点列表（可能链接已失效、需要登录或被防火墙拦截）"
                        .to_string(),
                ));
            }
            if looks_like_uri_list(decoded) {
                let (nodes, warnings) = parse_uri_lines(sub_id, decoded);
                if nodes.is_empty() {
                    return Err(CatError::Validation(
                        "Base64 订阅内容中未解析到任何有效节点".to_string(),
                    ));
                }
                return Ok(ParsedSubscription {
                    format: SubscriptionPayloadFormat::Base64UriList,
                    nodes,
                    userinfo,
                    etag: None,
                    warnings,
                });
            }
            if decoded.starts_with('{') {
                if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(decoded) {
                    if let Some((nodes, warnings)) =
                        extract_nodes_from_singbox_json(sub_id, &json_val)
                    {
                        if nodes.is_empty() {
                            return Err(CatError::Validation(
                                "Base64 解码后的 sing-box 配置中未找到任何可用节点".to_string(),
                            ));
                        }
                        return Ok(ParsedSubscription {
                            format: SubscriptionPayloadFormat::SingBoxJson,
                            nodes,
                            userinfo,
                            etag: None,
                            warnings,
                        });
                    }
                }
            }
            if looks_like_clash_yaml(decoded) {
                let yaml_val = parse_clash_yaml_value(decoded)?;
                let (nodes, warnings) = extract_nodes_from_clash_yaml(sub_id, &yaml_val)?;
                if nodes.is_empty() {
                    return Err(CatError::Validation(
                        "Base64 解码后的订阅配置中未找到任何可用节点".to_string(),
                    ));
                }
                return Ok(ParsedSubscription {
                    format: SubscriptionPayloadFormat::ClashYaml,
                    nodes,
                    userinfo,
                    etag: None,
                    warnings,
                });
            }
        }
    }

    // 5. Fallback: try parsing as YAML in case the document uses anchors or unusual ordering
    let yaml_val = parse_clash_yaml_value(text)?;
    let (nodes, warnings) = extract_nodes_from_clash_yaml(sub_id, &yaml_val)?;
    if nodes.is_empty() {
        return Err(CatError::Validation(
            "订阅内容中未解析到任何有效节点，请确认复制的是完整订阅链接".to_string(),
        ));
    }

    Ok(ParsedSubscription {
        format: SubscriptionPayloadFormat::ClashYaml,
        nodes,
        userinfo,
        etag: None,
        warnings,
    })
}

/// Atomically persist a validated `ParsedSubscription` into SQLite while preserving
/// existing user groups, user rules, and probe history of surviving nodes.
pub fn apply_parsed_subscription(
    storage: &mut Storage,
    sub: &SubscriptionRecord,
    parsed: &ParsedSubscription,
) -> CatResult<usize> {
    apply_parsed_subscription_with_report(storage, sub, parsed).map(|r| r.node_count)
}

/// Apply a freshly parsed subscription into SQLite while preserving broken single-node chain
/// upstream references (`node:<old_id>`) so landing nodes never silently downgrade to direct.
pub fn apply_parsed_subscription_with_report(
    storage: &mut Storage,
    sub: &SubscriptionRecord,
    parsed: &ParsedSubscription,
) -> CatResult<crate::storage::ReplaceSubscriptionNodesReport> {
    if parsed.nodes.is_empty() {
        return Err(CatError::Validation(
            "未解析到有效节点，已取消更新以保留原有节点数据".to_string(),
        ));
    }

    if storage.get_subscription(&sub.id)?.is_none() {
        storage.upsert_subscription(sub)?;
    }

    let report = storage.replace_subscription_nodes_with_chain_policy(&sub.id, &parsed.nodes, true)?;
    let now = Utc::now().to_rfc3339();
    let has_userinfo = parsed.userinfo.is_some();
    let used = parsed.userinfo.as_ref().map(SubscriptionUserInfo::used_bytes);
    let total = parsed
        .userinfo
        .as_ref()
        .and_then(|u| (u.total_bytes > 0).then_some(u.total_bytes));
    let expires_at = parsed
        .userinfo
        .as_ref()
        .and_then(|u| u.has_expire_field.then_some(u.expires_at.as_deref()));

    storage.update_subscription_refresh_status_with_traffic(
        &sub.id,
        Some(&now),
        parsed.etag.as_deref(),
        None,
        used,
        total,
        expires_at,
        has_userinfo.then_some(now.as_str()),
        has_userinfo,
    )?;

    Ok(report)
}
