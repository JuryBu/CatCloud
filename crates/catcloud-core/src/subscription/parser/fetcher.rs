use super::helpers::percent_decode;
use super::{
    COMPAT_FALLBACK_USER_AGENTS, DEFAULT_SUBSCRIPTION_TIMEOUT, FetchOptions, FetchedSubscription,
    FetchedSubscriptionTraffic, MAX_SUBSCRIPTION_BYTES, ParsedSubscription, TrafficFetchError,
    looks_like_html_document, parse_subscription_payload, parse_userinfo_header,
};
use crate::error::{CatError, CatResult};
use crate::models::{SubscriptionKind, SubscriptionRecord};
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;
use url::Url;

enum SingleFetchError {
    Retryable(String),
    Fatal(CatError),
}

fn strip_clash_install_config_query(s: &str) -> Option<&str> {
    let (scheme, rest) = s.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("clash")
        && !scheme.eq_ignore_ascii_case("clashmeta")
        && !scheme.eq_ignore_ascii_case("mihomo")
    {
        return None;
    }
    let (authority_path, query) = rest.split_once('?')?;
    let host_path = authority_path.trim_end_matches('/');
    if !host_path.eq_ignore_ascii_case("install-config") {
        return None;
    }
    Some(query)
}

fn find_query_param_tail_ascii_ci<'a>(query: &'a str, key_eq: &str) -> Option<&'a str> {
    let q_bytes = query.as_bytes();
    let k_bytes = key_eq.as_bytes();
    if q_bytes.len() < k_bytes.len() {
        return None;
    }
    if q_bytes[..k_bytes.len()].eq_ignore_ascii_case(k_bytes) {
        return Some(&query[k_bytes.len()..]);
    }
    let mut idx = 0usize;
    while idx < q_bytes.len() {
        if q_bytes[idx] == b'&' {
            let start = idx + 1;
            let end = start + k_bytes.len();
            if end <= q_bytes.len() && q_bytes[start..end].eq_ignore_ascii_case(k_bytes) {
                return Some(&query[end..]);
            }
        }
        idx += 1;
    }
    None
}

fn starts_with_http_scheme_ascii_ci(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
        || (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"))
}

fn split_before_ascii_ci<'a>(haystack: &'a str, needle: &str) -> &'a str {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return haystack;
    }
    for i in 0..=(h.len() - n.len()) {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return &haystack[..i];
        }
    }
    haystack
}

/// Normalize user-pasted subscription input URLs, unwrapping `clash://install-config?url=...`
/// and `clashmeta://install-config?url=...` deep links into standard `http(s)://` URLs.
///
/// When `url=` begins directly with unencoded `http://` or `https://`, extracts up to `&name=`
/// (or end-of-string) so inner query parameters like `&flag=clash` are never truncated.
/// When `url=` is percent-encoded, extracts the parameter and percent-decodes it.
pub fn normalize_subscription_input_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let Some(query) = strip_clash_install_config_query(trimmed) else {
        return trimmed.to_string();
    };

    let Some(raw_url_tail) = find_query_param_tail_ascii_ci(query, "url=") else {
        return trimmed.to_string();
    };

    if starts_with_http_scheme_ascii_ci(raw_url_tail) {
        let extracted = split_before_ascii_ci(raw_url_tail, "&name=").trim();
        if !extracted.is_empty() {
            return extracted.to_string();
        }
        return trimmed.to_string();
    }

    let encoded_segment = raw_url_tail
        .split_once('&')
        .map(|(head, _)| head)
        .unwrap_or(raw_url_tail)
        .trim();
    if encoded_segment.is_empty() {
        return trimmed.to_string();
    }

    let mut decoded = percent_decode(encoded_segment).trim().to_string();
    if !starts_with_http_scheme_ascii_ci(&decoded)
        && decoded.to_ascii_lowercase().starts_with("http")
        && decoded.contains('%')
    {
        decoded = percent_decode(&decoded).trim().to_string();
    }

    if starts_with_http_scheme_ascii_ci(&decoded) {
        decoded
    } else {
        trimmed.to_string()
    }
}

fn format_url_parse_error_zh(err: url::ParseError) -> String {
    match err {
        url::ParseError::RelativeUrlWithoutBase => {
            "订阅链接缺少协议头，请确认以 http:// 或 https:// 开头".to_string()
        }
        url::ParseError::EmptyHost => {
            "订阅链接缺少服务器域名或地址，请确认完整复制了链接".to_string()
        }
        url::ParseError::InvalidPort => {
            "订阅链接中的端口号无效，请检查链接是否复制完整".to_string()
        }
        url::ParseError::InvalidDomainCharacter
        | url::ParseError::InvalidIpv4Address
        | url::ParseError::InvalidIpv6Address => {
            "订阅链接中的服务器地址格式无效，请检查是否混入了多余空格或特殊字符".to_string()
        }
        _ => "订阅链接格式不正确，请确认完整复制了有效的订阅链接".to_string(),
    }
}

pub(super) fn validate_subscription_http_url(url: &str) -> CatResult<Url> {
    let normalized = normalize_subscription_input_url(url);
    let source = normalized.trim();
    if source.is_empty() {
        return Err(CatError::Validation(
            "订阅链接不能为空，请先粘贴有效的 http:// 或 https:// 订阅地址".to_string(),
        ));
    }
    let parsed_url = Url::parse(source).map_err(|e| {
        tracing::debug!(error = %e, "subscription URL parse failed");
        CatError::Validation(format_url_parse_error_zh(e))
    })?;
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return Err(CatError::Validation(format!(
            "不支持的订阅链接协议「{}」，请使用 http:// 或 https:// 开头的订阅链接",
            parsed_url.scheme()
        )));
    }
    Ok(parsed_url)
}

fn format_http_status_zh(status: reqwest::StatusCode) -> String {
    match status.as_u16() {
        400 => "订阅服务器拒绝了请求（HTTP 400），请检查订阅链接是否复制完整".to_string(),
        401 => "订阅认证失败（HTTP 401），链接里的访问令牌可能已失效或被重置".to_string(),
        403 => "订阅服务器拒绝访问（HTTP 403），可能被防火墙拦截、需要通过代理拉取或账号权限不足"
            .to_string(),
        404 => "订阅链接不存在或已失效（HTTP 404），请回服务商官网重新获取最新订阅地址"
            .to_string(),
        410 => "该订阅链接已被服务商下线（HTTP 410），请重新获取最新订阅地址".to_string(),
        429 => "订阅刷新过于频繁，服务器暂时限流（HTTP 429），请稍等几分钟再试".to_string(),
        500 => "订阅服务器内部出错（HTTP 500），请稍后再试或联系服务商".to_string(),
        502 => "订阅服务器网关异常（HTTP 502），上游服务可能正在维护或需要切换代理重试"
            .to_string(),
        503 => "订阅服务暂时不可用（HTTP 503），服务器可能过载或维护中，请稍后再试".to_string(),
        504 => "订阅服务器响应超时（HTTP 504），请稍后再试".to_string(),
        code => format!("订阅服务器返回异常状态（HTTP {code}），请检查链接是否正常或稍后再试"),
    }
}

fn format_reqwest_error_zh(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        return "连接超时（目标服务器长时间未响应）".to_string();
    }
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if lower.contains("dns")
        || lower.contains("failed to lookup")
        || lower.contains("no such host")
        || lower.contains("name or service not known")
    {
        return "域名无法解析（可能被网络屏蔽或订阅域名已变更）".to_string();
    }
    if lower.contains("connection refused") || lower.contains("actively refused") {
        return "目标地址拒绝连接（若使用本地代理，请确认对应端口已开启）".to_string();
    }
    if lower.contains("connection reset")
        || lower.contains("forcibly closed")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
    {
        return "网络连接被对方重置或意外中断（可能受到网络干扰）".to_string();
    }
    if lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("certificate")
        || lower.contains("handshake")
        || lower.contains("rustls")
    {
        return "安全连接（TLS）握手失败（可能受到网络拦截或证书异常）".to_string();
    }
    if lower.contains("proxy") {
        return "代理连接失败（请确认本地代理端口及配置正常）".to_string();
    }
    if err.is_connect() {
        return "无法建立网络连接".to_string();
    }
    if err.is_redirect() {
        return "订阅链接重定向次数过多，可能存在循环跳转".to_string();
    }
    if err.is_body() || err.is_decode() {
        return "读取订阅响应内容中断或解码异常".to_string();
    }
    tracing::debug!(error = %raw, "unclassified subscription reqwest error");
    "网络请求失败（请检查网络连接或切换代理后重试）".to_string()
}

fn sanitize_proxy_label(raw_proxy: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw_proxy) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
        }
        parsed.to_string().trim_end_matches('/').to_string()
    } else {
        raw_proxy.trim().to_string()
    }
}

pub(super) fn effective_connect_timeout(timeout: Duration, has_more: bool) -> Duration {
    if has_more {
        Duration::from_secs(6).min(timeout)
    } else {
        timeout
    }
}

pub(super) fn looks_like_non_subscription_json(text: &str) -> bool {
    if !text.starts_with('{') {
        return false;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    !(map.contains_key("outbounds") || map.contains_key("proxies") || map.contains_key("Proxy"))
}

async fn fetch_url_single_attempt(
    parsed_url: &Url,
    timeout: Duration,
    opts: &FetchOptions,
    has_more: bool,
) -> Result<FetchedSubscription, SingleFetchError> {
    let connect_timeout = effective_connect_timeout(timeout, has_more);
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(connect_timeout)
        .user_agent(opts.user_agent.as_str());

    let mut used_proxy: Option<String> = None;
    if opts.no_proxy {
        builder = builder.no_proxy();
    } else if let Some(ref proxy_url) = opts.proxy_url {
        let trimmed_proxy = proxy_url.trim();
        if !trimmed_proxy.is_empty() {
            let proxy = reqwest::Proxy::all(trimmed_proxy).map_err(|e| {
                tracing::debug!(
                    proxy = %sanitize_proxy_label(trimmed_proxy),
                    error = %e,
                    "invalid subscription proxy configuration"
                );
                SingleFetchError::Retryable(format!(
                    "代理地址「{}」配置无效，请检查协议与端口格式",
                    sanitize_proxy_label(trimmed_proxy),
                ))
            })?;
            builder = builder.proxy(proxy);
            used_proxy = Some(trimmed_proxy.to_string());
        }
    }

    let client = builder.build().map_err(|e| {
        tracing::debug!(error = %e, "failed to initialize reqwest client");
        SingleFetchError::Retryable(format!(
            "初始化网络客户端失败：{}",
            format_reqwest_error_zh(&e)
        ))
    })?;
    let mut response = client
        .get(parsed_url.clone())
        .send()
        .await
        .map_err(|e| SingleFetchError::Retryable(format_reqwest_error_zh(&e)))?;

    let status = response.status();
    if !status.is_success() {
        let msg = format_http_status_zh(status);
        let code = status.as_u16();
        if matches!(code, 403 | 407 | 408 | 429 | 500 | 502 | 503 | 504 | 520..=526)
            || (has_more && opts.no_proxy && code == 404)
        {
            return Err(SingleFetchError::Retryable(msg));
        }
        return Err(SingleFetchError::Fatal(CatError::Config(msg)));
    }

    if let Some(content_len) = response.content_length() {
        if content_len > MAX_SUBSCRIPTION_BYTES as u64 {
            return Err(SingleFetchError::Fatal(CatError::Validation(format!(
                "订阅内容过大（{} 字节，超过 16 MiB 上限），已自动中止下载",
                content_len
            ))));
        }
    }

    let userinfo_header = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| SingleFetchError::Retryable(format_reqwest_error_zh(&e)))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
            return Err(SingleFetchError::Fatal(CatError::Validation(
                "订阅响应体积超过 16 MiB 上限，已自动中止下载".to_string(),
            )));
        }
        body.extend_from_slice(&chunk);
    }

    if has_more {
        if body.is_empty() {
            return Err(SingleFetchError::Retryable(
                "订阅返回内容为空（可能受到网络拦截或需切换代理拉取）".to_string(),
            ));
        }
        if let Ok(text_raw) = std::str::from_utf8(&body) {
            let text = text_raw.strip_prefix('\u{FEFF}').unwrap_or(text_raw).trim();
            if text.is_empty() {
                return Err(SingleFetchError::Retryable(
                    "订阅返回内容为空（可能受到网络拦截或需切换代理拉取）".to_string(),
                ));
            }
            if looks_like_html_document(text) {
                return Err(SingleFetchError::Retryable(
                    "订阅链接返回了网页而非节点列表（可能链接已失效、需要登录或被防火墙拦截）"
                        .to_string(),
                ));
            }
            if looks_like_non_subscription_json(text) {
                return Err(SingleFetchError::Retryable(
                    "订阅接口返回了非节点 JSON 响应（可能被防火墙拦截或限制地区访问）"
                        .to_string(),
                ));
            }
        }
    }

    Ok(FetchedSubscription {
        body,
        userinfo_header,
        etag,
        used_proxy,
    })
}

/// Fetch a single remote subscription URL using the provided transport options and default timeout.
pub async fn fetch_subscription_url(
    url: &str,
    opts: &FetchOptions,
) -> CatResult<FetchedSubscription> {
    let normalized_url = normalize_subscription_input_url(url);
    let parsed_url = validate_subscription_http_url(&normalized_url)?;
    match fetch_url_single_attempt(&parsed_url, DEFAULT_SUBSCRIPTION_TIMEOUT, opts, false).await {
        Ok(fetched) => Ok(fetched),
        Err(SingleFetchError::Fatal(err)) => Err(err),
        Err(SingleFetchError::Retryable(reason)) => Err(CatError::Config(reason)),
    }
}

/// Fetch a subscription URL trying `proxy_candidates` in order (`None` = direct with `no_proxy=true`,
/// `Some(proxy)` = via that proxy). Returns on the first successful route; automatically falls back
/// across network timeouts, connection resets, TLS failures, or transient HTTP/HTML blocks.
pub async fn fetch_subscription_url_with_fallback(
    url: &str,
    proxy_candidates: &[Option<String>],
    base_opts: &FetchOptions,
) -> CatResult<FetchedSubscription> {
    let normalized_url = normalize_subscription_input_url(url);
    fetch_subscription_url_with_fallback_timeout(
        &normalized_url,
        DEFAULT_SUBSCRIPTION_TIMEOUT,
        proxy_candidates,
        base_opts,
    )
    .await
}

/// Same as `fetch_subscription_url_with_fallback`, with an explicit per-attempt timeout.
pub async fn fetch_subscription_url_with_fallback_timeout(
    url: &str,
    timeout: Duration,
    proxy_candidates: &[Option<String>],
    base_opts: &FetchOptions,
) -> CatResult<FetchedSubscription> {
    let normalized_url = normalize_subscription_input_url(url);
    let parsed_url = validate_subscription_http_url(&normalized_url)?;

    let mut normalized: Vec<Option<String>> = Vec::with_capacity(proxy_candidates.len().max(1));
    let mut seen_direct = false;
    let mut seen_proxies: HashSet<String> = HashSet::new();
    for candidate in proxy_candidates {
        match candidate {
            None => {
                if !seen_direct {
                    seen_direct = true;
                    normalized.push(None);
                }
            }
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let key = trimmed.to_ascii_lowercase();
                if seen_proxies.insert(key) {
                    normalized.push(Some(trimmed.to_string()));
                }
            }
        }
    }
    if normalized.is_empty() {
        normalized.push(None);
    }

    let total = normalized.len();
    let mut attempts: Vec<(String, String)> = Vec::with_capacity(total);
    for (idx, candidate) in normalized.into_iter().enumerate() {
        let has_more = idx + 1 < total;
        let (label, attempt_opts) = match candidate {
            None => (
                "直连".to_string(),
                FetchOptions {
                    no_proxy: true,
                    proxy_url: None,
                    user_agent: base_opts.user_agent.clone(),
                },
            ),
            Some(proxy) => (
                format!("经代理 {}", sanitize_proxy_label(&proxy)),
                FetchOptions {
                    no_proxy: false,
                    proxy_url: Some(proxy),
                    user_agent: base_opts.user_agent.clone(),
                },
            ),
        };

        match fetch_url_single_attempt(&parsed_url, timeout, &attempt_opts, has_more).await {
            Ok(fetched) => return Ok(fetched),
            Err(SingleFetchError::Fatal(err)) => return Err(err),
            Err(SingleFetchError::Retryable(reason)) => {
                attempts.push((label, reason));
            }
        }
    }

    if attempts.len() == 1 {
        let (label, reason) = &attempts[0];
        return Err(CatError::Config(format!("拉取订阅失败（{label}）：{reason}")));
    }

    let all_html = attempts
        .iter()
        .all(|(_, reason)| reason.contains("返回了网页而非节点列表"));
    if all_html {
        return Err(CatError::Validation(
            "订阅链接返回了网页而非节点列表（可能链接已失效、需要登录或被防火墙拦截）"
                .to_string(),
        ));
    }

    let summary = attempts
        .iter()
        .map(|(label, reason)| format!("{label}：{reason}"))
        .collect::<Vec<_>>()
        .join("；");
    Err(CatError::Config(format!(
        "订阅拉取失败，已依次尝试多条网络路径仍未成功（{summary}）。请检查订阅链接是否有效，或先开启代理后重试"
    )))
}

enum TrafficAttemptOutcome {
    Found(FetchedSubscriptionTraffic),
    NoUserInfo(Option<String>),
    Permanent { status: u16, message: String },
    Retryable(String),
}

async fn fetch_traffic_single_route(
    parsed_url: &Url,
    timeout: Duration,
    opts: &FetchOptions,
    has_more: bool,
) -> TrafficAttemptOutcome {
    let connect_timeout = effective_connect_timeout(timeout, has_more);
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(connect_timeout)
        .user_agent(opts.user_agent.as_str());

    let mut used_proxy: Option<String> = None;
    if opts.no_proxy {
        builder = builder.no_proxy();
    } else if let Some(ref proxy_url) = opts.proxy_url {
        let trimmed_proxy = proxy_url.trim();
        if !trimmed_proxy.is_empty() {
            let proxy = match reqwest::Proxy::all(trimmed_proxy) {
                Ok(p) => p,
                Err(e) => {
                    tracing::debug!(
                        proxy = %sanitize_proxy_label(trimmed_proxy),
                        error = %e,
                        "invalid subscription traffic proxy configuration"
                    );
                    return TrafficAttemptOutcome::Retryable(format!(
                        "代理地址「{}」配置无效，请检查协议与端口格式",
                        sanitize_proxy_label(trimmed_proxy),
                    ));
                }
            };
            builder = builder.proxy(proxy);
            used_proxy = Some(trimmed_proxy.to_string());
        }
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return TrafficAttemptOutcome::Retryable(format!(
                "初始化网络客户端失败：{}",
                format_reqwest_error_zh(&e)
            ));
        }
    };

    // Phase 1: Lightweight HEAD (0-byte body)
    match client.head(parsed_url.clone()).send().await {
        Ok(response) => {
            let status = response.status();
            let header_val = response
                .headers()
                .get("subscription-userinfo")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            drop(response);

            if status.is_success() {
                if let Some(ref raw) = header_val {
                    if let Some(userinfo) = parse_userinfo_header(raw) {
                        return TrafficAttemptOutcome::Found(FetchedSubscriptionTraffic {
                            userinfo: Some(userinfo),
                            userinfo_header: header_val,
                            used_proxy,
                            used_get_fallback: false,
                        });
                    }
                }
            } else {
                let code = status.as_u16();
                if !matches!(code, 400 | 401 | 403 | 404 | 405 | 410 | 501) {
                    return TrafficAttemptOutcome::Retryable(format_http_status_zh(status));
                }
            }
        }
        Err(e) => {
            return TrafficAttemptOutcome::Retryable(format_reqwest_error_zh(&e));
        }
    }

    // Phase 2: Header-only GET fallback on the SAME route — read headers and immediately drop
    // response without reading or parsing any response body.
    let response = match client.get(parsed_url.clone()).send().await {
        Ok(r) => r,
        Err(e) => return TrafficAttemptOutcome::Retryable(format_reqwest_error_zh(&e)),
    };
    let status = response.status();
    let header_val = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let content_type_is_html = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false);
    // Explicitly drop response immediately so zero body bytes are buffered or parsed.
    drop(response);

    if status.is_success() {
        if let Some(ref raw) = header_val {
            if let Some(userinfo) = parse_userinfo_header(raw) {
                return TrafficAttemptOutcome::Found(FetchedSubscriptionTraffic {
                    userinfo: Some(userinfo),
                    userinfo_header: header_val,
                    used_proxy,
                    used_get_fallback: true,
                });
            }
        }
        // An HTML page (captive portal, regional block page, CF challenge) without a valid
        // Subscription-Userinfo header is NEVER a valid headerless subscription; treat it as
        // retryable/transient so direct-only attempts never lock out auto-refresh for 12h.
        if content_type_is_html {
            return TrafficAttemptOutcome::Retryable(
                "订阅链接返回了网页响应且缺少流量头（可能被拦截或需经代理拉取）".to_string(),
            );
        }
        if has_more {
            return TrafficAttemptOutcome::Retryable(
                "当前路径响应缺少 Subscription-Userinfo 流量头（将尝试下一条路径）".to_string(),
            );
        }
        return TrafficAttemptOutcome::NoUserInfo(used_proxy);
    }

    let code = status.as_u16();
    let msg = format_http_status_zh(status);
    match code {
        401 | 404 | 410 => {
            // Confirm 401/404/410 as permanent only when verified via proxy; a direct-only
            // failure without proxy may be regional interception / captive portal and stays
            // transient so starting the proxy core clears backoff and re-verifies automatically.
            if !opts.no_proxy {
                TrafficAttemptOutcome::Permanent {
                    status: code,
                    message: msg,
                }
            } else {
                TrafficAttemptOutcome::Retryable(msg)
            }
        }
        _ => TrafficAttemptOutcome::Retryable(msg),
    }
}

/// Lightweight traffic-only subscription probe that strictly NEVER reads or parses proxy nodes:
/// - Tries each candidate route in order (direct / local proxy).
/// - Sends `HEAD` first (0-byte body). If `HEAD` returns `400/401/403/404/405/410/501` or `2xx`
///   without a valid `Subscription-Userinfo` header, falls back to a header-only `GET` on the same
///   route and drops the response immediately without reading the body.
/// - Distinguishes permanent auth/gone errors (`401/410`, proxy-confirmed `404`), valid `NoUserInfo`,
///   and transient / direct-only failures so callers can apply safe backoff without locking direct 403s.
pub async fn fetch_subscription_traffic_only_with_fallback(
    url: &str,
    timeout: Duration,
    proxy_candidates: &[Option<String>],
    base_opts: &FetchOptions,
) -> Result<FetchedSubscriptionTraffic, TrafficFetchError> {
    let normalized_url = normalize_subscription_input_url(url);
    let parsed_url = validate_subscription_http_url(&normalized_url)
        .map_err(|e| TrafficFetchError::InvalidInput {
            message: e.to_string(),
        })?;

    let mut normalized: Vec<Option<String>> = Vec::with_capacity(proxy_candidates.len().max(1));
    let mut seen_direct = false;
    let mut seen_proxies: HashSet<String> = HashSet::new();
    for candidate in proxy_candidates {
        match candidate {
            None => {
                if !seen_direct {
                    seen_direct = true;
                    normalized.push(None);
                }
            }
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let key = trimmed.to_ascii_lowercase();
                if seen_proxies.insert(key) {
                    normalized.push(Some(trimmed.to_string()));
                }
            }
        }
    }
    if normalized.is_empty() {
        normalized.push(None);
    }

    let has_any_proxy = normalized.iter().any(Option::is_some);
    let total = normalized.len();
    let mut attempts: Vec<(String, String)> = Vec::with_capacity(total);
    let mut saw_no_userinfo: Option<Option<String>> = None;
    let mut saw_permanent: Option<(u16, String)> = None;

    for (idx, candidate) in normalized.into_iter().enumerate() {
        let has_more = idx + 1 < total;
        let (label, attempt_opts) = match candidate {
            None => (
                "直连".to_string(),
                FetchOptions {
                    no_proxy: true,
                    proxy_url: None,
                    user_agent: base_opts.user_agent.clone(),
                },
            ),
            Some(proxy) => (
                format!("经代理 {}", sanitize_proxy_label(&proxy)),
                FetchOptions {
                    no_proxy: false,
                    proxy_url: Some(proxy),
                    user_agent: base_opts.user_agent.clone(),
                },
            ),
        };

        match fetch_traffic_single_route(&parsed_url, timeout, &attempt_opts, has_more).await {
            TrafficAttemptOutcome::Found(fetched) => return Ok(fetched),
            TrafficAttemptOutcome::Permanent { status, message } => {
                saw_permanent = Some((status, message));
                break;
            }
            TrafficAttemptOutcome::NoUserInfo(used_proxy) => {
                saw_no_userinfo = Some(used_proxy);
            }
            TrafficAttemptOutcome::Retryable(reason) => {
                attempts.push((label, reason));
            }
        }
    }

    if let Some((status, message)) = saw_permanent {
        return Err(TrafficFetchError::PermanentAuthOrGone { status, message });
    }
    if let Some(used_proxy) = saw_no_userinfo {
        return Err(TrafficFetchError::NoUserInfo {
            message: "该订阅未返回流量统计头（无 Subscription-Userinfo）".to_string(),
            used_proxy,
        });
    }

    let message = if attempts.len() == 1 {
        let (label, reason) = &attempts[0];
        format!("同步流量失败（{label}）：{reason}")
    } else {
        let summary = attempts
            .iter()
            .map(|(label, reason)| format!("{label}：{reason}"))
            .collect::<Vec<_>>()
            .join("；");
        format!("同步流量失败，已尝试多条路径仍未成功（{summary}）")
    };
    Err(TrafficFetchError::Transient {
        message,
        direct_only: !has_any_proxy,
    })
}

fn parse_retry_after_seconds(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs.clamp(1, 86_400));
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(raw) {
        let delta = dt.signed_duration_since(chrono::Utc::now()).num_seconds();
        if delta > 0 {
            return Some((delta as u64).min(86_400));
        }
    }
    None
}

/// Conservative single-shot `HEAD`-only subscription metadata check for event-driven quota
/// refreshes:
/// - Sends at most ONE `HEAD` request over ONE authorized route (`proxy` or direct) with zero
///   response-body reading, zero `GET` fallback, and zero multi-route retries;
/// - Immediately stops on `401 / 403 / 407 / 429` (returning any server-supplied `Retry-After`
///   seconds and marking `direct_only = false` so direct-clear events cannot shorten rate limits);
/// - Returns `NoUserInfo` when a 2xx response lacks `Subscription-Userinfo` (never fabricating
///   exhaustion).
pub async fn fetch_subscription_traffic_single_head_conservative(
    url: &str,
    timeout: Duration,
    proxy: Option<&str>,
    base_opts: &FetchOptions,
) -> (Result<FetchedSubscriptionTraffic, TrafficFetchError>, Option<u64>) {
    let normalized_url = normalize_subscription_input_url(url);
    let parsed_url = match validate_subscription_http_url(&normalized_url) {
        Ok(u) => u,
        Err(e) => {
            return (
                Err(TrafficFetchError::InvalidInput {
                    message: e.to_string(),
                }),
                None,
            );
        }
    };

    let ua_trimmed = base_opts.user_agent.trim();
    let ua = if ua_trimmed.is_empty() {
        super::DEFAULT_SUBSCRIPTION_USER_AGENT
    } else {
        ua_trimmed
    };

    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .user_agent(ua)
        .redirect(reqwest::redirect::Policy::limited(5));

    let mut used_proxy: Option<String> = None;
    match proxy.map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            builder = builder.no_proxy();
        }
        Some(proxy_url) => match reqwest::Proxy::all(proxy_url) {
            Ok(p) => {
                builder = builder.proxy(p);
                used_proxy = Some(proxy_url.to_string());
            }
            Err(e) => {
                return (
                    Err(TrafficFetchError::Transient {
                        message: format!("代理配置无效：{e}"),
                        direct_only: false,
                    }),
                    None,
                );
            }
        },
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return (
                Err(TrafficFetchError::Transient {
                    message: format!("初始化网络客户端失败：{}", format_reqwest_error_zh(&e)),
                    direct_only: used_proxy.is_none(),
                }),
                None,
            );
        }
    };

    let response = match client.head(parsed_url).send().await {
        Ok(r) => r,
        Err(e) => {
            return (
                Err(TrafficFetchError::Transient {
                    message: format!("按需流量核验请求失败：{}", format_reqwest_error_zh(&e)),
                    direct_only: used_proxy.is_none(),
                }),
                None,
            );
        }
    };

    let status = response.status();
    let retry_after_secs = parse_retry_after_seconds(response.headers());
    let header_val = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let content_type_is_html = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false);
    drop(response);

    if status.is_success() {
        if let Some(ref raw) = header_val
            && let Some(userinfo) = parse_userinfo_header(raw)
        {
            return (
                Ok(FetchedSubscriptionTraffic {
                    userinfo: Some(userinfo),
                    userinfo_header: header_val,
                    used_proxy,
                    used_get_fallback: false,
                }),
                None,
            );
        }
        if content_type_is_html {
            return (
                Err(TrafficFetchError::Transient {
                    message: "按需流量核验收到网页响应（未含流量头）".to_string(),
                    direct_only: used_proxy.is_none(),
                }),
                retry_after_secs,
            );
        }
        return (
            Err(TrafficFetchError::NoUserInfo {
                message: "按需 HEAD 未返回流量统计头，交由常规周期刷新处理".to_string(),
                used_proxy,
            }),
            None,
        );
    }

    let code = status.as_u16();
    let msg = format_http_status_zh(status);
    match code {
        401 | 410 => (
            Err(if used_proxy.is_some() {
                TrafficFetchError::PermanentAuthOrGone {
                    status: code,
                    message: msg,
                }
            } else {
                TrafficFetchError::Transient {
                    message: msg,
                    direct_only: false,
                }
            }),
            retry_after_secs,
        ),
        403 | 407 | 429 => (
            Err(TrafficFetchError::Transient {
                message: msg,
                direct_only: false,
            }),
            retry_after_secs,
        ),
        _ => (
            Err(TrafficFetchError::Transient {
                message: msg,
                direct_only: used_proxy.is_none(),
            }),
            retry_after_secs,
        ),
    }
}

/// Fetch and parse a subscription using default options (`no_proxy = true`).
pub async fn fetch_and_parse_subscription(
    sub: &SubscriptionRecord,
    timeout: Duration,
) -> CatResult<ParsedSubscription> {
    fetch_and_parse_subscription_with_options(sub, timeout, &FetchOptions::default()).await
}

/// Fetch and parse a subscription with explicit transport options.
///
/// Strict refresh protection guarantees:
/// - Non-2xx HTTP status returns `Err`
/// - Network / read timeout returns `Err`
/// - Payload exceeding `MAX_SUBSCRIPTION_BYTES` (16 MiB) aborts streaming read and returns `Err`
/// - Malformed YAML/JSON, HTML error pages, or HTTP 200 with 0 valid nodes returns `Err`
pub async fn fetch_and_parse_subscription_with_options(
    sub: &SubscriptionRecord,
    timeout: Duration,
    opts: &FetchOptions,
) -> CatResult<ParsedSubscription> {
    if sub.id.trim().is_empty() {
        return Err(CatError::Validation("订阅标识不能为空".to_string()));
    }

    let source = sub.url_or_cmd.trim();
    if source.is_empty() {
        return Err(CatError::Validation(
            "订阅链接或路径不能为空".to_string(),
        ));
    }

    if sub.kind == SubscriptionKind::Migrated || source.eq_ignore_ascii_case("local://migrated") {
        return Err(CatError::Validation(
            "只读迁移快照不含远端订阅链接，请先绑定订阅地址后再刷新".to_string(),
        ));
    }

    if sub.kind == SubscriptionKind::File {
        return read_local_subscription_file(&sub.id, source);
    }

    let normalized_url = normalize_subscription_input_url(source);
    let parsed_url = validate_subscription_http_url(&normalized_url)?;
    let fetched = match fetch_url_single_attempt(&parsed_url, timeout, opts, false).await {
        Ok(f) => f,
        Err(SingleFetchError::Fatal(err)) => return Err(err),
        Err(SingleFetchError::Retryable(reason)) => return Err(CatError::Config(reason)),
    };
    fetched.parse(&sub.id)
}

fn should_retry_subscription_with_compat_ua(err: &CatError) -> bool {
    match err {
        CatError::Validation(msg) => {
            msg.contains("proxies 为空")
                || msg.contains("缺少 proxies")
                || msg.contains("未找到任何可用节点")
                || msg.contains("未找到任何可用的代理节点")
                || msg.contains("未解析到任何有效节点")
                || msg.contains("返回内容为空")
                || msg.contains("返回了网页而非节点列表")
        }
        CatError::Config(msg) => {
            msg.contains("HTTP 403")
                || msg.contains("返回内容为空")
                || msg.contains("返回了网页而非节点列表")
        }
        _ => false,
    }
}

fn build_compat_fallback_user_agents(primary_ua: &str) -> Vec<&'static str> {
    let primary_lower = primary_ua.trim().to_ascii_lowercase();
    COMPAT_FALLBACK_USER_AGENTS
        .iter()
        .copied()
        .filter(|ua| {
            let candidate_lower = ua.to_ascii_lowercase();
            candidate_lower != primary_lower && !primary_lower.contains(&candidate_lower)
        })
        .collect()
}

/// Fetch and parse a subscription trying `proxy_candidates` in order (direct / local proxy / system proxy),
/// and returning `(parsed, used_proxy, fallback_user_agent_used)`.
///
/// If the primary User-Agent yields a valid HTTP response whose parsed node list is empty (e.g.
/// panels filtering out AnyTLS/VLESS nodes for unrecognized Clash UAs and returning `proxies: []`),
/// automatically retries with standard compatibility User-Agents (`FlClash`, `clash.meta`, `v2rayN`).
/// If all fallbacks fail, returns the primary error so exact diagnostics are preserved.
pub async fn fetch_and_parse_subscription_with_fallback_meta(
    sub: &SubscriptionRecord,
    timeout: Duration,
    proxy_candidates: &[Option<String>],
    base_opts: &FetchOptions,
) -> CatResult<(ParsedSubscription, Option<String>, Option<String>)> {
    if sub.id.trim().is_empty() {
        return Err(CatError::Validation("订阅标识不能为空".to_string()));
    }
    let source = sub.url_or_cmd.trim();
    if source.is_empty() {
        return Err(CatError::Validation("订阅链接或路径不能为空".to_string()));
    }
    if sub.kind == SubscriptionKind::Migrated || source.eq_ignore_ascii_case("local://migrated") {
        return Err(CatError::Validation(
            "只读迁移快照不含远端订阅链接，请先绑定订阅地址后再刷新".to_string(),
        ));
    }

    if sub.kind == SubscriptionKind::File {
        let parsed = read_local_subscription_file(&sub.id, source)?;
        return Ok((parsed, None, None));
    }
    let normalized_url = normalize_subscription_input_url(source);
    let primary_res: CatResult<(ParsedSubscription, Option<String>)> = match
        fetch_subscription_url_with_fallback_timeout(
            &normalized_url,
            timeout,
            proxy_candidates,
            base_opts,
        )
        .await
    {
        Ok(fetched) => {
            let used_proxy = fetched.used_proxy.clone();
            fetched.parse(&sub.id).map(|parsed| (parsed, used_proxy))
        }
        Err(err) => Err(err),
    };

    match primary_res {
        Ok((parsed, used_proxy)) => Ok((parsed, used_proxy, None)),
        Err(primary_err) => {
            if !should_retry_subscription_with_compat_ua(&primary_err) {
                return Err(primary_err);
            }
            for fallback_ua in build_compat_fallback_user_agents(&base_opts.user_agent) {
                let mut alt_opts = base_opts.clone();
                alt_opts.user_agent = fallback_ua.to_string();
                let Ok(fetched) = fetch_subscription_url_with_fallback_timeout(
                    &normalized_url,
                    timeout,
                    proxy_candidates,
                    &alt_opts,
                )
                .await
                else {
                    continue;
                };
                let used_proxy = fetched.used_proxy.clone();
                if let Ok(parsed) = fetched.parse(&sub.id) {
                    if !parsed.nodes.is_empty() {
                        return Ok((parsed, used_proxy, Some(fallback_ua.to_string())));
                    }
                }
            }
            Err(primary_err)
        }
    }
}

/// Fetch and parse a subscription trying `proxy_candidates` in order (direct / local proxy / system proxy).
pub async fn fetch_and_parse_subscription_with_fallback(
    sub: &SubscriptionRecord,
    timeout: Duration,
    proxy_candidates: &[Option<String>],
    base_opts: &FetchOptions,
) -> CatResult<ParsedSubscription> {
    let (parsed, _, _) = fetch_and_parse_subscription_with_fallback_meta(
        sub,
        timeout,
        proxy_candidates,
        base_opts,
    )
    .await?;
    Ok(parsed)
}

pub(super) fn read_local_subscription_file(sub_id: &str, source: &str) -> CatResult<ParsedSubscription> {
    let path_buf = if source.starts_with("file://") {
        let parsed = Url::parse(source).map_err(|e| {
            tracing::debug!(error = %e, "local subscription file:// URL parse failed");
            CatError::Validation("本地文件地址格式不正确，请确认路径是否完整有效".to_string())
        })?;
        parsed
            .to_file_path()
            .map_err(|_| CatError::Validation("无法将 file:// 地址转换为本机文件路径".into()))?
    } else {
        Path::new(source).to_path_buf()
    };

    if !path_buf.is_file() {
        return Err(CatError::NotFound(format!(
            "找不到本地订阅文件：{}",
            path_buf.display()
        )));
    }

    let meta = std::fs::metadata(&path_buf)?;
    if meta.len() > MAX_SUBSCRIPTION_BYTES as u64 {
        return Err(CatError::Validation(format!(
            "本地订阅文件过大（{} 字节，超过 16 MiB 上限）",
            meta.len()
        )));
    }

    let raw = std::fs::read(&path_buf)?;
    parse_subscription_payload(sub_id, &raw, None)
}

// ============================================================================
// Two-stage serde_yaml_ng parsing (with anchor merge) & Clash / sing-box extraction
// ============================================================================
