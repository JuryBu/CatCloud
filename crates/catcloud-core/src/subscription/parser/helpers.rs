use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use url::Url;

pub(crate) fn looks_like_html_document(text: &str) -> bool {
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let prefix_end = trimmed
        .char_indices()
        .nth(1024)
        .map(|(idx, _)| idx)
        .unwrap_or(trimmed.len());
    let head_lower = trimmed[..prefix_end].to_ascii_lowercase();
    if head_lower.starts_with("<!doctype html")
        || head_lower.starts_with("<html")
        || head_lower.starts_with("<head")
        || head_lower.starts_with("<body")
        || (head_lower.starts_with("<?xml")
            && (head_lower.contains("<html") || head_lower.contains("<body")))
    {
        return true;
    }
    head_lower.contains("<!doctype html")
        || (head_lower.contains("<html")
            && (head_lower.contains("<head")
                || head_lower.contains("<body")
                || head_lower.contains("<title")
                || head_lower.contains("</html>")))
}

pub(crate) fn looks_like_uri_list(text: &str) -> bool {
    let mut non_empty = 0usize;
    let mut uri_hits = 0usize;
    for line in text.lines().take(64) {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        non_empty += 1;
        if has_supported_uri_scheme(t) {
            uri_hits += 1;
        }
    }
    non_empty > 0 && uri_hits > 0 && !looks_like_clash_yaml(text)
}

pub(crate) fn looks_like_clash_yaml(text: &str) -> bool {
    for line in text.lines().take(128) {
        let trimmed = line.trim_start();
        if trimmed.starts_with("proxies:")
            || trimmed.starts_with("Proxy:")
            || trimmed.starts_with("proxy-groups:")
            || trimmed.starts_with("rules:")
            || trimmed.starts_with("mixed-port:")
            || trimmed.starts_with("external-controller:")
            || trimmed.starts_with("prepend-rules:")
            || trimmed.starts_with("append-rules:")
        {
            return true;
        }
    }
    false
}

pub(crate) fn has_supported_uri_scheme(line: &str) -> bool {
    let Some((scheme, _)) = line.split_once("://") else {
        return false;
    };
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "vless" | "vmess" | "trojan" | "ss" | "hy2" | "hysteria2" | "tuic" | "anytls"
    )
}

pub(crate) fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 4 {
        return None;
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&compact) {
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
    }

    // Retry after normalizing padding when upstream omits trailing '='
    let unpadded = compact.trim_end_matches('=');
    for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(unpadded) {
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
    }
    None
}

pub(crate) fn contains_ascii_token(haystack_upper: &str, token: &str) -> bool {
    let bytes = haystack_upper.as_bytes();
    for (start, _) in haystack_upper.match_indices(token) {
        let end = start + token.len();
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphabetic();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphabetic();
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

pub(super) fn extract_host(url: &Url) -> Result<String, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "节点链接缺少服务器地址".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if host.is_empty() {
        return Err("节点链接中的服务器地址为空".to_string());
    }
    Ok(host.to_string())
}

pub(super) fn extract_fragment_name(url: &Url, protocol: &str, server: &str, port: u16) -> String {
    url.fragment()
        .map(percent_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{protocol}-{server}:{port}"))
}

pub(super) fn collect_query_params(url: &Url) -> Vec<(String, String)> {
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

pub(super) fn query_get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

pub(super) fn query_bool(params: &[(String, String)], key: &str) -> Option<bool> {
    let val = query_get(params, key)?.trim().to_ascii_lowercase();
    match val.as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub(super) fn query_skip_cert_verify(params: &[(String, String)]) -> Option<bool> {
    query_bool(params, "allowInsecure")
        .or_else(|| query_bool(params, "allow_insecure"))
        .or_else(|| query_bool(params, "insecure"))
        .or_else(|| query_bool(params, "skip-cert-verify"))
        .or_else(|| query_bool(params, "skip_cert_verify"))
}

pub(super) fn json_bool_flexible(val: Option<&serde_json::Value>) -> Option<bool> {
    let v = val?;
    if let Some(b) = v.as_bool() {
        return Some(b);
    }
    if let Some(n) = v.as_u64() {
        return Some(n != 0);
    }
    if let Some(s) = v.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        };
    }
    None
}

pub(super) fn split_host_port(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| "IPv6 地址缺少闭合括号或端口".to_string())?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("节点端口无效（{port_part}）"))?;
        if host.is_empty() || port == 0 {
            return Err("IPv6 服务器地址或端口无效".to_string());
        }
        Ok((host.to_string(), port))
    } else {
        let (host, port_part) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| "节点地址缺少 `:端口` 部分".to_string())?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("节点端口无效（{port_part}）"))?;
        if host.is_empty() || port == 0 {
            return Err("服务器地址或端口无效".to_string());
        }
        Ok((host.to_string(), port))
    }
}

pub(crate) fn json_to_u16(val: &serde_json::Value) -> Option<u16> {
    if let Some(u) = val.as_u64() {
        u16::try_from(u).ok()
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<u16>().ok()
    } else {
        None
    }
}

pub(crate) fn json_to_u64(val: &serde_json::Value) -> Option<u64> {
    if let Some(u) = val.as_u64() {
        Some(u)
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<u64>().ok()
    } else {
        None
    }
}

pub(super) fn parse_nonneg_u64(raw: &str) -> Option<u64> {
    if let Ok(v) = raw.parse::<u64>() {
        return Some(v);
    }
    let f = raw.parse::<f64>().ok()?;
    if f.is_finite() && f >= 0.0 && f <= u64::MAX as f64 {
        Some(f.round() as u64)
    } else {
        None
    }
}

pub(super) fn parse_i64_flexible(raw: &str) -> Option<i64> {
    if let Ok(v) = raw.parse::<i64>() {
        return Some(v);
    }
    let f = raw.parse::<f64>().ok()?;
    if f.is_finite() && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
        Some(f.round() as i64)
    } else {
        None
    }
}

pub(super) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'%' && idx + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[idx + 1]), hex_val(bytes[idx + 2])) {
                out.push((hi << 4) | lo);
                idx += 3;
                continue;
            }
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn non_empty_str(val: Option<&serde_json::Value>) -> Option<&str> {
    val.and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}
