use super::helpers::{
    collect_query_params, extract_fragment_name, extract_host, json_bool_flexible, percent_decode,
    query_bool, query_get, query_skip_cert_verify, split_host_port,
};
use super::{
    build_proxy_node, decode_base64_flexible, has_supported_uri_scheme, json_to_u16, json_to_u64,
};
use crate::models::ProxyNode;
use std::collections::HashSet;
use url::Url;

pub(super) fn parse_uri_lines(sub_id: &str, text: &str) -> (Vec<ProxyNode>, Vec<String>) {
    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    let mut used_ids = HashSet::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !has_supported_uri_scheme(line) {
            warnings.push(format!(
                "已跳过第 {} 行：暂不支持的协议或非节点链接",
                line_no + 1
            ));
            continue;
        }
        match parse_proxy_uri_line(sub_id, line, &mut used_ids) {
            Ok(node) => nodes.push(node),
            Err(err) => warnings.push(format!("已跳过第 {} 行：{err}", line_no + 1)),
        }
    }

    (nodes, warnings)
}

/// Parse a single proxy share URI into a normalized `ProxyNode`.
pub(crate) fn parse_proxy_uri_line(
    sub_id: &str,
    line: &str,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let trimmed = line.trim();
    let Some((raw_scheme, _)) = trimmed.split_once("://") else {
        return Err("节点链接缺少协议前缀（例如 vless://、trojan://）".to_string());
    };
    match raw_scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless_uri(sub_id, trimmed, used_ids),
        "vmess" => parse_vmess_uri(sub_id, trimmed, used_ids),
        "trojan" => parse_trojan_uri(sub_id, trimmed, used_ids),
        "ss" => parse_ss_uri(sub_id, trimmed, used_ids),
        "hy2" | "hysteria2" => parse_hysteria2_uri(sub_id, trimmed, used_ids),
        "tuic" => parse_tuic_uri(sub_id, trimmed, used_ids),
        "anytls" => parse_anytls_uri(sub_id, trimmed, used_ids),
        other => Err(format!("暂不支持的节点协议「{other}」")),
    }
}

fn parse_vless_uri(
    sub_id: &str,
    uri: &str,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let parsed = Url::parse(uri).map_err(|e| {
        tracing::debug!(error = %e, "vless URI parse failed");
        "VLESS 节点链接格式有误，请检查地址与端口是否完整".to_string()
    })?;
    let uuid = percent_decode(parsed.username());
    if uuid.is_empty() {
        return Err("VLESS 节点链接缺少 UUID".to_string());
    }
    let server = extract_host(&parsed)?;
    let port = parsed.port().unwrap_or(443);
    if port == 0 {
        return Err("VLESS 节点链接端口无效（不能为 0）".to_string());
    }
    let name = extract_fragment_name(&parsed, "vless", &server, port);

    let params = collect_query_params(&parsed);
    let security = query_get(&params, "security")
        .unwrap_or("")
        .to_ascii_lowercase();
    let tls = matches!(security.as_str(), "tls" | "reality" | "xtls")
        || query_bool(&params, "tls").unwrap_or(false)
        || (security.is_empty() && port == 443);

    let mut cfg = serde_json::Map::new();
    cfg.insert("name".into(), serde_json::json!(name));
    cfg.insert("type".into(), serde_json::json!("vless"));
    cfg.insert("server".into(), serde_json::json!(server));
    cfg.insert("port".into(), serde_json::json!(port));
    cfg.insert("uuid".into(), serde_json::json!(uuid));
    cfg.insert("tls".into(), serde_json::json!(tls));
    cfg.insert("udp".into(), serde_json::json!(true));

    if let Some(sni) = query_get(&params, "sni").or_else(|| query_get(&params, "servername")) {
        if !sni.is_empty() {
            cfg.insert("servername".into(), serde_json::json!(sni));
        }
    }
    if let Some(flow) = query_get(&params, "flow") {
        if !flow.is_empty() {
            cfg.insert("flow".into(), serde_json::json!(flow));
        }
    }
    if let Some(fp) = query_get(&params, "fp") {
        if !fp.is_empty() {
            cfg.insert("client-fingerprint".into(), serde_json::json!(fp));
        }
    }
    if let Some(skip) = query_skip_cert_verify(&params) {
        cfg.insert("skip-cert-verify".into(), serde_json::json!(skip));
    }
    if let Some(alpn) = query_get(&params, "alpn") {
        let list: Vec<String> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if !list.is_empty() {
            cfg.insert("alpn".into(), serde_json::json!(list));
        }
    }

    if security == "reality" || query_get(&params, "pbk").is_some() {
        let mut reality = serde_json::Map::new();
        if let Some(pbk) = query_get(&params, "pbk") {
            reality.insert("public-key".into(), serde_json::json!(pbk));
        }
        if let Some(sid) = query_get(&params, "sid") {
            reality.insert("short-id".into(), serde_json::json!(sid));
        }
        if !reality.is_empty() {
            cfg.insert("reality-opts".into(), serde_json::Value::Object(reality));
        }
    }

    apply_transport_params(&mut cfg, &params);

    Ok(build_proxy_node(
        sub_id,
        name,
        "vless".to_string(),
        server,
        port,
        serde_json::Value::Object(cfg),
        used_ids,
    ))
}

fn parse_vmess_uri(
    sub_id: &str,
    uri: &str,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let raw_body = uri
        .get(8..)
        .ok_or_else(|| "VMess 节点链接格式不完整".to_string())?
        .trim();

    // Strip optional trailing `#remark` before Base64 decoding (some panels append `#节点名`).
    let (body_no_frag, frag_remark) = match raw_body.split_once('#') {
        Some((b, f)) => {
            let decoded = percent_decode(f).trim().to_string();
            (b.trim(), (!decoded.is_empty()).then_some(decoded))
        }
        None => (raw_body, None),
    };

    // Standard V2RayN vmess://base64(json)[#remark]
    if let Some(decoded) = decode_base64_flexible(body_no_frag) {
        if let Ok(json_str) = std::str::from_utf8(&decoded) {
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(json_str)
            {
                let server = map
                    .get("add")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "VMess 节点缺少服务器地址（add）".to_string())?
                    .to_string();
                let port = map
                    .get("port")
                    .and_then(json_to_u16)
                    .filter(|&p| p > 0)
                    .ok_or_else(|| "VMess 节点缺少有效端口（port）".to_string())?;
                let uuid = map
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "VMess 节点缺少 UUID（id）".to_string())?
                    .to_string();
                let name = map
                    .get("ps")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .or_else(|| frag_remark.clone())
                    .unwrap_or_else(|| format!("vmess-{server}:{port}"));
                let alter_id = map.get("aid").and_then(json_to_u64).unwrap_or(0);
                let cipher = map
                    .get("scy")
                    .or_else(|| map.get("cipher"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("auto");
                let tls_str = map
                    .get("tls")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let tls = tls_str.eq_ignore_ascii_case("tls")
                    || tls_str.eq_ignore_ascii_case("true")
                    || map
                        .get("tls")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);

                let mut cfg = serde_json::Map::new();
                cfg.insert("name".into(), serde_json::json!(name));
                cfg.insert("type".into(), serde_json::json!("vmess"));
                cfg.insert("server".into(), serde_json::json!(server));
                cfg.insert("port".into(), serde_json::json!(port));
                cfg.insert("uuid".into(), serde_json::json!(uuid));
                cfg.insert("alterId".into(), serde_json::json!(alter_id));
                cfg.insert("cipher".into(), serde_json::json!(cipher));
                cfg.insert("tls".into(), serde_json::json!(tls));
                cfg.insert("udp".into(), serde_json::json!(true));

                if let Some(sni) = map
                    .get("sni")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    cfg.insert("servername".into(), serde_json::json!(sni));
                }
                if let Some(fp) = map
                    .get("fp")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    cfg.insert("client-fingerprint".into(), serde_json::json!(fp));
                }
                if let Some(skip) = json_bool_flexible(
                    map.get("skip-cert-verify")
                        .or_else(|| map.get("allowInsecure"))
                        .or_else(|| map.get("allow_insecure"))
                        .or_else(|| map.get("insecure")),
                ) {
                    cfg.insert("skip-cert-verify".into(), serde_json::json!(skip));
                }

                let net = map
                    .get("net")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "tcp".to_string());
                if net != "tcp" && !net.is_empty() {
                    cfg.insert("network".into(), serde_json::json!(net));
                }

                let path = map
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let host = map
                    .get("host")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                if net == "ws" {
                    let mut ws_opts = serde_json::Map::new();
                    if let Some(p) = path {
                        ws_opts.insert("path".into(), serde_json::json!(p));
                    }
                    if let Some(h) = host {
                        ws_opts.insert("headers".into(), serde_json::json!({ "Host": h }));
                    }
                    if !ws_opts.is_empty() {
                        cfg.insert("ws-opts".into(), serde_json::Value::Object(ws_opts));
                    }
                } else if net == "grpc" {
                    if let Some(p) = path {
                        cfg.insert(
                            "grpc-opts".into(),
                            serde_json::json!({ "grpc-service-name": p }),
                        );
                    }
                }

                return Ok(build_proxy_node(
                    sub_id,
                    name,
                    "vmess".to_string(),
                    server,
                    port,
                    serde_json::Value::Object(cfg),
                    used_ids,
                ));
            }
        }
    }

    // Fallback URL-style vmess://uuid@host:port?...#name
    let parsed = Url::parse(uri).map_err(|e| {
        tracing::debug!(error = %e, "vmess URI parse failed");
        "VMess 节点链接格式有误，请检查编码或地址格式".to_string()
    })?;
    let uuid = percent_decode(parsed.username());
    if uuid.is_empty() {
        return Err("VMess 节点链接缺少 UUID".to_string());
    }
    let server = extract_host(&parsed)?;
    let port = parsed.port().unwrap_or(443);
    if port == 0 {
        return Err("VMess 节点链接端口无效（不能为 0）".to_string());
    }
    let name = extract_fragment_name(&parsed, "vmess", &server, port);
    let params = collect_query_params(&parsed);
    let tls = query_get(&params, "security")
        .is_some_and(|s| s.eq_ignore_ascii_case("tls"))
        || query_bool(&params, "tls").unwrap_or(false);

    let mut cfg = serde_json::Map::new();
    cfg.insert("name".into(), serde_json::json!(name));
    cfg.insert("type".into(), serde_json::json!("vmess"));
    cfg.insert("server".into(), serde_json::json!(server));
    cfg.insert("port".into(), serde_json::json!(port));
    cfg.insert("uuid".into(), serde_json::json!(uuid));
    cfg.insert("alterId".into(), serde_json::json!(0));
    cfg.insert("cipher".into(), serde_json::json!("auto"));
    cfg.insert("tls".into(), serde_json::json!(tls));
    cfg.insert("udp".into(), serde_json::json!(true));
    if let Some(sni) = query_get(&params, "sni") {
        if !sni.is_empty() {
            cfg.insert("servername".into(), serde_json::json!(sni));
        }
    }
    if let Some(skip) = query_skip_cert_verify(&params) {
        cfg.insert("skip-cert-verify".into(), serde_json::json!(skip));
    }
    apply_transport_params(&mut cfg, &params);

    Ok(build_proxy_node(
        sub_id,
        name,
        "vmess".to_string(),
        server,
        port,
        serde_json::Value::Object(cfg),
        used_ids,
    ))
}

fn parse_trojan_uri(
    sub_id: &str,
    uri: &str,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let parsed = Url::parse(uri).map_err(|e| {
        tracing::debug!(error = %e, "trojan URI parse failed");
        "Trojan 节点链接格式有误，请检查地址与端口是否完整".to_string()
    })?;
    let password = percent_decode(parsed.username());
    if password.is_empty() {
        return Err("Trojan 节点链接缺少密码".to_string());
    }
    let server = extract_host(&parsed)?;
    let port = parsed.port().unwrap_or(443);
    if port == 0 {
        return Err("Trojan 节点链接端口无效（不能为 0）".to_string());
    }
    let name = extract_fragment_name(&parsed, "trojan", &server, port);
    let params = collect_query_params(&parsed);

    let mut cfg = serde_json::Map::new();
    cfg.insert("name".into(), serde_json::json!(name));
    cfg.insert("type".into(), serde_json::json!("trojan"));
    cfg.insert("server".into(), serde_json::json!(server));
    cfg.insert("port".into(), serde_json::json!(port));
    cfg.insert("password".into(), serde_json::json!(password));
    cfg.insert("udp".into(), serde_json::json!(true));

    if let Some(sni) = query_get(&params, "sni").or_else(|| query_get(&params, "peer")) {
        if !sni.is_empty() {
            cfg.insert("sni".into(), serde_json::json!(sni));
        }
    }
    if let Some(skip) = query_skip_cert_verify(&params) {
        cfg.insert("skip-cert-verify".into(), serde_json::json!(skip));
    }
    if let Some(fp) = query_get(&params, "fp") {
        if !fp.is_empty() {
            cfg.insert("client-fingerprint".into(), serde_json::json!(fp));
        }
    }
    if let Some(alpn) = query_get(&params, "alpn") {
        let list: Vec<String> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if !list.is_empty() {
            cfg.insert("alpn".into(), serde_json::json!(list));
        }
    }
    apply_transport_params(&mut cfg, &params);

    Ok(build_proxy_node(
        sub_id,
        name,
        "trojan".to_string(),
        server,
        port,
        serde_json::Value::Object(cfg),
        used_ids,
    ))
}

fn parse_ss_uri(
    sub_id: &str,
    uri: &str,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let without_scheme = uri
        .get(5..)
        .ok_or_else(|| "Shadowsocks 节点链接格式不完整".to_string())?;
    let (before_frag, frag_opt) = match without_scheme.split_once('#') {
        Some((l, r)) => (l, Some(percent_decode(r))),
        None => (without_scheme, None),
    };
    let (main_part, query_opt) = match before_frag.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (before_frag, None),
    };

    let (cipher, password, server, port) = if let Some((userinfo_part, host_port_part)) =
        main_part.rsplit_once('@')
    {
        // SIP002: ss://base64(method:password)@host:port or plaintext method:password@host:port
        let decoded_userinfo = if userinfo_part.contains(':') {
            percent_decode(userinfo_part)
        } else if let Some(bytes) = decode_base64_flexible(userinfo_part) {
            String::from_utf8(bytes)
                .map_err(|_| "Shadowsocks 节点凭据解码失败（非 UTF-8）".to_string())?
        } else {
            return Err("Shadowsocks 节点凭据编码无效".to_string());
        };
        let (method, pass) = decoded_userinfo
            .split_once(':')
            .ok_or_else(|| "Shadowsocks 节点缺少「加密方式:密码」分隔符".to_string())?;
        let (host, port) = split_host_port(host_port_part)?;
        (method.to_string(), pass.to_string(), host, port)
    } else {
        // Legacy format: ss://base64(method:password@host:port)
        let bytes = decode_base64_flexible(main_part)
            .ok_or_else(|| "Shadowsocks 节点 Base64 编码无效".to_string())?;
        let decoded = String::from_utf8(bytes)
            .map_err(|_| "Shadowsocks 节点解码内容非 UTF-8".to_string())?;
        let (cred, host_port_part) = decoded
            .rsplit_once('@')
            .ok_or_else(|| "Shadowsocks 节点缺少 `@` 地址分隔符".to_string())?;
        let (method, pass) = cred
            .split_once(':')
            .ok_or_else(|| "Shadowsocks 节点凭据缺少 `:` 分隔符".to_string())?;
        let (host, port) = split_host_port(host_port_part)?;
        (method.to_string(), pass.to_string(), host, port)
    };

    if cipher.trim().is_empty() {
        return Err("Shadowsocks 节点缺少加密方式（cipher）".to_string());
    }
    let name = frag_opt
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("ss-{server}:{port}"));

    let mut cfg = serde_json::Map::new();
    cfg.insert("name".into(), serde_json::json!(name));
    cfg.insert("type".into(), serde_json::json!("ss"));
    cfg.insert("server".into(), serde_json::json!(server));
    cfg.insert("port".into(), serde_json::json!(port));
    cfg.insert("cipher".into(), serde_json::json!(cipher));
    cfg.insert("password".into(), serde_json::json!(password));
    cfg.insert("udp".into(), serde_json::json!(true));

    if let Some(q) = query_opt {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("plugin") {
                    let decoded_plugin = percent_decode(v);
                    let mut parts = decoded_plugin.split(';');
                    if let Some(plugin_name) = parts.next().map(str::trim).filter(|s| !s.is_empty())
                    {
                        let mapped_name = match plugin_name {
                            "obfs-local" | "simple-obfs" => "obfs",
                            other => other,
                        };
                        cfg.insert("plugin".into(), serde_json::json!(mapped_name));
                        let mut opts = serde_json::Map::new();
                        for opt in parts {
                            if let Some((ok, ov)) = opt.split_once('=') {
                                let key = match (mapped_name, ok.trim()) {
                                    ("obfs", "obfs") => "mode",
                                    ("obfs", "obfs-host") => "host",
                                    (_, other) => other,
                                };
                                opts.insert(key.to_string(), serde_json::json!(ov.trim()));
                            } else if !opt.trim().is_empty() {
                                opts.insert(opt.trim().to_string(), serde_json::json!(true));
                            }
                        }
                        if !opts.is_empty() {
                            cfg.insert("plugin-opts".into(), serde_json::Value::Object(opts));
                        }
                    }
                }
            }
        }
    }

    Ok(build_proxy_node(
        sub_id,
        name,
        "ss".to_string(),
        server,
        port,
        serde_json::Value::Object(cfg),
        used_ids,
    ))
}

fn parse_hysteria2_uri(
    sub_id: &str,
    uri: &str,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let parsed = Url::parse(uri).map_err(|e| {
        tracing::debug!(error = %e, "hysteria2 URI parse failed");
        "Hysteria2 节点链接格式有误，请检查地址与端口是否完整".to_string()
    })?;
    let password = match parsed.password() {
        Some(p) => format!("{}:{}", percent_decode(parsed.username()), percent_decode(p)),
        None => percent_decode(parsed.username()),
    };
    if password.is_empty() {
        return Err("Hysteria2 节点链接缺少认证密码".to_string());
    }
    let server = extract_host(&parsed)?;
    let port = parsed.port().unwrap_or(443);
    if port == 0 {
        return Err("Hysteria2 节点链接端口无效（不能为 0）".to_string());
    }
    let name = extract_fragment_name(&parsed, "hysteria2", &server, port);
    let params = collect_query_params(&parsed);

    let mut cfg = serde_json::Map::new();
    cfg.insert("name".into(), serde_json::json!(name));
    cfg.insert("type".into(), serde_json::json!("hysteria2"));
    cfg.insert("server".into(), serde_json::json!(server));
    cfg.insert("port".into(), serde_json::json!(port));
    cfg.insert("password".into(), serde_json::json!(password));

    if let Some(sni) = query_get(&params, "sni") {
        if !sni.is_empty() {
            cfg.insert("sni".into(), serde_json::json!(sni));
        }
    }
    if let Some(skip) = query_skip_cert_verify(&params) {
        cfg.insert("skip-cert-verify".into(), serde_json::json!(skip));
    }
    if let Some(obfs) = query_get(&params, "obfs") {
        if !obfs.is_empty() {
            cfg.insert("obfs".into(), serde_json::json!(obfs));
        }
    }
    if let Some(obfs_pw) = query_get(&params, "obfs-password") {
        if !obfs_pw.is_empty() {
            cfg.insert("obfs-password".into(), serde_json::json!(obfs_pw));
        }
    }
    if let Some(mport) = query_get(&params, "mport") {
        if !mport.is_empty() {
            cfg.insert("ports".into(), serde_json::json!(mport));
        }
    }
    if let Some(alpn) = query_get(&params, "alpn") {
        let list: Vec<String> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if !list.is_empty() {
            cfg.insert("alpn".into(), serde_json::json!(list));
        }
    }

    Ok(build_proxy_node(
        sub_id,
        name,
        "hysteria2".to_string(),
        server,
        port,
        serde_json::Value::Object(cfg),
        used_ids,
    ))
}

fn parse_tuic_uri(
    sub_id: &str,
    uri: &str,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let parsed = Url::parse(uri).map_err(|e| {
        tracing::debug!(error = %e, "tuic URI parse failed");
        "TUIC 节点链接格式有误，请检查地址与端口是否完整".to_string()
    })?;
    let uuid = percent_decode(parsed.username());
    let password = parsed.password().map(percent_decode).unwrap_or_default();
    if uuid.is_empty() {
        return Err("TUIC 节点链接缺少 UUID".to_string());
    }
    let server = extract_host(&parsed)?;
    let port = parsed.port().unwrap_or(443);
    if port == 0 {
        return Err("TUIC 节点链接端口无效（不能为 0）".to_string());
    }
    let name = extract_fragment_name(&parsed, "tuic", &server, port);
    let params = collect_query_params(&parsed);

    let mut cfg = serde_json::Map::new();
    cfg.insert("name".into(), serde_json::json!(name));
    cfg.insert("type".into(), serde_json::json!("tuic"));
    cfg.insert("server".into(), serde_json::json!(server));
    cfg.insert("port".into(), serde_json::json!(port));
    cfg.insert("uuid".into(), serde_json::json!(uuid));
    if !password.is_empty() {
        cfg.insert("password".into(), serde_json::json!(password));
    }

    if let Some(sni) = query_get(&params, "sni") {
        if !sni.is_empty() {
            cfg.insert("sni".into(), serde_json::json!(sni));
        }
    }
    if let Some(cc) = query_get(&params, "congestion_control")
        .or_else(|| query_get(&params, "congestion-controller"))
    {
        if !cc.is_empty() {
            cfg.insert("congestion-controller".into(), serde_json::json!(cc));
        }
    }
    if let Some(udp_mode) =
        query_get(&params, "udp_relay_mode").or_else(|| query_get(&params, "udp-relay-mode"))
    {
        if !udp_mode.is_empty() {
            cfg.insert("udp-relay-mode".into(), serde_json::json!(udp_mode));
        }
    }
    if let Some(skip) = query_skip_cert_verify(&params) {
        cfg.insert("skip-cert-verify".into(), serde_json::json!(skip));
    }
    if let Some(alpn) = query_get(&params, "alpn") {
        let list: Vec<String> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if !list.is_empty() {
            cfg.insert("alpn".into(), serde_json::json!(list));
        }
    }

    Ok(build_proxy_node(
        sub_id,
        name,
        "tuic".to_string(),
        server,
        port,
        serde_json::Value::Object(cfg),
        used_ids,
    ))
}

fn parse_anytls_uri(
    sub_id: &str,
    uri: &str,
    used_ids: &mut HashSet<String>,
) -> Result<ProxyNode, String> {
    let parsed = Url::parse(uri).map_err(|e| {
        tracing::debug!(error = %e, "anytls URI parse failed");
        "AnyTLS 节点链接格式有误，请检查地址与端口是否完整".to_string()
    })?;
    let password = match parsed.password() {
        Some(p) => format!("{}:{}", percent_decode(parsed.username()), percent_decode(p)),
        None => percent_decode(parsed.username()),
    };
    if password.is_empty() {
        return Err("AnyTLS 节点链接缺少密码".to_string());
    }
    let server = extract_host(&parsed)?;
    let port = parsed.port().unwrap_or(443);
    if port == 0 {
        return Err("AnyTLS 节点链接端口无效（不能为 0）".to_string());
    }
    let name = extract_fragment_name(&parsed, "anytls", &server, port);
    let params = collect_query_params(&parsed);

    let mut cfg = serde_json::Map::new();
    cfg.insert("name".into(), serde_json::json!(name));
    cfg.insert("type".into(), serde_json::json!("anytls"));
    cfg.insert("server".into(), serde_json::json!(server));
    cfg.insert("port".into(), serde_json::json!(port));
    cfg.insert("password".into(), serde_json::json!(password));
    cfg.insert("udp".into(), serde_json::json!(true));

    if let Some(sni) = query_get(&params, "sni") {
        if !sni.is_empty() {
            cfg.insert("sni".into(), serde_json::json!(sni));
        }
    }
    if let Some(skip) = query_skip_cert_verify(&params) {
        cfg.insert("skip-cert-verify".into(), serde_json::json!(skip));
    }
    if let Some(fp) = query_get(&params, "fp") {
        if !fp.is_empty() {
            cfg.insert("client-fingerprint".into(), serde_json::json!(fp));
        }
    }
    if let Some(alpn) = query_get(&params, "alpn") {
        let list: Vec<String> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if !list.is_empty() {
            cfg.insert("alpn".into(), serde_json::json!(list));
        }
    }

    Ok(build_proxy_node(
        sub_id,
        name,
        "anytls".to_string(),
        server,
        port,
        serde_json::Value::Object(cfg),
        used_ids,
    ))
}

fn apply_transport_params(
    cfg: &mut serde_json::Map<String, serde_json::Value>,
    params: &[(String, String)],
) {
    let network = query_get(params, "type")
        .or_else(|| query_get(params, "net"))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if !network.is_empty() && network != "tcp" {
        cfg.insert("network".into(), serde_json::json!(network));
    }

    match network.as_str() {
        "ws" => {
            let mut ws_opts = serde_json::Map::new();
            if let Some(path) = query_get(params, "path") {
                if !path.is_empty() {
                    ws_opts.insert("path".into(), serde_json::json!(path));
                }
            }
            if let Some(host) = query_get(params, "host") {
                if !host.is_empty() {
                    ws_opts.insert("headers".into(), serde_json::json!({ "Host": host }));
                }
            }
            if !ws_opts.is_empty() {
                cfg.insert("ws-opts".into(), serde_json::Value::Object(ws_opts));
            }
        }
        "grpc" => {
            if let Some(svc) = query_get(params, "serviceName")
                .or_else(|| query_get(params, "service-name"))
                .or_else(|| query_get(params, "path"))
            {
                if !svc.is_empty() {
                    cfg.insert(
                        "grpc-opts".into(),
                        serde_json::json!({ "grpc-service-name": svc }),
                    );
                }
            }
        }
        "h2" | "http" => {
            let mut h2_opts = serde_json::Map::new();
            if let Some(path) = query_get(params, "path") {
                if !path.is_empty() {
                    h2_opts.insert("path".into(), serde_json::json!(path));
                }
            }
            if let Some(host) = query_get(params, "host") {
                if !host.is_empty() {
                    let hosts: Vec<String> = host
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect();
                    if !hosts.is_empty() {
                        h2_opts.insert("host".into(), serde_json::json!(hosts));
                    }
                }
            }
            if !h2_opts.is_empty() {
                cfg.insert("h2-opts".into(), serde_json::Value::Object(h2_opts));
            }
        }
        _ => {}
    }
}

// ============================================================================
// Low-level decoding & utility helpers
// ============================================================================
