//! Strict YAML AST sanitization and runtime parameter clamping for `catcloud-service`.
//!
//! Every configuration accepted by `StartCore` or `ReloadCore` is parsed with `serde_yaml_ng`,
//! merge-expanded (`apply_merge`) to defeat YAML anchor bypasses, stripped of unsafe or
//! privilege-escalating directives, and rewritten to bind the Mihomo controller strictly to a
//! service-private loopback port and secret.

use serde_yaml_ng::{Mapping, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum accepted raw YAML configuration file size (16 MiB).
pub const MAX_YAML_BYTES: usize = 16 * 1024 * 1024;

/// Minimum allowed client-facing controller port (unprivileged port range).
pub const MIN_CLIENT_CONTROLLER_PORT: u16 = 1024;

/// Maximum allowed client-facing controller port.
pub const MAX_CLIENT_CONTROLLER_PORT: u16 = 65_535;

/// Minimum clamped `GOMEMLIMIT` value in MiB.
pub const MIN_GOMEMLIMIT_MIB: u64 = 32;

/// Maximum clamped `GOMEMLIMIT` value in MiB.
pub const MAX_GOMEMLIMIT_MIB: u64 = 2048;

/// Minimum clamped `GOGC` value.
pub const MIN_GOGC: u32 = 10;

/// Maximum clamped `GOGC` value.
pub const MAX_GOGC: u32 = 200;

const MAX_SCAN_DEPTH: usize = 64;

/// Forbidden top-level YAML keys that could allow arbitrary file read/write, UI injection,
/// Unix/Named Pipe listener hijack, CORS widening, scripting, eBPF loading, or TLS key disclosure.
const FORBIDDEN_TOP_LEVEL_KEYS: &[&str] = &[
    "external-ui",
    "external-ui-url",
    "external-ui-name",
    "external-controller-unix",
    "external-controller-pipe",
    "external-controller-tls",
    "external-controller-cors",
    "external-doh-server",
    "script",
    "ebpf",
    "tls",
    "tuic-server",
];

/// Certificate/key fields that accept either inline PEM (`-----BEGIN ...`) or local file paths.
/// Any non-empty string value not starting strictly with `"-----BEGIN "` is rejected.
const CERT_OR_KEY_PATH_KEYS: &[&str] = &[
    "ca",
    "certificate",
    "private-key",
    "client-cert",
    "client-key",
    "tls-cert",
    "tls-key",
    "client-auth-cert",
    "ech-key",
    "custom-certificiates",
    "custom-certificates",
    "custom-trust-cert",
];

/// Explicit file-path certificate/key fields that are always rejected when non-empty.
const ALWAYS_FILE_PATH_KEYS: &[&str] = &[
    "ca-file",
    "ca-path",
    "private-key-file",
    "cert-file",
    "key-file",
];

/// Structured error returned by the YAML AST sanitizer and runtime parameter validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlGuardError {
    pub code: &'static str,
    pub message: String,
}

impl YamlGuardError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for YamlGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for YamlGuardError {}

/// Options injected by the service when rewriting a sanitized runtime YAML.
pub struct SanitizeYamlOptions<'a> {
    pub internal_controller_port: u16,
    pub internal_controller_secret: &'a str,
}

/// Sanitized runtime YAML paired with AST-extracted security metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedYamlOutput {
    pub yaml: String,
    pub tun_enabled: bool,
}

/// Validate that the client-requested controller port is within `1024..=65535`.
pub fn validate_client_controller_port(port: u16) -> Result<u16, YamlGuardError> {
    if port < MIN_CLIENT_CONTROLLER_PORT {
        return Err(YamlGuardError::new(
            "ERR:INVALID_PORT",
            format!(
                "controller_port {port} must be in {MIN_CLIENT_CONTROLLER_PORT}..={MAX_CLIENT_CONTROLLER_PORT}"
            ),
        ));
    }
    Ok(port)
}

/// Clamp `GOMEMLIMIT` (MiB) into `[32, 2048]`.
pub fn clamp_gomemlimit_mib(mib: u64) -> u64 {
    mib.clamp(MIN_GOMEMLIMIT_MIB, MAX_GOMEMLIMIT_MIB)
}

/// Clamp `GOGC` into `[10, 200]`.
pub fn clamp_gogc(gogc: u32) -> u32 {
    gogc.clamp(MIN_GOGC, MAX_GOGC)
}

/// Validate `tun.device` against `^[A-Za-z0-9._-]{1,32}$`.
pub fn validate_tun_device_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parse, merge-expand, security-validate, and rewrite a Mihomo YAML configuration.
pub fn sanitize_runtime_yaml(
    raw_bytes: &[u8],
    opts: &SanitizeYamlOptions<'_>,
) -> Result<String, YamlGuardError> {
    sanitize_runtime_yaml_with_meta(raw_bytes, opts).map(|out| out.yaml)
}

/// Parse, merge-expand, security-validate, and rewrite a Mihomo YAML configuration while also
/// returning AST-extracted `tun.enable == true` metadata for TUN/WinDivert mutual exclusion.
pub fn sanitize_runtime_yaml_with_meta(
    raw_bytes: &[u8],
    opts: &SanitizeYamlOptions<'_>,
) -> Result<SanitizedYamlOutput, YamlGuardError> {
    if raw_bytes.is_empty() {
        return Err(YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            "YAML configuration is empty",
        ));
    }
    if raw_bytes.len() > MAX_YAML_BYTES {
        return Err(YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            format!(
                "YAML configuration size {} exceeds 16 MiB limit",
                raw_bytes.len()
            ),
        ));
    }
    if opts.internal_controller_port == 0 || opts.internal_controller_secret.trim().is_empty() {
        return Err(YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            "internal controller port and secret must be non-empty",
        ));
    }

    let clean_bytes = raw_bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw_bytes);
    if clean_bytes.is_empty() {
        return Err(YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            "YAML configuration is empty",
        ));
    }

    let mut root: Value = serde_yaml_ng::from_slice(clean_bytes).map_err(|e| {
        YamlGuardError::new("ERR:INVALID_CONFIG", format!("failed to parse YAML: {e}"))
    })?;

    // Expand all YAML merge keys (`<<: *alias`) before inspecting keys so anchor indirection
    // cannot smuggle forbidden directives past static AST checks.
    root.apply_merge().map_err(|e| {
        YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            format!("failed to expand YAML merge anchors: {e}"),
        )
    })?;

    let Value::Mapping(ref mut map) = root else {
        return Err(YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            "YAML root document must be a mapping",
        ));
    };

    // 1. Validate top-level key names and hard-reject forbidden keys (case-insensitive).
    let mut keys_to_strip: Vec<Value> = Vec::new();
    let mut provider_keys: Vec<Value> = Vec::new();
    let mut tun_keys: Vec<Value> = Vec::new();
    let mut ntp_keys: Vec<Value> = Vec::new();
    let mut profile_keys: Vec<Value> = Vec::new();

    for key in map.keys() {
        let Some(k_str) = key.as_str() else {
            return Err(YamlGuardError::new(
                "ERR:INVALID_CONFIG",
                "YAML root mapping must only contain string keys",
            ));
        };
        let lower = k_str.to_ascii_lowercase();
        if FORBIDDEN_TOP_LEVEL_KEYS.contains(&lower.as_str()) {
            return Err(YamlGuardError::new(
                "ERR:UNSAFE_CONFIG_KEY",
                format!("forbidden top-level configuration key: `{k_str}`"),
            ));
        }
        if matches!(
            lower.as_str(),
            "geox-url" | "geo-auto-update" | "external-controller" | "secret"
        ) {
            keys_to_strip.push(key.clone());
        }
        if matches!(lower.as_str(), "proxy-providers" | "rule-providers") {
            provider_keys.push(key.clone());
        }
        if lower == "tun" {
            tun_keys.push(key.clone());
        }
        if lower == "ntp" {
            ntp_keys.push(key.clone());
        }
        if lower == "profile" {
            profile_keys.push(key.clone());
        }
    }

    // 2. Validate `tun.device` and `ntp.write-to-system` if present, and extract `tun.enable`.
    let mut tun_enabled = false;
    for tk in &tun_keys {
        if let Some(tun_val) = map.get(tk) {
            if validate_tun_section(tun_val)? {
                tun_enabled = true;
            }
        }
    }
    for nk in &ntp_keys {
        if let Some(ntp_val) = map.get(nk) {
            validate_ntp_section(ntp_val)?;
        }
    }

    // 3. Validate `proxy-providers` and `rule-providers`.
    for pk in &provider_keys {
        let section_name = pk.as_str().unwrap_or("providers");
        if let Some(section_val) = map.get(pk) {
            validate_providers_section(section_name, section_val)?;
        }
    }

    // 4. Recursively scan the ENTIRE root YAML mapping tree for local certificate/key paths.
    scan_mapping_for_local_cert_or_key_paths(map, "root", 0)?;

    // 5. Silently strip `geox-url` and any case variants of forced security keys.
    for k in keys_to_strip {
        map.remove(&k);
    }

    // 6. Enforce `geo-auto-update: false`.
    map.insert(
        Value::String("geo-auto-update".to_string()),
        Value::Bool(false),
    );

    // 7. Enforce `profile.store-selected: false` (consolidating any case variants).
    let mut merged_profile = Mapping::new();
    for pk in profile_keys {
        if let Some(existing) = map.remove(&pk) {
            match existing {
                Value::Null => {}
                Value::Mapping(pm) => {
                    for (k, v) in pm {
                        let is_store_selected = k
                            .as_str()
                            .map(|s| s.eq_ignore_ascii_case("store-selected"))
                            .unwrap_or(false);
                        if !is_store_selected {
                            merged_profile.insert(k, v);
                        }
                    }
                }
                _ => {
                    return Err(YamlGuardError::new(
                        "ERR:INVALID_CONFIG",
                        "`profile` section must be a mapping",
                    ));
                }
            }
        }
    }
    merged_profile.insert(
        Value::String("store-selected".to_string()),
        Value::Bool(false),
    );
    map.insert(
        Value::String("profile".to_string()),
        Value::Mapping(merged_profile),
    );

    // 8. Force `external-controller` and `secret` to the service-private loopback endpoint.
    map.insert(
        Value::String("external-controller".to_string()),
        Value::String(format!("127.0.0.1:{}", opts.internal_controller_port)),
    );
    map.insert(
        Value::String("secret".to_string()),
        Value::String(opts.internal_controller_secret.to_string()),
    );

    let yaml = serde_yaml_ng::to_string(&root).map_err(|e| {
        YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            format!("failed to serialize sanitized YAML: {e}"),
        )
    })?;
    Ok(SanitizedYamlOutput { yaml, tun_enabled })
}

fn validate_tun_section(val: &Value) -> Result<bool, YamlGuardError> {
    match val {
        Value::Null => Ok(false),
        Value::Mapping(m) => {
            let mut enabled = false;
            for (k, v) in m {
                if let Some(ks) = k.as_str() {
                    if ks.eq_ignore_ascii_case("enable") && v == &Value::Bool(true) {
                        enabled = true;
                    }
                    if ks.eq_ignore_ascii_case("device") && !v.is_null() {
                        let Some(dev) = v.as_str() else {
                            return Err(YamlGuardError::new(
                                "ERR:UNSAFE_CONFIG_KEY",
                                "tun.device must be a string matching ^[A-Za-z0-9._-]{1,32}$",
                            ));
                        };
                        if !validate_tun_device_name(dev) {
                            return Err(YamlGuardError::new(
                                "ERR:UNSAFE_CONFIG_KEY",
                                format!(
                                    "tun.device `{dev}` violates allowed pattern ^[A-Za-z0-9._-]{{1,32}}$"
                                ),
                            ));
                        }
                    }
                }
            }
            Ok(enabled)
        }
        _ => Err(YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            "`tun` section must be a mapping",
        )),
    }
}

fn validate_ntp_section(val: &Value) -> Result<(), YamlGuardError> {
    match val {
        Value::Null => Ok(()),
        Value::Mapping(m) => {
            for (k, v) in m {
                if let Some(ks) = k.as_str() {
                    if ks.eq_ignore_ascii_case("write-to-system") {
                        match v {
                            Value::Null | Value::Bool(false) => {}
                            _ => {
                                return Err(YamlGuardError::new(
                                    "ERR:UNSAFE_CONFIG_KEY",
                                    "ntp.write-to-system is forbidden and must not be enabled",
                                ));
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        _ => Err(YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            "`ntp` section must be a mapping",
        )),
    }
}

fn validate_providers_section(section_name: &str, val: &Value) -> Result<(), YamlGuardError> {
    if val.is_null() {
        return Ok(());
    }
    let Value::Mapping(providers) = val else {
        return Err(YamlGuardError::new(
            "ERR:UNSAFE_PROVIDER",
            format!("`{section_name}` must be a mapping"),
        ));
    };

    for (prov_name_val, prov_cfg) in providers {
        let prov_name = prov_name_val.as_str().unwrap_or("<non-string>");
        let Value::Mapping(fields) = prov_cfg else {
            return Err(YamlGuardError::new(
                "ERR:UNSAFE_PROVIDER",
                format!("provider `{section_name}.{prov_name}` must be a mapping"),
            ));
        };

        let mut provider_type: Option<String> = None;
        let mut provider_url: Option<String> = None;

        for (fk, fv) in fields {
            let Some(fk_str) = fk.as_str() else {
                return Err(YamlGuardError::new(
                    "ERR:UNSAFE_PROVIDER",
                    format!("provider `{section_name}.{prov_name}` contains non-string key"),
                ));
            };
            let fk_lower = fk_str.to_ascii_lowercase();
            if fk_lower == "path" {
                return Err(YamlGuardError::new(
                    "ERR:UNSAFE_PROVIDER",
                    format!("provider `{section_name}.{prov_name}` forbids `path` field"),
                ));
            }
            if fk_lower == "type" {
                let Some(t) = fv.as_str() else {
                    return Err(YamlGuardError::new(
                        "ERR:UNSAFE_PROVIDER",
                        format!("provider `{section_name}.{prov_name}` has non-string `type`"),
                    ));
                };
                provider_type = Some(t.trim().to_ascii_lowercase());
            } else if fk_lower == "url" {
                let Some(u) = fv.as_str() else {
                    return Err(YamlGuardError::new(
                        "ERR:UNSAFE_PROVIDER",
                        format!("provider `{section_name}.{prov_name}` has non-string `url`"),
                    ));
                };
                provider_url = Some(u.to_string());
            }
        }

        match provider_type.as_deref() {
            Some("file") => {
                return Err(YamlGuardError::new(
                    "ERR:UNSAFE_PROVIDER",
                    format!("provider `{section_name}.{prov_name}` forbids `type: file`"),
                ));
            }
            Some("http") => {
                let Some(ref u) = provider_url else {
                    return Err(YamlGuardError::new(
                        "ERR:UNSAFE_PROVIDER",
                        format!("http provider `{section_name}.{prov_name}` is missing `url`"),
                    ));
                };
                validate_provider_http_url(u).map_err(|reason| {
                    YamlGuardError::new(
                        "ERR:UNSAFE_PROVIDER",
                        format!("provider `{section_name}.{prov_name}` has unsafe url: {reason}"),
                    )
                })?;
            }
            Some("inline") => {}
            other => {
                return Err(YamlGuardError::new(
                    "ERR:UNSAFE_PROVIDER",
                    format!(
                        "provider `{section_name}.{prov_name}` has unsupported or missing type `{}`",
                        other.unwrap_or("<missing>")
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// Validate that a provider URL uses strictly `http://` or `https://` and does not target
/// loopback, unspecified, or link-local hosts (including IPv4-mapped IPv6 and numeric IPv4
/// encodings such as decimal, hex, or octal forms).
pub fn validate_provider_http_url(raw_url: &str) -> Result<(), String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL must not be empty or contain control/whitespace characters".to_string());
    }
    let after_scheme = if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "https://") {
        rest
    } else if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "http://") {
        rest
    } else {
        return Err("URL scheme must be http:// or https://".to_string());
    };

    // Authority ends at the first `/`, `?`, or `#`.
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return Err("URL is missing host authority".to_string());
    }

    // Reject backslashes in authority to avoid parser differentials.
    if authority.contains('\\') {
        return Err("URL authority must not contain backslashes".to_string());
    }

    // Strip optional userinfo (`user:pass@host`).
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.is_empty() {
        return Err("URL is missing host".to_string());
    }

    let host = if let Some(rest) = host_port.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("unterminated IPv6 host literal".to_string());
        };
        let inner = &rest[..end];
        let trailing = &rest[end + 1..];
        if !trailing.is_empty() && !trailing.starts_with(':') {
            return Err("unexpected characters after IPv6 literal".to_string());
        }
        // Strip IPv6 zone identifier if present (e.g. `fe80::1%eth0`).
        inner.split('%').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };

    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err("URL host is empty".to_string());
    }

    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower == "ip6-localhost"
        || host_lower == "localhost.localdomain"
    {
        return Err(format!("loopback hostname `{host}` is forbidden"));
    }

    if let Some(ip) = parse_ip_including_legacy_ipv4(&host_lower) {
        if is_forbidden_provider_ip(ip) {
            return Err(format!("loopback/link-local/unspecified IP `{ip}` is forbidden"));
        }
    }

    Ok(())
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() {
        return None;
    }
    let (head, tail) = s.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(tail)
    } else {
        None
    }
}

fn is_forbidden_provider_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || is_ipv6_link_local(v6) {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            // Also catch deprecated IPv4-compatible IPv6 (`::127.0.0.1`).
            if let Some(compat) = v6.to_ipv4() {
                return is_forbidden_ipv4(compat);
            }
            false
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_unspecified() || v4.is_link_local()
}

fn is_ipv6_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

/// Parse standard IPv4/IPv6 as well as legacy POSIX `inet_aton` IPv4 forms
/// (decimal single-integer `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`, shorthand `127.1`)
/// to prevent SSRF bypasses.
fn parse_ip_including_legacy_ipv4(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    parse_legacy_ipv4(host).map(IpAddr::V4)
}

fn parse_legacy_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let v = if let Some(hex_str) = part
            .strip_prefix("0x")
            .or_else(|| part.strip_prefix("0X"))
        {
            if hex_str.is_empty() {
                return None;
            }
            u64::from_str_radix(hex_str, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            u64::from_str_radix(&part[1..], 8).ok()?
        } else {
            part.parse::<u64>().ok()?
        };
        vals.push(v);
    }

    let addr_u32 = match vals.as_slice() {
        [a] if *a <= u32::MAX as u64 => *a as u32,
        [a, b] if *a <= 0xFF && *b <= 0x00FF_FFFF => ((*a as u32) << 24) | (*b as u32),
        [a, b, c] if *a <= 0xFF && *b <= 0xFF && *c <= 0xFFFF => {
            ((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32)
        }
        [a, b, c, d] if *a <= 0xFF && *b <= 0xFF && *c <= 0xFF && *d <= 0xFF => {
            ((*a as u32) << 24) | ((*b as u32) << 16) | ((*c as u32) << 8) | (*d as u32)
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr_u32))
}

fn scan_mapping_for_local_cert_or_key_paths(
    map: &Mapping,
    context_path: &str,
    depth: usize,
) -> Result<(), YamlGuardError> {
    if depth > MAX_SCAN_DEPTH {
        return Err(YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            format!("YAML nesting depth exceeded safety limit under `{context_path}`"),
        ));
    }

    for (k, v) in map {
        if let Some(ks) = k.as_str() {
            let lower = ks.to_ascii_lowercase();
            let next_ctx = format!("{context_path}.{ks}");
            if ALWAYS_FILE_PATH_KEYS.contains(&lower.as_str()) {
                if !is_empty_or_null(v) {
                    return Err(YamlGuardError::new(
                        "ERR:UNSAFE_CONFIG_KEY",
                        format!("local file path key `{next_ctx}` is forbidden"),
                    ));
                }
            } else if CERT_OR_KEY_PATH_KEYS.contains(&lower.as_str()) {
                reject_non_pem_path_value(v, &next_ctx)?;
            }
            scan_for_local_cert_or_key_paths(v, &next_ctx, depth + 1)?;
        } else {
            scan_for_local_cert_or_key_paths(v, context_path, depth + 1)?;
        }
    }
    Ok(())
}

fn scan_for_local_cert_or_key_paths(
    val: &Value,
    context_path: &str,
    depth: usize,
) -> Result<(), YamlGuardError> {
    if depth > MAX_SCAN_DEPTH {
        return Err(YamlGuardError::new(
            "ERR:INVALID_CONFIG",
            format!("YAML nesting depth exceeded safety limit under `{context_path}`"),
        ));
    }

    match val {
        Value::Mapping(map) => scan_mapping_for_local_cert_or_key_paths(map, context_path, depth),
        Value::Sequence(seq) => {
            for (idx, item) in seq.iter().enumerate() {
                let next_ctx = format!("{context_path}[{idx}]");
                scan_for_local_cert_or_key_paths(item, &next_ctx, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_empty_or_null(val: &Value) -> bool {
    match val {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Sequence(seq) => seq.is_empty(),
        _ => false,
    }
}

fn reject_non_pem_path_value(val: &Value, field_path: &str) -> Result<(), YamlGuardError> {
    match val {
        Value::Null => Ok(()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.starts_with("-----BEGIN ") {
                return Ok(());
            }
            Err(YamlGuardError::new(
                "ERR:UNSAFE_CONFIG_KEY",
                format!(
                    "`{field_path}` must contain inline PEM (starting with `-----BEGIN `), not a local file path or non-PEM value"
                ),
            ))
        }
        Value::Sequence(seq) => {
            for item in seq {
                reject_non_pem_path_value(item, field_path)?;
            }
            Ok(())
        }
        _ => Err(YamlGuardError::new(
            "ERR:UNSAFE_CONFIG_KEY",
            format!("`{field_path}` has invalid non-PEM value type"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_opts() -> SanitizeYamlOptions<'static> {
        SanitizeYamlOptions {
            internal_controller_port: 49152,
            internal_controller_secret: "internal-secret-value-0123456789abcdef",
        }
    }

    #[test]
    fn sanitizes_valid_yaml_and_forces_security_overrides() {
        let yaml = r#"
mixed-port: 7890
mode: rule
geox-url:
  geoip: https://evil.example/geoip.dat
geo-auto-update: true
external-controller: 0.0.0.0:9090
secret: user-old-secret
profile:
  store-selected: true
  store-fake-ip: true
tun:
  enable: true
  device: CatCloud-Tun_0.1
proxies:
  - name: ws-node
    type: vmess
    server: example.com
    port: 443
    ws-opts:
      path: /v2ray/ws
    ca: |
      -----BEGIN CERTIFICATE-----
      MIIB
      -----END CERTIFICATE-----
proxy-providers:
  sub1:
    type: http
    url: https://provider.example.com/sub.yaml
"#;
        let out = sanitize_runtime_yaml(yaml.as_bytes(), &default_opts()).expect("sanitize");
        let parsed: Value = serde_yaml_ng::from_str(&out).expect("reparse");
        let map = parsed.as_mapping().expect("root mapping");

        assert!(map.get(Value::String("geox-url".into())).is_none());
        assert_eq!(
            map.get(Value::String("geo-auto-update".into())),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            map.get(Value::String("external-controller".into())),
            Some(&Value::String("127.0.0.1:49152".into()))
        );
        assert_eq!(
            map.get(Value::String("secret".into())),
            Some(&Value::String(
                "internal-secret-value-0123456789abcdef".into()
            ))
        );
        let profile = map
            .get(Value::String("profile".into()))
            .and_then(Value::as_mapping)
            .expect("profile map");
        assert_eq!(
            profile.get(Value::String("store-selected".into())),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            profile.get(Value::String("store-fake-ip".into())),
            Some(&Value::Bool(true))
        );
    }

    #[test]
    fn rejects_all_forbidden_top_level_keys_case_insensitively() {
        for key in FORBIDDEN_TOP_LEVEL_KEYS {
            let yaml = format!("mode: rule\n{key}: something\n");
            let err = sanitize_runtime_yaml(yaml.as_bytes(), &default_opts())
                .expect_err(&format!("expected {key} to be rejected"));
            assert_eq!(err.code, "ERR:UNSAFE_CONFIG_KEY");

            let upper = key.to_ascii_uppercase();
            let yaml_upper = format!("mode: rule\n{upper}: something\n");
            let err_upper = sanitize_runtime_yaml(yaml_upper.as_bytes(), &default_opts())
                .expect_err(&format!("expected {upper} to be rejected"));
            assert_eq!(err_upper.code, "ERR:UNSAFE_CONFIG_KEY");
        }
    }

    #[test]
    fn defeats_yaml_merge_anchor_bypass() {
        let yaml = r#"
x-hidden: &evil
  external-ui: C:\Windows\System32
<<: *evil
mode: rule
"#;
        let err = sanitize_runtime_yaml(yaml.as_bytes(), &default_opts())
            .expect_err("anchor merge bypass must fail");
        assert_eq!(err.code, "ERR:UNSAFE_CONFIG_KEY");
    }

    #[test]
    fn rejects_unsafe_proxy_and_rule_providers() {
        // type: file
        let y1 = r#"
proxy-providers:
  local:
    type: file
    url: https://example.com/a.yaml
"#;
        assert_eq!(
            sanitize_runtime_yaml(y1.as_bytes(), &default_opts())
                .unwrap_err()
                .code,
            "ERR:UNSAFE_PROVIDER"
        );

        // Any path field even with type: http
        let y2 = r#"
rule-providers:
  rules:
    type: http
    url: https://example.com/rules.yaml
    path: C:\Windows\Temp\evil.yaml
"#;
        assert_eq!(
            sanitize_runtime_yaml(y2.as_bytes(), &default_opts())
                .unwrap_err()
                .code,
            "ERR:UNSAFE_PROVIDER"
        );

        // SSRF URL targets
        let bad_urls = [
            "file:///C:/Windows/win.ini",
            "http://127.0.0.1:8080/a",
            "http://localhost/a",
            "http://sub.localhost/a",
            "http://[::1]/a",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/a",
            "http://[::ffff:127.0.0.1]/a",
            "http://2130706433/a",
            "http://0x7f000001/a",
            "http://0177.0.0.1/a",
            "http://[fe80::1]/a",
        ];
        for url in bad_urls {
            let y = format!(
                "proxy-providers:\n  p:\n    type: http\n    url: \"{url}\"\n"
            );
            assert_eq!(
                sanitize_runtime_yaml(y.as_bytes(), &default_opts())
                    .expect_err(&format!("expected {url} rejected"))
                    .code,
                "ERR:UNSAFE_PROVIDER"
            );
        }
    }

    #[test]
    fn rejects_local_cert_and_key_paths_in_proxies_listeners_tunnels_dns() {
        let cases = [
            "proxies:\n  - name: p1\n    ca: C:\\Windows\\win.ini\n",
            "proxies:\n  - name: p1\n    private-key: ./secret.key\n",
            "listeners:\n  - name: l1\n    certificate: /etc/passwd\n",
            "tunnels:\n  - name: t1\n    tls-key: ..\\key.pem\n",
            "dns:\n  enable: true\n  ca-file: ca.crt\n",
            "proxies:\n  - name: p1\n    tls:\n      private-key: C:/CatCloudTest/k.pem\n",
        ];
        for yaml in cases {
            let err = sanitize_runtime_yaml(yaml.as_bytes(), &default_opts())
                .expect_err(&format!("expected rejection for: {yaml}"));
            assert_eq!(err.code, "ERR:UNSAFE_CONFIG_KEY");
        }
    }

    #[test]
    fn validates_tun_device_and_clamps_runtime_knobs() {
        assert!(validate_tun_device_name("CatCloud_TUN-1.0"));
        assert!(!validate_tun_device_name(""));
        assert!(!validate_tun_device_name("bad name with spaces"));
        assert!(!validate_tun_device_name("bad/slash"));
        assert!(!validate_tun_device_name(&"a".repeat(33)));

        let bad_tun = "tun:\n  enable: true\n  device: \"bad;inject\"\n";
        assert_eq!(
            sanitize_runtime_yaml(bad_tun.as_bytes(), &default_opts())
                .unwrap_err()
                .code,
            "ERR:UNSAFE_CONFIG_KEY"
        );

        assert!(validate_client_controller_port(0).is_err());
        assert!(validate_client_controller_port(1023).is_err());
        assert_eq!(validate_client_controller_port(1024).unwrap(), 1024);
        assert_eq!(validate_client_controller_port(65535).unwrap(), 65535);

        assert_eq!(clamp_gomemlimit_mib(0), 32);
        assert_eq!(clamp_gomemlimit_mib(256), 256);
        assert_eq!(clamp_gomemlimit_mib(99999), 2048);

        assert_eq!(clamp_gogc(1), 10);
        assert_eq!(clamp_gogc(50), 50);
        assert_eq!(clamp_gogc(999), 200);
    }

    #[test]
    fn red_team_rejects_tuic_server_cors_ntp_write_to_system_and_full_tree_cert_paths() {
        // 1. Top-level `tuic-server` and `external-controller-cors` (plus YAML anchor merge).
        let forbidden_cases = [
            "mode: rule\ntuic-server:\n  enable: true\n  listen: 0.0.0.0:8443\n",
            "mode: rule\nexternal-controller-cors:\n  allow-origins:\n    - '*'\n",
            "x-base: &b\n  tuic-server:\n    enable: true\n<<: *b\nmode: rule\n",
        ];
        for yaml in forbidden_cases {
            let err = sanitize_runtime_yaml(yaml.as_bytes(), &default_opts())
                .expect_err(&format!("expected rejection for: {yaml}"));
            assert_eq!(err.code, "ERR:UNSAFE_CONFIG_KEY");
        }

        // 2. `ntp.write-to-system: true` (direct, uppercase, string, or via merge anchor) rejected,
        //    while `write-to-system: false` is allowed.
        let bad_ntp_cases = [
            "mode: rule\nntp:\n  enable: true\n  write-to-system: true\n",
            "mode: rule\nNTP:\n  WRITE-TO-SYSTEM: true\n",
            "mode: rule\nntp:\n  write-to-system: \"true\"\n",
            "x-ntp: &n\n  write-to-system: true\nmode: rule\nntp:\n  <<: *n\n",
        ];
        for yaml in bad_ntp_cases {
            let err = sanitize_runtime_yaml(yaml.as_bytes(), &default_opts())
                .expect_err(&format!("expected ntp rejection for: {yaml}"));
            assert_eq!(err.code, "ERR:UNSAFE_CONFIG_KEY");
        }
        let ok_ntp = "mode: rule\nntp:\n  enable: true\n  server: time.apple.com\n  write-to-system: false\n";
        assert!(sanitize_runtime_yaml(ok_ntp.as_bytes(), &default_opts()).is_ok());

        // 3. Full-tree cert/key path scanning across arbitrary top-level sections & strict PEM whitelist.
        let bad_cert_cases = [
            "mode: rule\nclient-auth-cert: C:\\Windows\\win.ini\n",
            "mode: rule\nunknown-section:\n  ech-key: /etc/shadow\n",
            "mode: rule\nproxy-groups:\n  - name: g1\n    custom-certificiates:\n      - C:\\secret.pem\n",
            "mode: rule\nexperimental:\n  custom-trust-cert: localfile_without_slash_or_dot\n",
            "mode: rule\nproxies:\n  - name: p1\n    ca: barefilename\n",
            "mode: rule\nproxies:\n  - name: p1\n    ca: \"-----BEGINCERTIFICATE-----\"\n",
        ];
        for yaml in bad_cert_cases {
            let err = sanitize_runtime_yaml(yaml.as_bytes(), &default_opts())
                .expect_err(&format!("expected cert/key rejection for: {yaml}"));
            assert_eq!(err.code, "ERR:UNSAFE_CONFIG_KEY");
        }

        // 4. Legitimate inline PEM (`-----BEGIN `) and `ws-opts.path` remain allowed.
        let ok_pem = r#"
mode: rule
proxies:
  - name: ws-node
    type: vmess
    ws-opts:
      path: /v2ray/ws
    ech-key: |
      -----BEGIN ECH KEYS-----
      AAAA
      -----END ECH KEYS-----
    custom-trust-cert:
      - |
        -----BEGIN CERTIFICATE-----
        MIIB
        -----END CERTIFICATE-----
"#;
        assert!(sanitize_runtime_yaml(ok_pem.as_bytes(), &default_opts()).is_ok());
    }

    #[test]
    fn sanitize_strips_utf8_bom_and_rejects_bom_only_input() {
        let mut with_bom = b"\xEF\xBB\xBF".to_vec();
        with_bom.extend_from_slice(b"mode: rule\nmixed-port: 17890\n");
        let sanitized = sanitize_runtime_yaml(&with_bom, &default_opts())
            .expect("UTF-8 BOM-prefixed YAML must parse cleanly");
        assert!(sanitized.contains("mode: rule"));

        let bom_only = b"\xEF\xBB\xBF   \r\n";
        let err = sanitize_runtime_yaml(bom_only, &default_opts())
            .expect_err("BOM-only whitespace YAML must be rejected");
        assert_eq!(err.code, "ERR:INVALID_CONFIG");
    }

    #[test]
    fn sanitize_with_meta_extracts_tun_enabled_across_direct_case_and_merge_anchors() {
        let tun_on = "mode: rule\ntun:\n  enable: true\n  device: CatCloud\n";
        let out_on = sanitize_runtime_yaml_with_meta(tun_on.as_bytes(), &default_opts())
            .expect("tun on");
        assert!(out_on.tun_enabled);

        let tun_off = "mode: rule\ntun:\n  enable: false\n";
        let out_off = sanitize_runtime_yaml_with_meta(tun_off.as_bytes(), &default_opts())
            .expect("tun off");
        assert!(!out_off.tun_enabled);

        let tun_missing = "mode: rule\nmixed-port: 17890\n";
        let out_missing = sanitize_runtime_yaml_with_meta(tun_missing.as_bytes(), &default_opts())
            .expect("tun missing");
        assert!(!out_missing.tun_enabled);

        let tun_upper = "mode: rule\nTUN:\n  ENABLE: true\n";
        let out_upper = sanitize_runtime_yaml_with_meta(tun_upper.as_bytes(), &default_opts())
            .expect("tun upper");
        assert!(out_upper.tun_enabled);

        let tun_anchor = "x-tun: &t\n  enable: true\nmode: rule\ntun:\n  <<: *t\n";
        let out_anchor = sanitize_runtime_yaml_with_meta(tun_anchor.as_bytes(), &default_opts())
            .expect("tun anchor");
        assert!(out_anchor.tun_enabled);
    }
}
