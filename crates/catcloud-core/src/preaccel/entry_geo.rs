//! Intelligent domestic (`CN`) entry-IP classification for native `:443` proxy nodes.
//!
//! Why this module exists:
//! - Blindly skipping every `port == 443` node under `skip_443_native` breaks overseas direct-IP
//!   `:443` nodes (e.g. AWS Tokyo or Taiwan HiNet residential nodes) during peak international
//!   congestion, whereas true China-Mainland-entry `:443` relays (e.g. domestic BGP/IEPL entries)
//!   should still be skipped to avoid domestic-on-domestic double-hopping.
//! - On hosts running Mihomo TUN with `dns-hijack: any:53` and `enhanced-mode: fake-ip`, both OS
//!   `getaddrinfo` and raw UDP `:53` queries are intercepted and return `198.18.0.0/15` Fake-IPs.
//!   Therefore, domain resolution queries domestic HTTPS DoH JSON endpoints directly (`223.5.5.5`
//!   with fallback `223.6.6.6`, `.no_proxy()`), strictly rejects Fake-IP/non-routable addresses,
//!   and classifies real public IPs via `<runtime_dir>/Country.mmdb` (zero external crate
//!   dependencies) with built-in [`is_domestic_ipv4`] fallback.

use crate::preaccel::global_tunnel::is_domestic_ipv4;
use crate::preaccel::schema::parse_server_ip;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MMDB_MAX_POINTER_DEPTH: usize = 16;
const MMDB_MAX_NESTING_DEPTH: usize = 16;
const MMDB_MAX_DECODE_STEPS: usize = 16_384;
const DOH_ENDPOINTS: &[&str] = &[
    "https://223.5.5.5/resolve",
    "https://223.6.6.6/resolve",
];
const DOH_PER_REQUEST_TIMEOUT_MS: u64 = 2500;
const RESOLVE_CONCURRENCY: usize = 8;

/// Lightweight, zero-dependency, bounds-checked MaxMind DB (`.mmdb`) country ISO reader.
///
/// Supports both MetaCubeX `Country.mmdb` (direct lowercase ISO string leaf such as `"cn"`)
/// and standard GeoLite2 Country MMDB (map leaf `{"country": {"iso_code": "CN"}}` or
/// `{"registered_country": {"iso_code": "CN"}}`), across 24/28/32-bit search-tree records.
#[derive(Debug, Clone)]
pub struct MmdbCountryReader {
    data: Vec<u8>,
    node_count: usize,
    record_size: usize,
    node_byte_size: usize,
    ip_version: u16,
    data_section_start: usize,
}

#[derive(Debug, Clone)]
enum MmdbValue {
    String(String),
    Uint(u64),
    Map(HashMap<String, MmdbValue>),
    Other,
}

impl MmdbCountryReader {
    /// Load and validate a `.mmdb` file from disk. Returns `None` on I/O or format errors.
    pub fn from_file(path: &Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        Self::from_bytes(bytes)
    }

    /// Parse and validate an in-memory `.mmdb` payload without ever panicking on malformed input.
    pub fn from_bytes(data: Vec<u8>) -> Option<Self> {
        let marker_pos = find_last_subslice(&data, MMDB_METADATA_MARKER)?;
        let meta_start = marker_pos.checked_add(MMDB_METADATA_MARKER.len())?;
        let mut budget = MMDB_MAX_DECODE_STEPS;
        let (meta_val, _) = decode_mmdb_value(&data, meta_start, meta_start, 0, &mut budget)?;
        let MmdbValue::Map(meta) = meta_val else {
            return None;
        };

        let node_count = match meta.get("node_count") {
            Some(MmdbValue::Uint(v)) => usize::try_from(*v).ok()?,
            _ => return None,
        };
        let record_size = match meta.get("record_size") {
            Some(MmdbValue::Uint(v)) => usize::try_from(*v).ok()?,
            _ => return None,
        };
        let ip_version = match meta.get("ip_version") {
            Some(MmdbValue::Uint(v)) => u16::try_from(*v).ok()?,
            _ => 6,
        };

        if node_count == 0 || !matches!(record_size, 24 | 28 | 32) {
            return None;
        }
        let node_byte_size = (record_size * 2) / 8;
        let tree_size = node_count.checked_mul(node_byte_size)?;
        let data_section_start = tree_size.checked_add(16)?;
        if data_section_start > data.len() {
            return None;
        }

        Some(Self {
            data,
            node_count,
            record_size,
            node_byte_size,
            ip_version,
            data_section_start,
        })
    }

    /// Lookup uppercase ISO-3166-1 alpha-2 country code (e.g. `"CN"`, `"TW"`, `"JP"`, `"US"`).
    pub fn lookup_iso_code(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => {
                if self.ip_version == 6 {
                    // Try standard MaxMind 96-zero-bit IPv4 subtree first, then ::ffff:0:0/96.
                    self.lookup_v6_bits(v4.to_ipv6_compatible().octets())
                        .or_else(|| self.lookup_v6_bits(v4.to_ipv6_mapped().octets()))
                } else {
                    self.lookup_bits(&v4.octets())
                }
            }
            IpAddr::V6(v6) => {
                if self.ip_version != 6 {
                    return None;
                }
                self.lookup_v6_bits(v6.octets())
            }
        }
    }

    fn lookup_v6_bits(&self, octets: [u8; 16]) -> Option<String> {
        self.lookup_bits(&octets)
    }

    fn lookup_bits(&self, octets: &[u8]) -> Option<String> {
        let mut node = 0usize;
        for &byte in octets {
            for shift in (0..8).rev() {
                let bit = (byte >> shift) & 1;
                let rec = self.read_record(node, bit == 1)?;
                if rec == self.node_count {
                    return None;
                }
                if rec > self.node_count {
                    let rel = rec.checked_sub(self.node_count)?.checked_sub(16)?;
                    let offset = self.data_section_start.checked_add(rel)?;
                    let mut budget = MMDB_MAX_DECODE_STEPS;
                    let (val, _) = decode_mmdb_value(
                        &self.data,
                        offset,
                        self.data_section_start,
                        0,
                        &mut budget,
                    )?;
                    return extract_iso_code(&val);
                }
                node = rec;
            }
        }
        None
    }

    fn read_record(&self, node: usize, right: bool) -> Option<usize> {
        let base = node.checked_mul(self.node_byte_size)?;
        let end = base.checked_add(self.node_byte_size)?;
        let slice = self.data.get(base..end)?;
        let val: u32 = match self.record_size {
            24 => {
                let b = if right { &slice[3..6] } else { &slice[0..3] };
                ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32)
            }
            28 => {
                let mid = slice[3];
                if !right {
                    (((mid >> 4) as u32) << 24)
                        | ((slice[0] as u32) << 16)
                        | ((slice[1] as u32) << 8)
                        | (slice[2] as u32)
                } else {
                    (((mid & 0x0f) as u32) << 24)
                        | ((slice[4] as u32) << 16)
                        | ((slice[5] as u32) << 8)
                        | (slice[6] as u32)
                }
            }
            32 => {
                let b = if right { &slice[4..8] } else { &slice[0..4] };
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            }
            _ => return None,
        };
        usize::try_from(val).ok()
    }
}

fn find_last_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn extract_iso_code(val: &MmdbValue) -> Option<String> {
    match val {
        MmdbValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
                Some(trimmed.to_ascii_uppercase())
            } else {
                None
            }
        }
        MmdbValue::Map(map) => {
            for key in ["country", "registered_country"] {
                if let Some(sub) = map.get(key) {
                    if let Some(code) = extract_iso_code(sub) {
                        return Some(code);
                    }
                }
            }
            if let Some(MmdbValue::String(code)) = map.get("iso_code") {
                let trimmed = code.trim();
                if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
                    return Some(trimmed.to_ascii_uppercase());
                }
            }
            None
        }
        _ => None,
    }
}

fn decode_mmdb_value(
    buf: &[u8],
    pos: usize,
    data_base: usize,
    depth: usize,
    budget: &mut usize,
) -> Option<(MmdbValue, usize)> {
    if depth > MMDB_MAX_NESTING_DEPTH || *budget == 0 {
        return None;
    }
    *budget -= 1;
    let ctrl = *buf.get(pos)?;
    let mut cur = pos + 1;
    let mut dtype = ctrl >> 5;

    // Pointer type (1)
    if dtype == 1 {
        if depth >= MMDB_MAX_POINTER_DEPTH {
            return None;
        }
        let psize = (ctrl >> 3) & 0x03;
        let val = (ctrl & 0x07) as usize;
        let rel = match psize {
            0 => {
                let b0 = *buf.get(cur)? as usize;
                cur += 1;
                (val << 8) | b0
            }
            1 => {
                let b0 = *buf.get(cur)? as usize;
                let b1 = *buf.get(cur + 1)? as usize;
                cur += 2;
                ((val << 16) | (b0 << 8) | b1).checked_add(2048)?
            }
            2 => {
                let b0 = *buf.get(cur)? as usize;
                let b1 = *buf.get(cur + 1)? as usize;
                let b2 = *buf.get(cur + 2)? as usize;
                cur += 3;
                ((val << 24) | (b0 << 16) | (b1 << 8) | b2).checked_add(526_336)?
            }
            3 => {
                let bytes = buf.get(cur..cur + 4)?;
                cur += 4;
                u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
            }
            _ => return None,
        };
        let target = data_base.checked_add(rel)?;
        let (pointed, _) = decode_mmdb_value(buf, target, data_base, depth + 1, budget)?;
        return Some((pointed, cur));
    }

    // Extended type (0)
    if dtype == 0 {
        dtype = buf.get(cur)?.checked_add(7)?;
        cur += 1;
    }

    let mut size = (ctrl & 0x1f) as usize;
    if size == 29 {
        size = 29usize.checked_add(*buf.get(cur)? as usize)?;
        cur += 1;
    } else if size == 30 {
        let bytes = buf.get(cur..cur + 2)?;
        cur += 2;
        size = 285usize.checked_add(u16::from_be_bytes([bytes[0], bytes[1]]) as usize)?;
    } else if size == 31 {
        let bytes = buf.get(cur..cur + 3)?;
        cur += 3;
        let ext = ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize);
        size = 65_821usize.checked_add(ext)?;
    }

    match dtype {
        // UTF-8 string
        2 => {
            let end = cur.checked_add(size)?;
            let slice = buf.get(cur..end)?;
            let text = String::from_utf8_lossy(slice).into_owned();
            Some((MmdbValue::String(text), end))
        }
        // Unsigned integers (uint16=5, uint32=6, uint64=9, uint128=10)
        5 | 6 | 9 | 10 => {
            if size > 16 {
                return None;
            }
            let end = cur.checked_add(size)?;
            let slice = buf.get(cur..end)?;
            let mut acc: u64 = 0;
            for &b in slice {
                acc = (acc << 8) | u64::from(b);
            }
            Some((MmdbValue::Uint(acc), end))
        }
        // Map (7)
        7 => {
            // Cap unreasonable malformed map sizes to avoid DoS allocations.
            if size > 4096 {
                return None;
            }
            let mut map = HashMap::with_capacity(size.min(32));
            for _ in 0..size {
                let (k_val, next_pos) = decode_mmdb_value(buf, cur, data_base, depth + 1, budget)?;
                let (v_val, after_val) =
                    decode_mmdb_value(buf, next_pos, data_base, depth + 1, budget)?;
                cur = after_val;
                if let MmdbValue::String(k) = k_val {
                    map.insert(k, v_val);
                }
            }
            Some((MmdbValue::Map(map), cur))
        }
        // Array (11)
        11 => {
            if size > 4096 {
                return None;
            }
            for _ in 0..size {
                let (_, next_pos) = decode_mmdb_value(buf, cur, data_base, depth + 1, budget)?;
                cur = next_pos;
            }
            Some((MmdbValue::Other, cur))
        }
        // Boolean (14) carries value in size bits, zero payload bytes.
        14 => Some((MmdbValue::Other, cur)),
        // Fixed-byte / opaque payloads (double=3, bytes=4, int32=8, float=15)
        3 | 4 | 8 | 15 => {
            let end = cur.checked_add(size)?;
            if end > buf.len() {
                return None;
            }
            Some((MmdbValue::Other, end))
        }
        _ => None,
    }
}

/// Returns `true` for Fake-IP (`198.18.0.0/15`), loopback, private RFC1918, CGNAT, link-local,
/// multicast, unspecified, or documentation addresses that must NEVER be classified as a real
/// public domestic or overseas entry IP.
pub fn is_non_routable_or_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_routable_or_fake_v4(v4),
        IpAddr::V6(v6) => is_non_routable_or_fake_v6(v6),
    }
}

fn is_non_routable_or_fake_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_unspecified()
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        // 100.64.0.0/10 CGNAT
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        // 198.18.0.0/15 Mihomo Fake-IP & RFC2544 benchmark
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 reserved
        || o[0] >= 240
}

fn is_non_routable_or_fake_v6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_non_routable_or_fake_v4(mapped);
    }
    let segs = v6.segments();
    v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        // fc00::/7 Unique Local (includes Mihomo IPv6 fake-ip fcbc::/18)
        || (segs[0] & 0xfe00) == 0xfc00
        // fe80::/10 Link-local
        || (segs[0] & 0xffc0) == 0xfe80
}

/// Classify a single IP address as China Mainland (`Some(true)`), overseas/cross-border
/// (`Some(false)` — including `TW`, `HK`, `MO`, `JP`, `SG`, `US`, `EU`), or unclassifiable
/// (`None` for Fake-IP/private/non-routable addresses).
///
/// For IPv4, the built-in compact China Mainland CIDR table (`is_domestic_ipv4`) is checked first
/// so stale or mislabeled MMDB entries cannot falsely classify known mainland IPv4 blocks as
/// overseas; otherwise `Country.mmdb` is consulted.
pub fn classify_ip_is_cn(ip: IpAddr, mmdb: Option<&MmdbCountryReader>) -> Option<bool> {
    if is_non_routable_or_fake_ip(ip) {
        return None;
    }
    if let IpAddr::V4(v4) = ip {
        if is_domestic_ipv4(v4) {
            return Some(true);
        }
    }
    if let Some(reader) = mmdb {
        if let Some(iso) = reader.lookup_iso_code(ip) {
            return Some(iso.eq_ignore_ascii_case("CN"));
        }
    }
    match ip {
        IpAddr::V4(_) => Some(false),
        IpAddr::V6(_) => None,
    }
}

/// Classify a set of candidate IP addresses returned for a single host.
/// - Fake-IPs and non-routable addresses are discarded.
/// - Returns `Some(true)` if any valid public IP belongs to China Mainland (domestic entry).
/// - Returns `Some(false)` if at least one valid public IP is classified and all are overseas.
/// - Returns `None` if no valid public IP could be classified.
pub fn classify_ip_list_is_cn(ips: &[IpAddr], mmdb: Option<&MmdbCountryReader>) -> Option<bool> {
    let mut saw_overseas = false;
    for &ip in ips {
        match classify_ip_is_cn(ip, mmdb) {
            Some(true) => return Some(true),
            Some(false) => saw_overseas = true,
            None => {}
        }
    }
    if saw_overseas {
        Some(false)
    } else {
        None
    }
}

fn normalize_host_key(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn is_valid_doh_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

async fn query_doh_records(
    client: &reqwest::Client,
    endpoint: &str,
    host: &str,
    qtype: &str,
) -> Option<(u64, Vec<IpAddr>)> {
    let mut url = reqwest::Url::parse(endpoint).ok()?;
    url.query_pairs_mut()
        .append_pair("name", host)
        .append_pair("type", qtype);
    let resp = client
        .get(url)
        .header("Accept", "application/dns-json")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<serde_json::Value>().await.ok()?;
    let dns_status = body.get("Status").and_then(|v| v.as_u64()).unwrap_or(2);
    let mut ips = Vec::new();
    if let Some(answers) = body.get("Answer").and_then(|v| v.as_array()) {
        for ans in answers {
            let rtype = ans.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
            if rtype != 1 && rtype != 28 {
                continue;
            }
            if let Some(raw_ip) = ans.get("data").and_then(|v| v.as_str()) {
                if let Ok(ip) = raw_ip.trim().parse::<IpAddr>() {
                    if !is_non_routable_or_fake_ip(ip) {
                        ips.push(ip);
                    }
                }
            }
        }
    }
    Some((dns_status, ips))
}

async fn resolve_host_via_doh(client: &reqwest::Client, host: &str) -> Vec<IpAddr> {
    if !is_valid_doh_hostname(host) {
        return Vec::new();
    }
    for endpoint in DOH_ENDPOINTS {
        let Some((status_a, ips_a)) = query_doh_records(client, endpoint, host, "1").await else {
            continue;
        };
        if !ips_a.is_empty() {
            return ips_a;
        }
        // NODATA on A record (Status == 0): try AAAA once for IPv6-only :443 domains.
        if status_a == 0 {
            if let Some((_, ips_aaaa)) = query_doh_records(client, endpoint, host, "28").await {
                if !ips_aaaa.is_empty() {
                    return ips_aaaa;
                }
            }
            return Vec::new();
        }
        // Authoritative NXDOMAIN (Status == 3): no need to hammer fallback.
        if status_a == 3 {
            return Vec::new();
        }
    }
    Vec::new()
}

/// Resolve IPv4 (`A`) records for a single domain via direct AliDNS HTTPS DoH JSON
/// (`223.5.5.5` with `223.6.6.6` fallback), filtering out Fake-IP and non-routable
/// addresses while preserving answer order and deduplicating results.
pub(crate) async fn resolve_ipv4_via_ali_doh(
    client: &reqwest::Client,
    host: &str,
) -> Vec<Ipv4Addr> {
    let Some(normalized) = normalize_host_key(host) else {
        return Vec::new();
    };
    if !is_valid_doh_hostname(&normalized) {
        return Vec::new();
    }
    for endpoint in DOH_ENDPOINTS {
        let Some((status_a, ips_a)) = query_doh_records(client, endpoint, &normalized, "1").await
        else {
            continue;
        };
        let mut seen = HashSet::new();
        let mut v4s = Vec::new();
        for ip in ips_a {
            let IpAddr::V4(v4) = ip else {
                continue;
            };
            if !is_non_routable_or_fake_ip(IpAddr::V4(v4)) && seen.insert(v4) {
                v4s.push(v4);
            }
        }
        if !v4s.is_empty() {
            return v4s;
        }
        // Authoritative NXDOMAIN (Status == 3): no need to query the fallback endpoint.
        if status_a == 3 {
            return Vec::new();
        }
    }
    Vec::new()
}

/// Resolve and classify a deduplicated set of `:443` proxy server hostnames/IPs.
///
/// Pure IP literals are classified locally with zero network I/O. Domain hosts are resolved
/// concurrently (bounded to 8 in-flight requests) via direct domestic HTTPS DoH (`223.5.5.5` /
/// `1.12.12.12`, `.no_proxy()`) so TUN `any:53` Fake-IP hijacking cannot poison results.
///
/// Returned map keys are normalized lowercase host strings (`server.trim().to_ascii_lowercase()`).
/// Hosts that fail DNS resolution or resolve only to Fake-IP/non-routable addresses are omitted
/// so callers treat them as unknown (`None`) rather than falsely skipping them.
pub async fn classify_443_hosts_is_cn(
    raw_hosts: &[String],
    mmdb_path: Option<&Path>,
) -> HashMap<String, bool> {
    let mut unique_hosts: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in raw_hosts {
        if let Some(key) = normalize_host_key(raw) {
            if seen.insert(key.clone()) {
                unique_hosts.push(key);
            }
        }
    }
    if unique_hosts.is_empty() {
        return HashMap::new();
    }

    let mmdb: Option<Arc<MmdbCountryReader>> = match mmdb_path {
        Some(p) if p.is_file() => {
            let owned = p.to_path_buf();
            tokio::task::spawn_blocking(move || MmdbCountryReader::from_file(&owned))
                .await
                .ok()
                .flatten()
                .map(Arc::new)
        }
        _ => None,
    };

    let mut results: HashMap<String, bool> = HashMap::new();
    let mut domain_hosts: Vec<String> = Vec::new();

    for host in unique_hosts {
        if let Some(ip) = parse_server_ip(&host) {
            if let Some(is_cn) = classify_ip_is_cn(ip, mmdb.as_deref()) {
                results.insert(host, is_cn);
            }
        } else {
            domain_hosts.push(host);
        }
    }

    if domain_hosts.is_empty() {
        return results;
    }

    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(DOH_PER_REQUEST_TIMEOUT_MS))
        .connect_timeout(Duration::from_millis(1500))
        .pool_max_idle_per_host(4)
        .build()
    else {
        return results;
    };

    let sem = Arc::new(Semaphore::new(RESOLVE_CONCURRENCY));
    let mut handles = Vec::with_capacity(domain_hosts.len());
    for host in domain_hosts {
        let client_c = client.clone();
        let mmdb_c = mmdb.clone();
        let sem_c = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem_c.acquire_owned().await else {
                return (host, None);
            };
            let ips = resolve_host_via_doh(&client_c, &host).await;
            let verdict = classify_ip_list_is_cn(&ips, mmdb_c.as_deref());
            (host, verdict)
        }));
    }

    for handle in handles {
        if let Ok((host, Some(is_cn))) = handle.await {
            results.insert(host, is_cn);
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid IPv4 24-bit MMDB in memory:
    /// - bit0 == 0 (first octet < 128) -> `"cn"`
    /// - bit0 == 1 (first octet >= 128) -> `{"country":{"iso_code":"JP"}}`
    fn build_minimal_test_mmdb() -> Vec<u8> {
        let mut out = Vec::new();
        // Search tree: 1 node (node_count = 1), 24-bit records => 6 bytes.
        // Record value for data at offset `off` from data_section_start is `node_count + 16 + off`.
        // Entry 0 (offset 0): UTF-8 string "cn" => ctrl=(2<<5)|2 = 0x42, b"cn" (3 bytes)
        let entry0_off: u32 = 0;
        let entry1_off: u32 = 3;
        let left_rec: u32 = 1 + 16 + entry0_off;
        let right_rec: u32 = 1 + 16 + entry1_off;
        out.extend_from_slice(&left_rec.to_be_bytes()[1..4]);
        out.extend_from_slice(&right_rec.to_be_bytes()[1..4]);
        // 16-byte null separator before data section
        out.extend_from_slice(&[0u8; 16]);

        // Data entry 0: "cn"
        out.push((2u8 << 5) | 2);
        out.extend_from_slice(b"cn");

        // Data entry 1: {"country": {"iso_code": "JP"}}
        out.push((7u8 << 5) | 1); // map of 1
        out.push((2u8 << 5) | 7); // "country"
        out.extend_from_slice(b"country");
        out.push((7u8 << 5) | 1); // map of 1
        out.push((2u8 << 5) | 8); // "iso_code"
        out.extend_from_slice(b"iso_code");
        out.push((2u8 << 5) | 2); // "JP"
        out.extend_from_slice(b"JP");

        // Metadata marker + metadata map {node_count: 1, record_size: 24, ip_version: 4}
        out.extend_from_slice(MMDB_METADATA_MARKER);
        out.push((7u8 << 5) | 3); // map of 3
        // "node_count": uint32(1)
        out.push((2u8 << 5) | 10);
        out.extend_from_slice(b"node_count");
        out.push((6u8 << 5) | 1);
        out.push(1);
        // "record_size": uint16(24)
        out.push((2u8 << 5) | 11);
        out.extend_from_slice(b"record_size");
        out.push((5u8 << 5) | 1);
        out.push(24);
        // "ip_version": uint16(4)
        out.push((2u8 << 5) | 10);
        out.extend_from_slice(b"ip_version");
        out.push((5u8 << 5) | 1);
        out.push(4);
        out
    }

    #[test]
    fn fake_ip_and_private_ranges_are_never_misclassified() {
        let fake_ips = [
            "198.18.0.67",
            "198.18.0.88",
            "198.19.255.254",
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fcbc::1",
        ];
        for raw in fake_ips {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_non_routable_or_fake_ip(ip), "{raw} must be filtered");
            assert_eq!(classify_ip_is_cn(ip, None), None, "{raw} must yield None");
        }
    }

    #[test]
    fn fallback_domestic_ipv4_distinguishes_cn_from_overseas() {
        // China Mainland public DNS / ISP IPs
        assert_eq!(
            classify_ip_is_cn(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), None),
            Some(true)
        );
        assert_eq!(
            classify_ip_is_cn(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)), None),
            Some(true)
        );
        // Overseas public DNS / cloud IPs
        assert_eq!(
            classify_ip_is_cn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), None),
            Some(false)
        );
        assert_eq!(
            classify_ip_is_cn(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), None),
            Some(false)
        );
        assert_eq!(
            classify_ip_is_cn(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), None),
            Some(false)
        );
        assert_eq!(
            classify_ip_is_cn(IpAddr::V4(Ipv4Addr::new(133, 167, 1, 1)), None),
            Some(false)
        );
    }

    #[test]
    fn mmdb_reader_parses_both_string_and_map_formats_and_rejects_corrupt_input() {
        let bytes = build_minimal_test_mmdb();
        let reader = MmdbCountryReader::from_bytes(bytes).expect("minimal MMDB must parse");
        let left_ip = IpAddr::V4(Ipv4Addr::new(43, 143, 1, 1));
        let right_ip = IpAddr::V4(Ipv4Addr::new(133, 167, 1, 1));
        assert_eq!(reader.lookup_iso_code(left_ip), Some("CN".to_string()));
        assert_eq!(reader.lookup_iso_code(right_ip), Some("JP".to_string()));
        assert_eq!(classify_ip_is_cn(left_ip, Some(&reader)), Some(true));
        assert_eq!(classify_ip_is_cn(right_ip, Some(&reader)), Some(false));
        // Fake-IP still strictly returns None even with MMDB present
        assert_eq!(
            classify_ip_is_cn(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 67)), Some(&reader)),
            None
        );

        // Corrupt / truncated payloads must return None without panicking
        assert!(MmdbCountryReader::from_bytes(Vec::new()).is_none());
        assert!(MmdbCountryReader::from_bytes(b"corrupt data".to_vec()).is_none());
        assert!(MmdbCountryReader::from_bytes(MMDB_METADATA_MARKER.to_vec()).is_none());
    }

    #[test]
    fn classify_ip_list_filters_fake_ips_and_prefers_domestic_entry() {
        let fake_only: Vec<IpAddr> = vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 67))];
        assert_eq!(classify_ip_list_is_cn(&fake_only, None), None);

        let overseas: Vec<IpAddr> = vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ];
        assert_eq!(classify_ip_list_is_cn(&overseas, None), Some(false));

        let mixed_cn: Vec<IpAddr> = vec![
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 67)),
            IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        ];
        assert_eq!(classify_ip_list_is_cn(&mixed_cn, None), Some(true));
    }
}
