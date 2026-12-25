//! Dynamic DoH resolution, strict `Country.mmdb` CN validation, and local disk caching
//! for domestic IM (QQ / WeChat) TUN route-exclude `/24` CIDR bypasses.
//!
//! Why this module exists:
//! - Domestic IM desktop clients (QQ / WeChat) open direct IPv4 connections to mainland
//!   front-end access servers. Under Mihomo TUN with `auto-route: true`, forcing those
//!   long-lived proprietary connections through the virtual NIC can cause reconnect churn
//!   or stall when mixed with proxy/DNS reloads.
//! - Rather than hardcoding volatile third-party public IP blocks in source code, this
//!   module resolves well-known QQ/WeChat access hostnames over direct AliDNS HTTPS DoH
//!   (`223.5.5.5` / `223.6.6.6`, `.no_proxy()`), strictly verifies every candidate IPv4
//!   is China Mainland (`Country.mmdb` is the sole authority whenever present; the built-in
//!   `is_domestic_ipv4` table is used strictly as a fallback when `Country.mmdb` is absent),
//!   validates that the derived `/24` does not touch private/reserved or Fake-IP address
//!   space, and persists a bounded 7-day rolling cache on disk for instant zero-network
//!   consumption during Mihomo YAML compilation.

use crate::core_adapter::ActiveConnection;
use crate::models::AppConfig;
use crate::paths::AppPaths;
use crate::preaccel::entry_geo::{
    MmdbCountryReader, is_non_routable_or_fake_ip, resolve_ipv4_via_ali_doh,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

static CACHE_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Cache file name persisted under `<data_dir>`.
pub const DOMESTIC_IM_BYPASS_CACHE_FILENAME: &str = "domestic-im-bypass-cache.json";

/// Authoritative runtime TUN `route-exclude-address` baseline metadata persisted under
/// `<runtime_dir>`, tied to the exact SHA-256 of the applied `runtime.yaml`.
pub const APPLIED_TUN_ROUTE_EXCLUDE_META_FILENAME: &str = "tun-route-exclude-applied.json";

const APPLIED_TUN_META_SCHEMA_VERSION: u32 = 1;
const MAX_APPLIED_TUN_META_BYTES: u64 = 64 * 1024;

/// Maximum number of CIDRs (`/24` or narrow `/32`) retained in the rolling domestic IM & remote-desktop bypass cache.
pub const MAX_DOMESTIC_IM_BYPASS_CIDRS: usize = 72;

/// Time-to-live for each cached bypass entry (7 days).
pub const DOMESTIC_IM_BYPASS_CACHE_TTL_SECS: i64 = 7 * 24 * 3600;

/// Maximum tolerated future clock skew for cached `last_seen` timestamps (15 minutes).
/// Entries stamped further in the future (e.g. after system clock rollback) are rejected so they
/// cannot outlive TTL indefinitely.
pub const MAX_ALLOWED_FUTURE_CLOCK_SKEW_SECS: i64 = 15 * 60;

/// Refresh interval after which the cache is considered stale (6 hours).
pub const DOMESTIC_IM_BYPASS_REFRESH_INTERVAL_SECS: i64 = 6 * 3600;

/// Well-known domestic IM (QQ / WeChat) and domestic remote-desktop (ToDesk / GameViewer)
/// access hostnames queried via direct AliDNS DoH.
pub const DOMESTIC_IM_BYPASS_DOMAINS: &[&str] = &[
    "msfwifi.3g.qq.com",
    "configsvr.msf.3g.qq.com",
    "downv6.hwy.tcdnos.com",
    "oth.eve.mdt.qq.com",
    "short.weixin.qq.com",
    "long.weixin.qq.com",
    "szshort.weixin.qq.com",
    "szlong.weixin.qq.com",
    "abtest.todesk.com",
    "nrd-file.fp.ps.netease.com",
    "sig-3303-e.nrd.nie.163.com",
];

/// Domestic IM desktop process names eligible for runtime TUN-bypass `/24` observation.
const DOMESTIC_IM_OBSERVED_PROCESSES: &[&str] = &[
    "qq.exe",
    "qqex.exe",
    "tim.exe",
    "wechat.exe",
    "wechatappex.exe",
    "weixin.exe",
    "qq",
    "wechat",
    "weixin",
];

/// Domestic remote-desktop service/client processes whose high-FPS UDP/TCP relay & P2P streams
/// should bypass userspace Wintun directly over the physical NIC once validated as CN public `/24`.
const DOMESTIC_REMOTE_DESKTOP_OBSERVED_PROCESSES: &[&str] = &[
    "todesk.exe",
    "todesk_service.exe",
    "todesk_session.exe",
    "todesk_desktop.exe",
    "gameviewer.exe",
    "gameviewerserver.exe",
    "gameviewerhealthd.exe",
    "gameviewerservice.exe",
    "sunloginclient.exe",
    "orayremote.exe",
    "todesk",
    "gameviewer",
];

/// Self-hosted / P2P game & desktop streaming clients (Moonlight / Sunshine / Apollo).
/// Because these clients can connect to arbitrary hosts worldwide, runtime observation ONLY emits
/// exact `/32` host routes (never widened to `/24`) and only after strict `Country.mmdb` CN validation
/// on pure `DIRECT` TUN connections.
const DOMESTIC_STREAMING_HOST_ONLY_PROCESSES: &[&str] = &[
    "moonlight.exe",
    "sunshine.exe",
    "apollo.exe",
    "moonlight",
    "sunshine",
    "apollo",
];

/// Standard Tencent QQ / WeChat bare-IP access ports accepted when NTQQ/WeChat connects
/// directly to built-in IP pools without DNS (`conn.host` empty).
const DOMESTIC_IM_BARE_IP_PORTS: &[&str] = &["80", "443", "8000", "8080", "14000", "14001", "14080"];

/// Known Tencent IM domain suffixes accepted when `conn.host` is populated.
const DOMESTIC_IM_HOST_SUFFIXES: &[&str] = &[
    ".qq.com",
    ".tencent.com",
    ".tcdnos.com",
    ".qpic.cn",
    ".myqcloud.com",
];

/// Known domestic remote-desktop domain suffixes accepted when `conn.host` is populated.
const DOMESTIC_REMOTE_DESKTOP_HOST_SUFFIXES: &[&str] = &[
    ".todesk.com",
    ".nrd.nie.163.com",
    ".fp.ps.netease.com",
    ".uu.163.com",
    ".oray.com",
    ".oray.net",
];

const CACHE_SCHEMA_VERSION: u32 = 1;
const DOH_CLIENT_TIMEOUT_MS: u64 = 1200;
const REFRESH_TOTAL_TIMEOUT_MS: u64 = 1500;

/// Read-only status snapshot of the local domestic IM TUN bypass CIDR cache.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomesticImBypassCacheStatus {
    pub cached_cidrs: Vec<String>,
    pub count: usize,
    pub updated_at: Option<String>,
    pub stale: bool,
}

/// Summary returned after an active DoH refresh of the domestic IM TUN bypass CIDR cache.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomesticImBypassRefreshResult {
    pub cidrs: Vec<String>,
    pub added_count: usize,
    pub total_count: usize,
    pub updated_at: Option<String>,
    pub changed: bool,
    pub domains_queried: usize,
    pub domains_resolved: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CachedBypassCidrEntry {
    cidr: String,
    last_seen: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
struct DomesticImBypassCacheFile {
    version: u32,
    updated_at: Option<String>,
    entries: Vec<CachedBypassCidrEntry>,
}

/// Authoritative snapshot of the TUN `route-exclude-address` inputs that produced the currently
/// active on-disk `runtime.yaml`, bound strictly to `runtime_yaml_sha256`.
///
/// This eliminates heuristic guessing across process boundaries (CLI reloads, zero-downtime shell
/// hot-swaps): deleted manual `/24` entries can never be misclassified as expired IM cache entries,
/// and newly enabling `bypass_domestic_im_tun` (0 -> N) is always detected cleanly.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppliedTunRouteExcludeMeta {
    pub version: u32,
    pub runtime_yaml_sha256: String,
    pub im_bypass_enabled: bool,
    pub has_explicit_override: bool,
    pub has_override_merge_path: bool,
    pub auto_route: bool,
    pub user_route_excludes: Vec<String>,
    pub fake_ip_range: String,
    pub applied_im_cidrs: Vec<String>,
}

/// Resolve the canonical cache file path `<data_dir>/domestic-im-bypass-cache.json`.
pub fn cache_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DOMESTIC_IM_BYPASS_CACHE_FILENAME)
}

/// Resolve the authoritative applied TUN route-exclude metadata path under `<runtime_dir>`.
pub fn applied_tun_route_exclude_meta_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(APPLIED_TUN_ROUTE_EXCLUDE_META_FILENAME)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Build an authoritative [`AppliedTunRouteExcludeMeta`] record for a newly written `runtime.yaml`.
pub fn build_applied_tun_route_exclude_meta(
    runtime_yaml_sha256: &str,
    cfg: &AppConfig,
    applied_im_cidrs: &[String],
) -> AppliedTunRouteExcludeMeta {
    let fake_ranges = config_fake_ip_ranges(cfg);
    let mut seen: HashSet<String> = HashSet::new();
    let mut normalized_im: Vec<String> = Vec::new();
    for raw in applied_im_cidrs {
        if let Some(canonical) = validate_bypass_slash24_str(raw, &fake_ranges) {
            if seen.insert(canonical.clone()) {
                normalized_im.push(canonical);
            }
        }
    }
    AppliedTunRouteExcludeMeta {
        version: APPLIED_TUN_META_SCHEMA_VERSION,
        runtime_yaml_sha256: runtime_yaml_sha256.trim().to_ascii_lowercase(),
        im_bypass_enabled:
            crate::core_adapter::config_compiler::is_effective_domestic_im_tun_bypass_enabled(cfg),
        has_explicit_override:
            crate::core_adapter::config_compiler::config_has_explicit_tun_route_exclude_override(
                cfg,
            ),
        has_override_merge_path: !cfg
            .rules_override
            .override_merge_path
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty(),
        auto_route: cfg.tun.auto_route,
        user_route_excludes: cfg.tun.route_exclude_addresses.clone(),
        fake_ip_range: cfg.dns.fake_ip_range.trim().to_string(),
        applied_im_cidrs: normalized_im,
    }
}

/// Atomically persist `<runtime_dir>/tun-route-exclude-applied.json`.
pub fn write_applied_tun_route_exclude_meta(
    runtime_dir: &Path,
    meta: &AppliedTunRouteExcludeMeta,
) -> crate::CatResult<()> {
    let path = applied_tun_route_exclude_meta_path(runtime_dir);
    let bytes = serde_json::to_vec_pretty(meta)?;
    AppPaths::atomic_write(&path, &bytes)
}

/// Remove any stale `<runtime_dir>/tun-route-exclude-applied.json` (e.g. when TUN is disabled).
pub fn remove_applied_tun_route_exclude_meta(runtime_dir: &Path) {
    let _ = std::fs::remove_file(applied_tun_route_exclude_meta_path(runtime_dir));
}

/// Read `<runtime_dir>/tun-route-exclude-applied.json` ONLY when it is bounded in size (`<= 64 KiB`)
/// and its `runtime_yaml_sha256` matches `expected_runtime_yaml_sha` verbatim.
pub fn read_applied_tun_route_exclude_meta_for_sha(
    runtime_dir: &Path,
    expected_runtime_yaml_sha: &str,
) -> Option<AppliedTunRouteExcludeMeta> {
    let expected = expected_runtime_yaml_sha.trim();
    if expected.is_empty() {
        return None;
    }
    let path = applied_tun_route_exclude_meta_path(runtime_dir);
    let meta_len = std::fs::metadata(&path).ok()?.len();
    if meta_len == 0 || meta_len > MAX_APPLIED_TUN_META_BYTES {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    let parsed: AppliedTunRouteExcludeMeta = serde_json::from_slice(&bytes).ok()?;
    if parsed.version != APPLIED_TUN_META_SCHEMA_VERSION
        || !parsed.runtime_yaml_sha256.eq_ignore_ascii_case(expected)
    {
        return None;
    }
    Some(parsed)
}

/// Read `<runtime_dir>/tun-route-exclude-applied.json` ONLY when it matches the SHA-256 of the
/// current on-disk `runtime_yaml_path`.
pub fn read_applied_tun_route_exclude_meta_matching_yaml(
    runtime_dir: &Path,
    runtime_yaml_path: &Path,
) -> Option<AppliedTunRouteExcludeMeta> {
    let yaml_bytes = std::fs::read(runtime_yaml_path).ok()?;
    let yaml_sha = sha256_hex(&yaml_bytes);
    read_applied_tun_route_exclude_meta_for_sha(runtime_dir, &yaml_sha)
}

#[inline]
fn is_reserved_or_non_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    is_non_routable_or_fake_ip(IpAddr::V4(v4))
        // 0.0.0.0/8 ("this network", RFC 1122)
        || o[0] == 0
        // IETF protocol assignments /24 (RFC 6890)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
}

#[inline]
fn prefix_to_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

/// Parse an IPv4 CIDR (`a.b.c.d/prefix`) or bare IPv4 (`a.b.c.d` treated as `/32`) into
/// `(network_u32, prefix_len)`. Non-IPv4 strings (such as IPv6 CIDRs) return `None`.
fn parse_ipv4_cidr(raw: &str) -> Option<(u32, u8)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (ip_str, prefix) = if let Some((left, right)) = trimmed.split_once('/') {
        let p = right.trim().parse::<u8>().ok()?;
        if p > 32 {
            return None;
        }
        (left.trim(), p)
    } else {
        (trimmed, 32)
    };
    let ip = ip_str.parse::<Ipv4Addr>().ok()?;
    let mask = prefix_to_mask(prefix);
    Some((u32::from(ip) & mask, prefix))
}

#[inline]
fn ipv4_cidrs_overlap(net_a: u32, prefix_a: u8, net_b: u32, prefix_b: u8) -> bool {
    let min_prefix = prefix_a.min(prefix_b);
    let mask = prefix_to_mask(min_prefix);
    (net_a & mask) == (net_b & mask)
}

fn slash24_overlaps_any_range(net_u32: u32, fake_ip_ranges: &[&str]) -> bool {
    for &raw_range in fake_ip_ranges {
        let Some((range_net, range_prefix)) = parse_ipv4_cidr(raw_range) else {
            continue;
        };
        if ipv4_cidrs_overlap(net_u32, 24, range_net, range_prefix) {
            return true;
        }
    }
    false
}

fn slash32_overlaps_any_range(ip_u32: u32, fake_ip_ranges: &[&str]) -> bool {
    for &raw_range in fake_ip_ranges {
        let Some((range_net, range_prefix)) = parse_ipv4_cidr(raw_range) else {
            continue;
        };
        if ipv4_cidrs_overlap(ip_u32, 32, range_net, range_prefix) {
            return true;
        }
    }
    false
}

/// Validate a cached or candidate bypass CIDR strictly:
/// - accepts canonical public IPv4 `/24` (`a.b.c.0/24`) or exact public host `/32` (`a.b.c.d/32`),
/// - rejects internal whitespace, leading zeros, private/reserved endpoints, or Fake-IP overlap.
fn validate_bypass_cidr_str(raw: &str, fake_ip_ranges: &[&str]) -> Option<String> {
    let trimmed = raw.trim();
    let (ip_part, prefix_part) = trimmed.split_once('/')?;
    match prefix_part {
        "24" => validate_bypass_slash24_str(trimmed, fake_ip_ranges),
        "32" => {
            let ip = ip_part.parse::<Ipv4Addr>().ok()?;
            let canonical = format!("{ip}/32");
            if trimmed != canonical {
                return None;
            }
            if is_reserved_or_non_public_v4(ip) {
                return None;
            }
            if slash32_overlaps_any_range(u32::from(ip), fake_ip_ranges) {
                return None;
            }
            Some(canonical)
        }
        _ => None,
    }
}

/// Verify that the entire `/24` containing `ip` is uniformly China Mainland public space.
/// Samples the observed IP plus spread points across the `/24` (`.0`, `.1`, `.64`, `.128`,
/// `.192`, `.254`, `.255`) so split/mixed-country `/24` blocks never widen non-CN sub-prefixes
/// into physical NIC bypass routes.
fn is_slash24_uniformly_cn_for_tun_bypass(
    ip: Ipv4Addr,
    mmdb: Option<&MmdbCountryReader>,
) -> bool {
    if !is_ip_strictly_cn_for_tun_bypass(ip, mmdb) {
        return false;
    }
    let o = ip.octets();
    for last in [0u8, 1, 64, 128, 192, 254, 255] {
        let probe = Ipv4Addr::new(o[0], o[1], o[2], last);
        if !is_ip_strictly_cn_for_tun_bypass(probe, mmdb) {
            return false;
        }
    }
    true
}

/// Validate a cached or candidate `/24` string strictly:
/// - must be a canonical IPv4 `/24` (`a.b.c.0/24`) with no internal whitespace or leading zeros,
/// - both `.0` and `.255` endpoints must be public routable addresses,
/// - must not overlap any configured `fake_ip_ranges`.
fn validate_bypass_slash24_str(raw: &str, fake_ip_ranges: &[&str]) -> Option<String> {
    let trimmed = raw.trim();
    let (ip_part, prefix_part) = trimmed.split_once('/')?;
    if prefix_part != "24" {
        return None;
    }
    let ip = ip_part.parse::<Ipv4Addr>().ok()?;
    let o = ip.octets();
    if o[3] != 0 {
        return None;
    }
    let canonical = format!("{}.{}.{}.0/24", o[0], o[1], o[2]);
    if trimmed != canonical {
        return None;
    }
    let net_addr = Ipv4Addr::new(o[0], o[1], o[2], 0);
    let bcast_addr = Ipv4Addr::new(o[0], o[1], o[2], 255);
    if is_reserved_or_non_public_v4(net_addr) || is_reserved_or_non_public_v4(bcast_addr) {
        return None;
    }
    if slash24_overlaps_any_range(u32::from(net_addr), fake_ip_ranges) {
        return None;
    }
    Some(canonical)
}

/// Strictly validate that `raw` is a canonical China Mainland public IPv4 `/24` (or `/32`) safe for
/// domestic IM/remote-desktop TUN bypass.
pub fn is_valid_cn_im_bypass_slash24(
    raw: &str,
    fake_ip_ranges: &[&str],
    mmdb: Option<&MmdbCountryReader>,
) -> Option<String> {
    let canonical = validate_bypass_cidr_str(raw, fake_ip_ranges)?;
    let (ip_part, prefix_part) = canonical.split_once('/')?;
    let ip = ip_part.parse::<Ipv4Addr>().ok()?;
    if prefix_part == "24" {
        if !is_slash24_uniformly_cn_for_tun_bypass(ip, mmdb) {
            return None;
        }
    } else if !is_ip_strictly_cn_for_tun_bypass(ip, mmdb) {
        return None;
    }
    Some(canonical)
}

/// Load `Country.mmdb` from `runtime_dir` when present and parseable.
pub fn load_mmdb_from_runtime_dir(runtime_dir: &Path) -> Option<MmdbCountryReader> {
    locate_mmdb_path(runtime_dir).and_then(|p| MmdbCountryReader::from_file(&p))
}

/// Strictly verify whether `ip` is eligible for China Mainland TUN route-exclude bypass.
///
/// Precedence rules:
/// 1. Any non-routable, private, loopback, CGNAT, link-local, multicast, reserved, or Fake-IP
///    address immediately returns `false`.
/// 2. When a `Country.mmdb` reader is provided (`mmdb.is_some()`), its ISO country lookup is
///    the **sole authority**: only `"CN"` returns `true`, and coarse `is_domestic_ipv4` ranges
///    NEVER override a non-CN or missing MMDB decision.
/// 3. Only when `mmdb.is_none()` does classification fall back to `is_domestic_ipv4(ip)`.
pub fn is_ip_strictly_cn_for_tun_bypass(
    ip: Ipv4Addr,
    mmdb: Option<&MmdbCountryReader>,
) -> bool {
    if is_reserved_or_non_public_v4(ip) {
        return false;
    }
    if let Some(reader) = mmdb {
        return reader
            .lookup_iso_code(IpAddr::V4(ip))
            .as_deref()
            .is_some_and(|iso| iso.eq_ignore_ascii_case("CN"));
    }
    crate::preaccel::global_tunnel::is_domestic_ipv4(ip)
}

/// Convert a validated China Mainland IPv4 address into a safe `/24` TUN route-exclude CIDR.
///
/// Rejects the address and returns `None` if:
/// - `is_slash24_uniformly_cn_for_tun_bypass(ip, mmdb)` is `false` (including split/mixed `/24`s);
/// - either the `/24` network address (`.0`) or broadcast address (`.255`) falls in any
///   private, loopback, link-local, CGNAT, Fake-IP, multicast, or reserved block;
/// - the `/24` overlaps any CIDR in `fake_ip_ranges` (including partial/narrow sub-ranges).
pub fn ipv4_to_validated_bypass_slash24(
    ip: Ipv4Addr,
    mmdb: Option<&MmdbCountryReader>,
    fake_ip_ranges: &[&str],
) -> Option<String> {
    if !is_slash24_uniformly_cn_for_tun_bypass(ip, mmdb) {
        return None;
    }
    let o = ip.octets();
    let net_addr = Ipv4Addr::new(o[0], o[1], o[2], 0);
    let bcast_addr = Ipv4Addr::new(o[0], o[1], o[2], 255);
    if is_reserved_or_non_public_v4(net_addr) || is_reserved_or_non_public_v4(bcast_addr) {
        return None;
    }
    if slash24_overlaps_any_range(u32::from(net_addr), fake_ip_ranges) {
        return None;
    }
    Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
}

/// Convert a validated China Mainland IPv4 address into the safest TUN route-exclude CIDR:
/// - When `allow_slash24` is true and the entire `/24` is uniformly CN public space without
///   Fake-IP overlap, emits canonical `a.b.c.0/24`.
/// - Otherwise, if the observed `ip` itself is strictly CN public space without Fake-IP overlap,
///   narrows to exact host route `a.b.c.d/32` instead of widening uncertain sibling addresses.
pub fn ipv4_to_validated_bypass_cidr(
    ip: Ipv4Addr,
    mmdb: Option<&MmdbCountryReader>,
    fake_ip_ranges: &[&str],
    allow_slash24: bool,
) -> Option<String> {
    if !is_ip_strictly_cn_for_tun_bypass(ip, mmdb) {
        return None;
    }
    if allow_slash24 {
        if let Some(slash24) = ipv4_to_validated_bypass_slash24(ip, mmdb, fake_ip_ranges) {
            return Some(slash24);
        }
    }
    if slash32_overlaps_any_range(u32::from(ip), fake_ip_ranges) {
        return None;
    }
    Some(format!("{ip}/32"))
}

fn format_utc_rfc3339(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_rfc3339_utc(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(trimmed)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

struct LoadedCacheSnapshot {
    file_exists: bool,
    valid_updated_at: Option<(String, DateTime<Utc>)>,
    /// Non-expired entries that passed canonical public `/24` validation (without Fake-IP
    /// range filtering yet), deduplicated in file order.
    active_entries: Vec<CachedBypassCidrEntry>,
}

fn load_cache_snapshot_at(data_dir: &Path, now: DateTime<Utc>) -> LoadedCacheSnapshot {
    let path = cache_file_path(data_dir);
    let file_exists = path.is_file();
    if !file_exists {
        return LoadedCacheSnapshot {
            file_exists: false,
            valid_updated_at: None,
            active_entries: Vec::new(),
        };
    }

    let Ok(raw) = std::fs::read_to_string(&path) else {
        return LoadedCacheSnapshot {
            file_exists: true,
            valid_updated_at: None,
            active_entries: Vec::new(),
        };
    };

    let Ok(parsed) = serde_json::from_str::<DomesticImBypassCacheFile>(&raw) else {
        return LoadedCacheSnapshot {
            file_exists: true,
            valid_updated_at: None,
            active_entries: Vec::new(),
        };
    };

    let valid_updated_at = parsed
        .updated_at
        .as_deref()
        .and_then(|s| parse_rfc3339_utc(s).map(|dt| (s.trim().to_string(), dt)));

    let mut seen: HashSet<String> = HashSet::new();
    let mut active_entries: Vec<CachedBypassCidrEntry> = Vec::new();
    for entry in parsed.entries {
        let Some(canonical_cidr) = validate_bypass_cidr_str(&entry.cidr, &[]) else {
            continue;
        };
        let Some(last_seen_dt) = parse_rfc3339_utc(&entry.last_seen) else {
            continue;
        };
        let age_secs = now.signed_duration_since(last_seen_dt).num_seconds();
        if age_secs >= DOMESTIC_IM_BYPASS_CACHE_TTL_SECS
            || age_secs < -MAX_ALLOWED_FUTURE_CLOCK_SKEW_SECS
        {
            continue;
        }
        if seen.insert(canonical_cidr.clone()) {
            active_entries.push(CachedBypassCidrEntry {
                cidr: canonical_cidr,
                last_seen: entry.last_seen.trim().to_string(),
            });
        }
    }

    LoadedCacheSnapshot {
        file_exists: true,
        valid_updated_at,
        active_entries,
    }
}

fn compute_is_stale(
    valid_updated_at: Option<&(String, DateTime<Utc>)>,
    has_valid_entries: bool,
    now: DateTime<Utc>,
) -> bool {
    if !has_valid_entries {
        return true;
    }
    let Some((_, updated_dt)) = valid_updated_at else {
        return true;
    };
    now.signed_duration_since(*updated_dt).num_seconds() >= DOMESTIC_IM_BYPASS_REFRESH_INTERVAL_SECS
}

fn read_cache_status_at(data_dir: &Path, now: DateTime<Utc>) -> DomesticImBypassCacheStatus {
    let snap = load_cache_snapshot_at(data_dir, now);
    let cached_cidrs: Vec<String> = snap
        .active_entries
        .into_iter()
        .take(MAX_DOMESTIC_IM_BYPASS_CIDRS)
        .map(|e| e.cidr)
        .collect();
    let count = cached_cidrs.len();
    let stale = compute_is_stale(snap.valid_updated_at.as_ref(), count > 0, now);
    let updated_at = snap.valid_updated_at.map(|(s, _)| s);
    DomesticImBypassCacheStatus {
        cached_cidrs,
        count,
        updated_at,
        stale,
    }
}

/// Pure read-only inspection of `<data_dir>/domestic-im-bypass-cache.json`.
///
/// Never performs network I/O. Filters out entries older than
/// [`DOMESTIC_IM_BYPASS_CACHE_TTL_SECS`], rejects malformed or non-public CIDRs, caps the
/// result at [`MAX_DOMESTIC_IM_BYPASS_CIDRS`], and marks `stale = true` when `updated_at`
/// is missing/invalid, older than [`DOMESTIC_IM_BYPASS_REFRESH_INTERVAL_SECS`], or the
/// validated CIDR list is empty.
pub fn read_domestic_im_bypass_cache_status(data_dir: &Path) -> DomesticImBypassCacheStatus {
    read_cache_status_at(data_dir, Utc::now())
}

fn load_effective_cidrs_at(
    data_dir: &Path,
    bypass_enabled: bool,
    tun_auto_route: bool,
    domestic_direct_enabled: bool,
    custom_rules_only: bool,
    fake_ip_ranges: &[&str],
    now: DateTime<Utc>,
) -> Vec<String> {
    if !bypass_enabled || !tun_auto_route || !domestic_direct_enabled || custom_rules_only {
        return Vec::new();
    }
    let snap = load_cache_snapshot_at(data_dir, now);
    snap.active_entries
        .into_iter()
        .filter_map(|e| validate_bypass_cidr_str(&e.cidr, fake_ip_ranges))
        .take(MAX_DOMESTIC_IM_BYPASS_CIDRS)
        .collect()
}

/// Load effective domestic IM TUN route-exclude `/24` CIDRs from the local cache.
///
/// Returns an empty list unless all four gate conditions hold:
/// `bypass_enabled && tun_auto_route && domestic_direct_enabled && !custom_rules_only`.
/// Filters out expired entries, invalid/non-public CIDRs, and any `/24` overlapping
/// `fake_ip_ranges`, bounded to [`MAX_DOMESTIC_IM_BYPASS_CIDRS`].
pub fn load_effective_domestic_im_bypass_cidrs(
    data_dir: &Path,
    bypass_enabled: bool,
    tun_auto_route: bool,
    domestic_direct_enabled: bool,
    custom_rules_only: bool,
    fake_ip_ranges: &[&str],
) -> Vec<String> {
    load_effective_cidrs_at(
        data_dir,
        bypass_enabled,
        tun_auto_route,
        domestic_direct_enabled,
        custom_rules_only,
        fake_ip_ranges,
        Utc::now(),
    )
}

/// Extract active IPv4 Fake-IP CIDR ranges from `AppConfig` for IM bypass overlap validation.
pub fn config_fake_ip_ranges(cfg: &AppConfig) -> Vec<&str> {
    let mut ranges = Vec::new();
    let v4 = cfg.dns.fake_ip_range.trim();
    if !v4.is_empty() {
        ranges.push(v4);
    }
    ranges
}

/// Read effective cached domestic IM TUN bypass `/24` CIDRs directly from `AppConfig`.
/// Never performs network I/O.
pub fn load_effective_domestic_im_bypass_cidrs_for_config(
    data_dir: &Path,
    cfg: &AppConfig,
) -> Vec<String> {
    let fake_ranges = config_fake_ip_ranges(cfg);
    load_effective_domestic_im_bypass_cidrs(
        data_dir,
        cfg.tun.bypass_domestic_im_tun,
        cfg.tun.auto_route,
        cfg.rules_override.domestic_direct_enabled,
        cfg.rules_override.custom_rules_only,
        &fake_ranges,
    )
}

/// Validate whether `raw` is a canonical public IPv4 `/24` CIDR safe for domestic IM TUN bypass
/// (non-private, non-reserved, and disjoint from all configured `fake_ip_ranges`).
pub fn is_valid_public_im_bypass_slash24(raw: &str, fake_ip_ranges: &[&str]) -> bool {
    validate_bypass_slash24_str(raw, fake_ip_ranges).is_some()
}

/// Filter cached IM bypass CIDRs to the subset already present in the live `runtime.yaml`'s
/// `tun.route-exclude-address` list. Used during zero-downtime handoff adoption and L2-only
/// hot reloads so background cache updates never accidentally escalate an L2 reload to L3.
pub fn filter_im_bypass_cidrs_matching_live(
    cached: &[String],
    live_route_exclude: Option<&[String]>,
) -> Vec<String> {
    let Some(live) = live_route_exclude else {
        return Vec::new();
    };
    if live.is_empty() || cached.is_empty() {
        return Vec::new();
    }
    // Iterate in `live` order so re-ordering cached entries on disk never causes spurious
    // route-exclude ordering churn during zero-downtime handoff or L2-only hot reloads.
    let cached_set: HashSet<&str> = cached.iter().map(|s| s.trim()).collect();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    for entry in live {
        let trimmed = entry.trim();
        if cached_set.contains(trimmed) && seen.insert(trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn adopt_live_im_bypass_cidrs_inner(
    cfg: &AppConfig,
    cached: &[String],
    live_route_exclude: Option<&[String]>,
    applied_meta: Option<&AppliedTunRouteExcludeMeta>,
    mmdb: Option<&MmdbCountryReader>,
) -> Vec<String> {
    if !crate::core_adapter::config_compiler::is_effective_domestic_im_tun_bypass_enabled(cfg)
        || crate::core_adapter::config_compiler::config_has_explicit_tun_route_exclude_override(cfg)
        || !cfg
            .rules_override
            .override_merge_path
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
    {
        return Vec::new();
    }
    let Some(live) = live_route_exclude else {
        return Vec::new();
    };
    if live.is_empty() {
        return Vec::new();
    }
    let fake_ranges = config_fake_ip_ranges(cfg);
    let static_base_vec =
        crate::core_adapter::config_compiler::build_tun_route_exclude_addresses_with_all_extras(
            &[&cfg.dns.fake_ip_range],
            &[],
            &cfg.tun.route_exclude_addresses,
            &[],
        );
    let static_base: HashSet<&str> = static_base_vec.iter().map(|s| s.trim()).collect();

    if let Some(meta) = applied_meta {
        if !meta.im_bypass_enabled || meta.has_explicit_override || meta.has_override_merge_path {
            return Vec::new();
        }
        let meta_im_set: HashSet<&str> = meta.applied_im_cidrs.iter().map(|s| s.trim()).collect();
        let mut seen: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        for entry in live {
            let trimmed = entry.trim();
            if trimmed.is_empty() || static_base.contains(trimmed) {
                continue;
            }
            let Some(canonical) = validate_bypass_slash24_str(trimmed, &fake_ranges) else {
                continue;
            };
            if meta_im_set.contains(canonical.as_str()) && seen.insert(canonical.clone()) {
                out.push(canonical);
            }
        }
        return out;
    }

    // Legacy transition fallback (only when an older shell left `runtime.yaml` without
    // `tun-route-exclude-applied.json`): strictly accept only validated China Mainland `/24`
    // entries (never adopting non-CN public `/24` blocks that a user may have removed manually).
    let cached_set: HashSet<&str> = cached.iter().map(|s| s.trim()).collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for entry in live {
        let trimmed = entry.trim();
        if trimmed.is_empty() || static_base.contains(trimmed) {
            continue;
        }
        let Some(canonical) = validate_bypass_slash24_str(trimmed, &fake_ranges) else {
            continue;
        };
        let is_eligible = cached_set.contains(canonical.as_str())
            || is_valid_cn_im_bypass_slash24(&canonical, &fake_ranges, mmdb).is_some();
        if is_eligible && seen.insert(canonical.clone()) {
            out.push(canonical);
        }
    }
    out
}

/// Recover the exact dynamic domestic IM `/24` bypass CIDRs currently active in the live
/// `runtime.yaml`'s `tun.route-exclude-address` list when IM TUN bypass is effectively enabled.
///
/// Prefer [`adopt_live_im_bypass_cidrs_with_meta`] whenever `runtime_dir` and `runtime.yaml` are
/// available so authoritative applied metadata prevents resurrecting deleted manual `/24` blocks.
pub fn adopt_live_im_bypass_cidrs_for_config(
    cfg: &AppConfig,
    cached: &[String],
    live_route_exclude: Option<&[String]>,
) -> Vec<String> {
    adopt_live_im_bypass_cidrs_inner(cfg, cached, live_route_exclude, None, None)
}

/// Authoritative variant of [`adopt_live_im_bypass_cidrs_for_config`] backed by
/// `<runtime_dir>/tun-route-exclude-applied.json` (falling back to strict `Country.mmdb` CN
/// validation only when upgrading from a pre-metadata `runtime.yaml`).
pub fn adopt_live_im_bypass_cidrs_with_meta(
    runtime_dir: &Path,
    runtime_yaml_path: &Path,
    cfg: &AppConfig,
    cached: &[String],
    live_route_exclude: Option<&[String]>,
) -> Vec<String> {
    let applied_meta =
        read_applied_tun_route_exclude_meta_matching_yaml(runtime_dir, runtime_yaml_path);
    let mmdb = if applied_meta.is_none() {
        load_mmdb_from_runtime_dir(runtime_dir)
    } else {
        None
    };
    adopt_live_im_bypass_cidrs_inner(
        cfg,
        cached,
        live_route_exclude,
        applied_meta.as_ref(),
        mmdb.as_ref(),
    )
}

/// Select the IM bypass CIDR list for stateless CLI L2-only (`!allow_l3_restart`) reloads and
/// `--dry-run` classification:
/// - Preserves the exact live-applied IM `/24` set (including entries that aged out of the 7-day
///   disk cache) when IM bypass was already active on the running core.
/// - Never suppresses `disk_im_cidrs` to empty when IM bypass is being newly enabled (`0 -> N`),
///   ensuring `--dry-run` and `reload` accurately require `--allow-restart` (L3).
pub fn select_l2_safe_im_bypass_cidrs_for_cli(
    runtime_dir: &Path,
    runtime_yaml_path: &Path,
    cfg: &AppConfig,
    disk_im_cidrs: &[String],
    live_route_exclude: Option<&[String]>,
) -> Vec<String> {
    if !crate::core_adapter::config_compiler::is_effective_domestic_im_tun_bypass_enabled(cfg)
        || crate::core_adapter::config_compiler::config_has_explicit_tun_route_exclude_override(cfg)
        || !cfg
            .rules_override
            .override_merge_path
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
    {
        return disk_im_cidrs.to_vec();
    }
    let applied_meta =
        read_applied_tun_route_exclude_meta_matching_yaml(runtime_dir, runtime_yaml_path);
    if let Some(ref meta) = applied_meta {
        if !meta.im_bypass_enabled || meta.has_explicit_override || meta.has_override_merge_path {
            return disk_im_cidrs.to_vec();
        }
        return adopt_live_im_bypass_cidrs_inner(
            cfg,
            disk_im_cidrs,
            live_route_exclude,
            Some(meta),
            None,
        );
    }
    let mmdb = load_mmdb_from_runtime_dir(runtime_dir);
    let adopted = adopt_live_im_bypass_cidrs_inner(
        cfg,
        disk_im_cidrs,
        live_route_exclude,
        None,
        mmdb.as_ref(),
    );
    if adopted.is_empty() && !disk_im_cidrs.is_empty() {
        return disk_im_cidrs.to_vec();
    }
    adopted
}

fn locate_mmdb_path(runtime_dir: &Path) -> Option<PathBuf> {
    for candidate_name in ["Country.mmdb", "country.mmdb"] {
        let candidate = runtime_dir.join(candidate_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn merge_and_persist_cache_at(
    data_dir: &Path,
    fresh_cidrs: &[String],
    domains_queried: usize,
    domains_resolved: usize,
    fake_ip_ranges: &[&str],
    now: DateTime<Utc>,
) -> DomesticImBypassRefreshResult {
    let _write_guard = CACHE_WRITE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let snap = load_cache_snapshot_at(data_dir, now);
    let now_str = format_utc_rfc3339(now);
    let prev_updated_at = snap.valid_updated_at.as_ref().map(|(s, _)| s.clone());

    let existing_capped: Vec<CachedBypassCidrEntry> = snap
        .active_entries
        .iter()
        .take(MAX_DOMESTIC_IM_BYPASS_CIDRS)
        .cloned()
        .collect();
    let existing_unfiltered_set: HashSet<String> =
        existing_capped.iter().map(|e| e.cidr.clone()).collect();
    let was_stale = compute_is_stale(
        snap.valid_updated_at.as_ref(),
        !existing_capped.is_empty(),
        now,
    );

    let mut validated_fresh: Vec<String> = Vec::new();
    let mut fresh_set: HashSet<String> = HashSet::new();
    for raw in fresh_cidrs {
        let Some(canonical) = validate_bypass_cidr_str(raw, fake_ip_ranges) else {
            continue;
        };
        if fresh_set.insert(canonical.clone()) {
            validated_fresh.push(canonical);
        }
    }

    // Offline / timeout / zero valid hits: preserve existing non-expired cache without
    // rewriting disk or masking staleness, and report `changed = false`.
    if validated_fresh.is_empty() {
        let preserved: Vec<String> = snap
            .active_entries
            .into_iter()
            .filter_map(|e| validate_bypass_cidr_str(&e.cidr, fake_ip_ranges))
            .take(MAX_DOMESTIC_IM_BYPASS_CIDRS)
            .collect();
        let total_count = preserved.len();
        return DomesticImBypassRefreshResult {
            cidrs: preserved,
            added_count: 0,
            total_count,
            updated_at: prev_updated_at,
            changed: false,
            domains_queried,
            domains_resolved,
        };
    }

    // Place freshly resolved CIDRs first with updated `last_seen`, then retain older
    // non-expired entries that still pass `fake_ip_ranges` validation up to the cap.
    let mut merged_entries: Vec<CachedBypassCidrEntry> =
        Vec::with_capacity(MAX_DOMESTIC_IM_BYPASS_CIDRS);
    let mut merged_seen: HashSet<String> = HashSet::new();

    for cidr in &validated_fresh {
        if merged_entries.len() >= MAX_DOMESTIC_IM_BYPASS_CIDRS {
            break;
        }
        if merged_seen.insert(cidr.clone()) {
            merged_entries.push(CachedBypassCidrEntry {
                cidr: cidr.clone(),
                last_seen: now_str.clone(),
            });
        }
    }

    for existing in &snap.active_entries {
        if merged_entries.len() >= MAX_DOMESTIC_IM_BYPASS_CIDRS {
            break;
        }
        let Some(valid_cidr) = validate_bypass_cidr_str(&existing.cidr, fake_ip_ranges) else {
            continue;
        };
        if merged_seen.insert(valid_cidr.clone()) {
            merged_entries.push(CachedBypassCidrEntry {
                cidr: valid_cidr,
                last_seen: existing.last_seen.clone(),
            });
        }
    }

    let merged_cidrs: Vec<String> = merged_entries.iter().map(|e| e.cidr.clone()).collect();
    let merged_set: HashSet<String> = merged_cidrs.iter().cloned().collect();
    let added_count = merged_cidrs
        .iter()
        .filter(|cidr| fresh_set.contains(*cidr) && !existing_unfiltered_set.contains(*cidr))
        .count();
    let set_changed = merged_set != existing_unfiltered_set;
    let should_write = set_changed || !snap.file_exists || was_stale;

    let result_updated_at = if should_write {
        let payload = DomesticImBypassCacheFile {
            version: CACHE_SCHEMA_VERSION,
            updated_at: Some(now_str.clone()),
            entries: merged_entries,
        };
        let target = cache_file_path(data_dir);
        let mut persisted_ok = false;
        match serde_json::to_vec_pretty(&payload) {
            Ok(bytes) => {
                if let Err(err) = AppPaths::atomic_write(&target, &bytes) {
                    tracing::warn!(
                        "failed to persist domestic IM bypass cache to {}: {err}",
                        target.display()
                    );
                } else {
                    persisted_ok = true;
                }
            }
            Err(err) => {
                tracing::warn!("failed to serialize domestic IM bypass cache: {err}");
            }
        }
        if persisted_ok {
            Some(now_str)
        } else {
            prev_updated_at
        }
    } else {
        prev_updated_at
    };

    let total_count = merged_cidrs.len();
    DomesticImBypassRefreshResult {
        cidrs: merged_cidrs,
        added_count,
        total_count,
        updated_at: result_updated_at,
        changed: set_changed,
        domains_queried,
        domains_resolved,
    }
}

/// Concurrently refresh domestic IM TUN bypass `/24` CIDRs via direct AliDNS DoH
/// (strictly bounded to `<= 1.5s` total), validate every IPv4 with `Country.mmdb`
/// (falling back to `is_domestic_ipv4` only when `Country.mmdb` is unavailable), merge
/// with non-expired cached entries, and atomically persist when changed, missing, or stale.
///
/// Never panics; network errors or timeouts gracefully preserve existing non-expired cache
/// entries and return `changed = false`.
pub async fn refresh_domestic_im_bypass_cache(
    data_dir: &Path,
    runtime_dir: &Path,
    fake_ip_ranges: &[&str],
) -> DomesticImBypassRefreshResult {
    let domains_queried = DOMESTIC_IM_BYPASS_DOMAINS.len();
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(DOH_CLIENT_TIMEOUT_MS))
        .build()
    else {
        return merge_and_persist_cache_at(
            data_dir,
            &[],
            domains_queried,
            0,
            fake_ip_ranges,
            Utc::now(),
        );
    };

    let mmdb_handle = locate_mmdb_path(runtime_dir).map(|path| {
        tokio::task::spawn_blocking(move || {
            let loaded = MmdbCountryReader::from_file(&path);
            if loaded.is_none() {
                tracing::warn!(
                    "Country.mmdb exists at {} but failed to parse; falling back to built-in domestic IPv4 table",
                    path.display()
                );
            }
            loaded
        })
    });

    let mut join_set = tokio::task::JoinSet::new();
    for &domain in DOMESTIC_IM_BYPASS_DOMAINS {
        let client_c = client.clone();
        join_set.spawn(async move {
            let ips = resolve_ipv4_via_ali_doh(&client_c, domain).await;
            (domain, ips)
        });
    }

    let mut resolved_by_domain: HashMap<&'static str, Vec<Ipv4Addr>> =
        HashMap::with_capacity(domains_queried);
    let _ = tokio::time::timeout(Duration::from_millis(REFRESH_TOTAL_TIMEOUT_MS), async {
        while let Some(joined) = join_set.join_next().await {
            if let Ok((domain, ips)) = joined {
                resolved_by_domain.insert(domain, ips);
            }
        }
    })
    .await;
    join_set.abort_all();

    let mmdb: Option<MmdbCountryReader> = match mmdb_handle {
        Some(handle) => handle.await.ok().flatten(),
        None => None,
    };

    let mut domains_resolved = 0usize;
    let mut fresh_cidrs: Vec<String> = Vec::new();
    let mut fresh_seen: HashSet<String> = HashSet::new();

    for &domain in DOMESTIC_IM_BYPASS_DOMAINS {
        let Some(ips) = resolved_by_domain.get(domain) else {
            continue;
        };
        let mut domain_cidrs: Vec<String> = Vec::new();
        for &ip in ips {
            let Some(cidr) = ipv4_to_validated_bypass_slash24(ip, mmdb.as_ref(), fake_ip_ranges)
            else {
                continue;
            };
            if !domain_cidrs.contains(&cidr) {
                domain_cidrs.push(cidr);
            }
        }
        if !domain_cidrs.is_empty() {
            domains_resolved += 1;
            domain_cidrs.sort();
            for cidr in domain_cidrs {
                if fresh_seen.insert(cidr.clone()) {
                    fresh_cidrs.push(cidr);
                }
            }
        }
    }

    merge_and_persist_cache_at(
        data_dir,
        &fresh_cidrs,
        domains_queried,
        domains_resolved,
        fake_ip_ranges,
        Utc::now(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedBypassProcessKind {
    DomesticIm,
    DomesticRemoteDesktop,
    DomesticStreamingHostOnly,
}

fn classify_observed_bypass_process(raw_process: &str) -> Option<ObservedBypassProcessKind> {
    let base = raw_process
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() {
        return None;
    }
    if DOMESTIC_IM_OBSERVED_PROCESSES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(base))
    {
        return Some(ObservedBypassProcessKind::DomesticIm);
    }
    if DOMESTIC_REMOTE_DESKTOP_OBSERVED_PROCESSES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(base))
    {
        return Some(ObservedBypassProcessKind::DomesticRemoteDesktop);
    }
    if DOMESTIC_STREAMING_HOST_ONLY_PROCESSES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(base))
    {
        return Some(ObservedBypassProcessKind::DomesticStreamingHostOnly);
    }
    None
}

fn is_pure_direct_chain(chains: &[String]) -> bool {
    !chains.is_empty() && chains.iter().all(|c| c.trim().eq_ignore_ascii_case("DIRECT"))
}

fn is_domestic_im_host_or_bare_port(host: &str, dst_port: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.parse::<IpAddr>().is_ok() {
        return DOMESTIC_IM_BARE_IP_PORTS.contains(&dst_port.trim());
    }
    DOMESTIC_IM_HOST_SUFFIXES
        .iter()
        .any(|suffix| h.ends_with(suffix) || h == suffix.trim_start_matches('.'))
}

fn is_domestic_remote_desktop_host_or_bare_port(host: &str, dst_port: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.parse::<IpAddr>().is_ok() {
        // Remote-desktop relays & P2P streams (e.g. ToDesk UDP :41234, GameViewer high UDP/TCP)
        // dial bare CN public IPs on dynamic ports; downstream MMDB still enforces strict CN-only `/24`.
        return dst_port.trim().parse::<u16>().is_ok_and(|p| p > 0);
    }
    DOMESTIC_REMOTE_DESKTOP_HOST_SUFFIXES
        .iter()
        .any(|suffix| h.ends_with(suffix) || h == suffix.trim_start_matches('.'))
}

/// Observed live TUN `DIRECT` destination candidate paired with whether `/24` widening is
/// permitted (`true` for domestic IM & carrier-pool remote desktop; `false` for self-hosted
/// streaming apps like Moonlight/Sunshine/Apollo which must remain exact `/32` host routes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObservedBypassTarget {
    pub ip: Ipv4Addr,
    pub allow_slash24: bool,
}

/// Extract deduplicated public IPv4 destinations (with `/24` vs `/32` widening policy) observed on
/// live TUN `DIRECT` connections owned by domestic IM clients (QQ / TIM / WeChat), domestic
/// remote-desktop services (ToDesk / GameViewer / Sunlogin), and self-hosted streaming apps
/// (Moonlight / Sunshine / Apollo, strictly `/32`-only).
pub fn extract_observed_domestic_bypass_targets(
    connections: &[ActiveConnection],
) -> Vec<ObservedBypassTarget> {
    let mut by_ip: HashMap<Ipv4Addr, usize> = HashMap::new();
    let mut out: Vec<ObservedBypassTarget> = Vec::new();
    for conn in connections {
        let Some(kind) = classify_observed_bypass_process(&conn.process) else {
            continue;
        };
        if !is_pure_direct_chain(&conn.chains) {
            continue;
        }
        // Only harvest connections that actually entered TUN (`conn_type` empty or containing `tun`).
        let ctype = conn.conn_type.trim();
        if !ctype.is_empty() && !ctype.to_ascii_lowercase().contains("tun") {
            continue;
        }
        let (host_ok, allow_slash24) = match kind {
            ObservedBypassProcessKind::DomesticIm => (
                is_domestic_im_host_or_bare_port(&conn.host, &conn.destination_port),
                true,
            ),
            ObservedBypassProcessKind::DomesticRemoteDesktop => (
                is_domestic_remote_desktop_host_or_bare_port(&conn.host, &conn.destination_port),
                true,
            ),
            ObservedBypassProcessKind::DomesticStreamingHostOnly => {
                // Only bare-IP or resolved direct endpoints on non-zero ports; strictly `/32`.
                let h = conn.host.trim();
                let bare_or_ip = h.is_empty() || h.parse::<IpAddr>().is_ok();
                let port_ok = conn
                    .destination_port
                    .trim()
                    .parse::<u16>()
                    .is_ok_and(|p| p > 0);
                (bare_or_ip && port_ok, false)
            }
        };
        if !host_ok {
            continue;
        }
        let Ok(ip) = conn.destination_ip.trim().parse::<Ipv4Addr>() else {
            continue;
        };
        if is_reserved_or_non_public_v4(ip) {
            continue;
        }
        if let Some(&idx) = by_ip.get(&ip) {
            // Upgrade policy only if a carrier-pool process also observed the same IP.
            if allow_slash24 {
                out[idx].allow_slash24 = true;
            }
        } else {
            by_ip.insert(ip, out.len());
            out.push(ObservedBypassTarget { ip, allow_slash24 });
        }
    }
    out
}

/// Extract deduplicated public IPv4 destinations observed on live TUN `DIRECT` connections
/// owned by domestic IM desktop clients (QQ / TIM / WeChat) and domestic remote-desktop
/// services (ToDesk / GameViewer / Sunlogin).
///
/// Captures built-in carrier IP pools and UDP/TCP relay endpoints while rejecting proxied
/// traffic, non-allowlisted apps, embedded-browser third-party sites, and non-public/Fake-IPs.
pub fn extract_observed_domestic_im_direct_ipv4s(connections: &[ActiveConnection]) -> Vec<Ipv4Addr> {
    extract_observed_domestic_bypass_targets(connections)
        .into_iter()
        .filter(|t| t.allow_slash24)
        .map(|t| t.ip)
        .collect()
}

/// Strictly validate observed domestic IM IPv4 addresses against `Country.mmdb` (never falling
/// back to coarse tables when MMDB is present) and merge any newly discovered `/24` CIDRs into
/// the rolling disk cache.
///
/// Fast-paths with zero MMDB I/O and zero disk writes whenever every candidate `/24` is already
/// present in the active non-expired cache. Never triggers a live L3 reload so active IM
/// connections are never interrupted; newly learned `/24` blocks automatically take effect on
/// the next TUN start or L3 reload.
pub fn record_observed_domestic_im_ips(
    data_dir: &Path,
    runtime_dir: &Path,
    fake_ip_ranges: &[&str],
    observed_ips: &[Ipv4Addr],
) -> DomesticImBypassRefreshResult {
    record_observed_domestic_im_ips_with_mmdb_at(
        data_dir,
        runtime_dir,
        fake_ip_ranges,
        observed_ips,
        None,
        Utc::now(),
    )
}

/// Strictly validate observed domestic IM / remote-desktop / self-hosted streaming targets
/// against `Country.mmdb` and merge validated CIDRs (`/24` only when uniformly CN and allowed,
/// otherwise exact `/32`) into the rolling disk cache.
pub fn record_observed_domestic_bypass_targets(
    data_dir: &Path,
    runtime_dir: &Path,
    fake_ip_ranges: &[&str],
    targets: &[ObservedBypassTarget],
) -> DomesticImBypassRefreshResult {
    record_observed_domestic_bypass_targets_with_mmdb_at(
        data_dir,
        runtime_dir,
        fake_ip_ranges,
        targets,
        None,
        Utc::now(),
    )
}

fn record_observed_domestic_im_ips_with_mmdb_at(
    data_dir: &Path,
    runtime_dir: &Path,
    fake_ip_ranges: &[&str],
    observed_ips: &[Ipv4Addr],
    injected_mmdb: Option<&MmdbCountryReader>,
    now: DateTime<Utc>,
) -> DomesticImBypassRefreshResult {
    let targets: Vec<ObservedBypassTarget> = observed_ips
        .iter()
        .map(|&ip| ObservedBypassTarget {
            ip,
            allow_slash24: true,
        })
        .collect();
    record_observed_domestic_bypass_targets_with_mmdb_at(
        data_dir,
        runtime_dir,
        fake_ip_ranges,
        &targets,
        injected_mmdb,
        now,
    )
}

fn record_observed_domestic_bypass_targets_with_mmdb_at(
    data_dir: &Path,
    runtime_dir: &Path,
    fake_ip_ranges: &[&str],
    observed_targets: &[ObservedBypassTarget],
    injected_mmdb: Option<&MmdbCountryReader>,
    now: DateTime<Utc>,
) -> DomesticImBypassRefreshResult {
    if observed_targets.is_empty() {
        let status = read_cache_status_at(data_dir, now);
        return DomesticImBypassRefreshResult {
            total_count: status.count,
            cidrs: status.cached_cidrs,
            added_count: 0,
            updated_at: status.updated_at,
            changed: false,
            domains_queried: 0,
            domains_resolved: 0,
        };
    }

    // Quick check against current active cache: skip loading Country.mmdb & rewriting disk
    // ONLY when every observed IP is already covered by a fresh (age < refresh interval) active
    // `/24` or `/32` entry. Never deduplicate unvalidated IPs by `/24` before country check!
    let snap = load_cache_snapshot_at(data_dir, now);
    let existing_age_map: HashMap<String, i64> = snap
        .active_entries
        .iter()
        .take(MAX_DOMESTIC_IM_BYPASS_CIDRS)
        .filter_map(|e| {
            let dt = parse_rfc3339_utc(&e.last_seen)?;
            Some((e.cidr.clone(), now.signed_duration_since(dt).num_seconds()))
        })
        .collect();

    let mut targets_to_check: Vec<ObservedBypassTarget> = Vec::new();
    let mut seen_ips: HashSet<Ipv4Addr> = HashSet::new();
    for &target in observed_targets {
        if !seen_ips.insert(target.ip) {
            continue;
        }
        let o = target.ip.octets();
        let slash24 = format!("{}.{}.{}.0/24", o[0], o[1], o[2]);
        let slash32 = format!("{}/32", target.ip);
        let covered_fresh = (target.allow_slash24
            && existing_age_map
                .get(&slash24)
                .is_some_and(|&age| age < DOMESTIC_IM_BYPASS_REFRESH_INTERVAL_SECS))
            || existing_age_map
                .get(&slash32)
                .is_some_and(|&age| age < DOMESTIC_IM_BYPASS_REFRESH_INTERVAL_SECS);
        if !covered_fresh {
            targets_to_check.push(target);
        }
    }
    if targets_to_check.is_empty() {
        let preserved: Vec<String> = snap
            .active_entries
            .into_iter()
            .filter_map(|e| validate_bypass_cidr_str(&e.cidr, fake_ip_ranges))
            .take(MAX_DOMESTIC_IM_BYPASS_CIDRS)
            .collect();
        let total_count = preserved.len();
        return DomesticImBypassRefreshResult {
            cidrs: preserved,
            added_count: 0,
            total_count,
            updated_at: snap.valid_updated_at.map(|(s, _)| s),
            changed: false,
            domains_queried: 0,
            domains_resolved: 0,
        };
    }

    let owned_mmdb = if injected_mmdb.is_none() {
        locate_mmdb_path(runtime_dir).and_then(|p| MmdbCountryReader::from_file(&p))
    } else {
        None
    };
    let mmdb_ref = injected_mmdb.or(owned_mmdb.as_ref());

    // Validate EVERY distinct IP first, then deduplicate validated CIDRs so a non-CN IP appearing
    // earlier in the same `/24` can never drop a subsequent valid CN IP.
    let mut fresh_cidrs: Vec<String> = Vec::new();
    let mut fresh_seen: HashSet<String> = HashSet::new();
    for target in targets_to_check {
        if let Some(cidr) = ipv4_to_validated_bypass_cidr(
            target.ip,
            mmdb_ref,
            fake_ip_ranges,
            target.allow_slash24,
        ) {
            if fresh_seen.insert(cidr.clone()) {
                fresh_cidrs.push(cidr);
            }
        }
    }
    if fresh_cidrs.is_empty() {
        let preserved: Vec<String> = snap
            .active_entries
            .into_iter()
            .filter_map(|e| validate_bypass_cidr_str(&e.cidr, fake_ip_ranges))
            .take(MAX_DOMESTIC_IM_BYPASS_CIDRS)
            .collect();
        let total_count = preserved.len();
        return DomesticImBypassRefreshResult {
            cidrs: preserved,
            added_count: 0,
            total_count,
            updated_at: snap.valid_updated_at.map(|(s, _)| s),
            changed: false,
            domains_queried: 0,
            domains_resolved: 0,
        };
    }

    merge_and_persist_cache_at(data_dir, &fresh_cidrs, 0, fresh_cidrs.len(), fake_ip_ranges, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

    /// Build a minimal valid IPv4 24-bit MMDB in memory:
    /// - bit0 == 0 (first octet < 128) -> `left_iso` (direct UTF-8 string leaf; `None` -> missing record)
    /// - bit0 == 1 (first octet >= 128) -> `right_iso` (`{"country": {"iso_code": right_iso}}` map leaf)
    fn build_two_branch_test_mmdb(left_iso: Option<&str>, right_iso: &str) -> Vec<u8> {
        assert_eq!(right_iso.len(), 2);
        let mut out = Vec::new();
        let node_count: u32 = 1;

        let (left_rec, right_offset): (u32, u32) = match left_iso {
            Some(iso) => {
                assert_eq!(iso.len(), 2);
                (node_count + 16, 3)
            }
            None => (node_count, 0),
        };
        let right_rec: u32 = node_count + 16 + right_offset;

        out.extend_from_slice(&left_rec.to_be_bytes()[1..4]);
        out.extend_from_slice(&right_rec.to_be_bytes()[1..4]);
        // 16-byte null separator before data section
        out.extend_from_slice(&[0u8; 16]);

        if let Some(iso) = left_iso {
            out.push((2u8 << 5) | 2);
            out.extend_from_slice(iso.as_bytes());
        }

        // Data entry for right branch: {"country": {"iso_code": right_iso}}
        out.push((7u8 << 5) | 1);
        out.push((2u8 << 5) | 7);
        out.extend_from_slice(b"country");
        out.push((7u8 << 5) | 1);
        out.push((2u8 << 5) | 8);
        out.extend_from_slice(b"iso_code");
        out.push((2u8 << 5) | 2);
        out.extend_from_slice(right_iso.as_bytes());

        // Metadata marker + map {node_count: 1, record_size: 24, ip_version: 4}
        out.extend_from_slice(MMDB_METADATA_MARKER);
        out.push((7u8 << 5) | 3);
        out.push((2u8 << 5) | 10);
        out.extend_from_slice(b"node_count");
        out.push((6u8 << 5) | 1);
        out.push(1);
        out.push((2u8 << 5) | 11);
        out.extend_from_slice(b"record_size");
        out.push((5u8 << 5) | 1);
        out.push(24);
        out.push((2u8 << 5) | 10);
        out.extend_from_slice(b"ip_version");
        out.push((5u8 << 5) | 1);
        out.push(4);
        out
    }

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "catcloud-im-bypass-{label}-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_public_slash24(second_octet: u8, third_octet: u8) -> String {
        format!("{}/24", Ipv4Addr::new(223, second_octet, third_octet, 0))
    }

    #[test]
    fn mmdb_authority_overrides_coarse_domestic_table_and_falls_back_only_when_absent() {
        // An allowlisted domestic DNS IPv4 inside `is_domestic_ipv4` whose first octet has bit0 == 0 (`114 = 0b01110010`).
        let coarse_cn_but_sg_ip = Ipv4Addr::new(114, 114, 114, 114);
        assert!(
            crate::preaccel::global_tunnel::is_domestic_ipv4(coarse_cn_but_sg_ip),
            "precondition: test IP must match coarse is_domestic_ipv4 table"
        );

        // MMDB explicitly labels left branch as SG and right branch as CN.
        let reader_sg_left =
            MmdbCountryReader::from_bytes(build_two_branch_test_mmdb(Some("SG"), "CN"))
                .expect("valid test MMDB");
        assert_eq!(
            reader_sg_left.lookup_iso_code(IpAddr::V4(coarse_cn_but_sg_ip)),
            Some("SG".to_string())
        );
        // Strict P0 invariant: MMDB SG must NEVER be overridden by coarse domestic table.
        assert!(!is_ip_strictly_cn_for_tun_bypass(
            coarse_cn_but_sg_ip,
            Some(&reader_sg_left)
        ));
        assert_eq!(
            ipv4_to_validated_bypass_slash24(coarse_cn_but_sg_ip, Some(&reader_sg_left), &[]),
            None
        );

        // MMDB missing record (`None`) must also NOT fall back to coarse table when MMDB is loaded.
        let reader_missing_left =
            MmdbCountryReader::from_bytes(build_two_branch_test_mmdb(None, "CN"))
                .expect("valid missing-left test MMDB");
        assert_eq!(
            reader_missing_left.lookup_iso_code(IpAddr::V4(coarse_cn_but_sg_ip)),
            None
        );
        assert!(!is_ip_strictly_cn_for_tun_bypass(
            coarse_cn_but_sg_ip,
            Some(&reader_missing_left)
        ));

        // MMDB explicitly labeling CN returns true.
        let ali_dns = Ipv4Addr::new(223, 5, 5, 5);
        assert!(is_ip_strictly_cn_for_tun_bypass(
            ali_dns,
            Some(&reader_sg_left)
        ));
        let expected_ali_slash24 = format!("{}/24", Ipv4Addr::new(223, 5, 5, 0));
        assert_eq!(
            ipv4_to_validated_bypass_slash24(ali_dns, Some(&reader_sg_left), &[]),
            Some(expected_ali_slash24)
        );

        let reader_cn_left =
            MmdbCountryReader::from_bytes(build_two_branch_test_mmdb(Some("CN"), "JP"))
                .expect("valid cn-left test MMDB");
        assert!(is_ip_strictly_cn_for_tun_bypass(
            coarse_cn_but_sg_ip,
            Some(&reader_cn_left)
        ));
        assert!(!is_ip_strictly_cn_for_tun_bypass(
            ali_dns,
            Some(&reader_cn_left)
        ));

        // Fallback when `mmdb` is `None`: domestic DNS IP returns true, overseas DNS IP returns false.
        assert!(is_ip_strictly_cn_for_tun_bypass(
            Ipv4Addr::new(223, 5, 5, 5),
            None
        ));
        assert!(!is_ip_strictly_cn_for_tun_bypass(
            Ipv4Addr::new(1, 1, 1, 1),
            None
        ));
    }

    #[test]
    fn fake_ip_partial_overlap_and_reserved_ranges_always_return_none() {
        let all_cn_mmdb =
            MmdbCountryReader::from_bytes(build_two_branch_test_mmdb(Some("CN"), "CN"))
                .expect("valid all-CN test MMDB");

        let ali_dns = Ipv4Addr::new(223, 5, 5, 5);
        let expected_ali_slash24 = format!("{}/24", Ipv4Addr::new(223, 5, 5, 0));
        let standard_fake_ip_ranges = ["198.18.0.0/15", "198.19.0.1/16"];

        assert_eq!(
            ipv4_to_validated_bypass_slash24(ali_dns, None, &standard_fake_ip_ranges),
            Some(expected_ali_slash24)
        );

        // Partial sub-range overlap (`/25` inside the candidate `/24`) must reject the entire `/24`.
        let partial_overlap_slash25 = format!("{}/25", Ipv4Addr::new(223, 5, 5, 128));
        let overlapping_ranges = [
            "198.18.0.0/15",
            "198.19.0.1/16",
            partial_overlap_slash25.as_str(),
        ];
        assert_eq!(
            ipv4_to_validated_bypass_slash24(ali_dns, None, &overlapping_ranges),
            None
        );
        assert_eq!(
            ipv4_to_validated_bypass_slash24(ali_dns, Some(&all_cn_mmdb), &overlapping_ranges),
            None
        );

        // Private, CGNAT, loopback, link-local, Fake-IP, unspecified, multicast, and reserved
        // addresses must always return `None`, even when MMDB marks everything as CN.
        let forbidden_ips = [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(198, 18, 0, 88),
            Ipv4Addr::new(198, 19, 0, 1),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
        ];
        for ip in forbidden_ips {
            assert_eq!(
                ipv4_to_validated_bypass_slash24(ip, None, &standard_fake_ip_ranges),
                None,
                "{ip} must be rejected without MMDB"
            );
            assert_eq!(
                ipv4_to_validated_bypass_slash24(ip, Some(&all_cn_mmdb), &standard_fake_ip_ranges),
                None,
                "{ip} must be rejected even with all-CN MMDB"
            );
        }
    }

    #[test]
    fn cache_ttl_cap_and_no_rewrite_when_unchanged_work_reliably() {
        let tmp = TempTestDir::new("cache");
        let t0 = DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        // Missing file -> empty & stale.
        let initial_status = read_cache_status_at(tmp.path(), t0);
        assert!(initial_status.cached_cidrs.is_empty());
        assert_eq!(initial_status.count, 0);
        assert_eq!(initial_status.updated_at, None);
        assert!(initial_status.stale);

        // Seed cache directly with 2 active entries, 1 expired entry (> 7 days), and 1 illegal CIDR.
        let cidr_a = make_public_slash24(5, 5);
        let cidr_b = make_public_slash24(6, 6);
        let cidr_expired = make_public_slash24(5, 7);
        let seed = DomesticImBypassCacheFile {
            version: CACHE_SCHEMA_VERSION,
            updated_at: Some(format_utc_rfc3339(t0 - TimeDelta::seconds(3600))),
            entries: vec![
                CachedBypassCidrEntry {
                    cidr: cidr_a.clone(),
                    last_seen: format_utc_rfc3339(t0 - TimeDelta::days(2)),
                },
                CachedBypassCidrEntry {
                    cidr: cidr_expired.clone(),
                    last_seen: format_utc_rfc3339(
                        t0 - TimeDelta::seconds(DOMESTIC_IM_BYPASS_CACHE_TTL_SECS + 60),
                    ),
                },
                CachedBypassCidrEntry {
                    cidr: "10.0.0.0/8".to_string(),
                    last_seen: format_utc_rfc3339(t0),
                },
                CachedBypassCidrEntry {
                    cidr: cidr_b.clone(),
                    last_seen: format_utc_rfc3339(t0 - TimeDelta::days(1)),
                },
            ],
        };
        let path = cache_file_path(tmp.path());
        AppPaths::atomic_write(&path, &serde_json::to_vec_pretty(&seed).unwrap())
            .expect("seed cache file");

        let status = read_cache_status_at(tmp.path(), t0);
        assert_eq!(status.cached_cidrs, vec![cidr_a.clone(), cidr_b.clone()]);
        assert_eq!(status.count, 2);
        assert!(!status.stale);

        // Advancing past 6h marks cache stale while keeping non-expired entries.
        let t_stale = t0 + TimeDelta::seconds(DOMESTIC_IM_BYPASS_REFRESH_INTERVAL_SECS);
        let stale_status = read_cache_status_at(tmp.path(), t_stale);
        assert_eq!(stale_status.count, 2);
        assert!(stale_status.stale);

        // Advancing past 7d evicts all entries.
        let t_expired = t0 + TimeDelta::days(8);
        let expired_status = read_cache_status_at(tmp.path(), t_expired);
        assert!(expired_status.cached_cidrs.is_empty());
        assert_eq!(expired_status.count, 0);
        assert!(expired_status.stale);

        // Unchanged fresh refresh while NOT stale must NOT rewrite disk.
        let raw_before = std::fs::read(&path).expect("read cache before");
        let t_same = t0 + TimeDelta::seconds(120);
        let res_same = merge_and_persist_cache_at(
            tmp.path(),
            &[cidr_a.clone(), cidr_b.clone()],
            DOMESTIC_IM_BYPASS_DOMAINS.len(),
            2,
            &["198.18.0.0/15"],
            t_same,
        );
        assert!(!res_same.changed);
        assert_eq!(res_same.added_count, 0);
        assert_eq!(res_same.total_count, 2);
        let raw_after = std::fs::read(&path).expect("read cache after");
        assert_eq!(
            raw_before, raw_after,
            "unchanged non-stale refresh must skip rewriting cache file"
        );

        // Offline / empty refresh preserves existing entries, returns changed = false, and leaves file untouched.
        let res_offline = merge_and_persist_cache_at(
            tmp.path(),
            &[],
            DOMESTIC_IM_BYPASS_DOMAINS.len(),
            0,
            &["198.18.0.0/15"],
            t_stale,
        );
        assert!(!res_offline.changed);
        assert_eq!(res_offline.added_count, 0);
        assert_eq!(res_offline.cidrs, vec![cidr_a.clone(), cidr_b.clone()]);
        assert_eq!(raw_before, std::fs::read(&path).expect("read cache offline"));

        // Offline / empty refresh on an empty directory must NOT fabricate a fake `updated_at`.
        let empty_offline_dir = TempTestDir::new("empty-offline");
        let empty_offline = merge_and_persist_cache_at(
            empty_offline_dir.path(),
            &[],
            DOMESTIC_IM_BYPASS_DOMAINS.len(),
            0,
            &["198.18.0.0/15"],
            t0,
        );
        assert!(!empty_offline.changed);
        assert!(empty_offline.cidrs.is_empty());
        assert_eq!(empty_offline.updated_at, None);

        // Stale refresh with identical CIDR set renews `updated_at` on disk while reporting `changed = false`.
        let res_renew = merge_and_persist_cache_at(
            tmp.path(),
            &[cidr_a.clone(), cidr_b.clone()],
            DOMESTIC_IM_BYPASS_DOMAINS.len(),
            2,
            &["198.18.0.0/15"],
            t_stale,
        );
        assert!(!res_renew.changed);
        assert_eq!(res_renew.updated_at.as_deref(), Some(format_utc_rfc3339(t_stale).as_str()));

        // `filter_im_bypass_cidrs_matching_live` preserves live `runtime.yaml` order even if disk cache reordered.
        let live_order = vec![cidr_b.clone(), "10.0.0.0/8".to_string(), cidr_a.clone()];
        let reordered_cache = vec![cidr_a.clone(), cidr_b.clone()];
        assert_eq!(
            filter_im_bypass_cidrs_matching_live(&reordered_cache, Some(&live_order)),
            vec![cidr_b.clone(), cidr_a.clone()]
        );
        // `adopt_live_im_bypass_cidrs_for_config` also preserves aged-out historical public `/24`
        // IM entries still active in live `runtime.yaml`, while skipping static LAN / manual / relay `/32`.
        let mut adopt_cfg = AppConfig::default();
        adopt_cfg.tun.enabled = true;
        adopt_cfg.tun.auto_route = true;
        adopt_cfg.tun.bypass_domestic_im_tun = true;
        adopt_cfg.rules_override.domestic_direct_enabled = true;
        adopt_cfg.rules_override.custom_rules_only = false;
        let manual_public_slash24 = make_public_slash24(7, 7);
        adopt_cfg.tun.route_exclude_addresses = vec![manual_public_slash24.clone()];
        let aged_out_im = make_public_slash24(5, 9);
        let deleted_non_cn_manual = format!("{}/24", Ipv4Addr::new(1, 2, 3, 0));
        let live_with_aged = vec![
            "10.0.0.0/8".to_string(),
            manual_public_slash24,
            deleted_non_cn_manual,
            "223.5.5.5/32".to_string(),
            cidr_b.clone(),
            aged_out_im.clone(),
            cidr_a.clone(),
        ];
        assert_eq!(
            adopt_live_im_bypass_cidrs_for_config(
                &adopt_cfg,
                &reordered_cache,
                Some(&live_with_aged),
            ),
            vec![cidr_b.clone(), aged_out_im, cidr_a.clone()]
        );
        adopt_cfg.tun.bypass_domestic_im_tun = false;
        assert!(
            adopt_live_im_bypass_cidrs_for_config(
                &adopt_cfg,
                &reordered_cache,
                Some(&live_with_aged),
            )
            .is_empty()
        );
        let renewed_status = read_cache_status_at(tmp.path(), t_stale);
        assert!(!renewed_status.stale);
        assert_eq!(
            renewed_status.updated_at.as_deref(),
            Some(format_utc_rfc3339(t_stale).as_str())
        );

        // Cap enforcement (`MAX_DOMESTIC_IM_BYPASS_CIDRS` entries) + newest hits placed first.
        let cap_dir = TempTestDir::new("cap");
        let overflow_count = (MAX_DOMESTIC_IM_BYPASS_CIDRS + 8) as u8;
        let batch_initial: Vec<String> = (0u8..overflow_count)
            .map(|i| make_public_slash24(5, i))
            .collect();
        let res_cap = merge_and_persist_cache_at(
            cap_dir.path(),
            &batch_initial,
            DOMESTIC_IM_BYPASS_DOMAINS.len(),
            6,
            &["198.18.0.0/15"],
            t0,
        );
        assert!(res_cap.changed);
        assert_eq!(res_cap.total_count, MAX_DOMESTIC_IM_BYPASS_CIDRS);
        assert_eq!(res_cap.added_count, MAX_DOMESTIC_IM_BYPASS_CIDRS);
        assert_eq!(res_cap.cidrs.len(), MAX_DOMESTIC_IM_BYPASS_CIDRS);

        let batch_newer: Vec<String> = (0u8..5u8).map(|i| make_public_slash24(6, i)).collect();
        let res_roll = merge_and_persist_cache_at(
            cap_dir.path(),
            &batch_newer,
            DOMESTIC_IM_BYPASS_DOMAINS.len(),
            5,
            &["198.18.0.0/15"],
            t0 + TimeDelta::seconds(300),
        );
        assert!(res_roll.changed);
        assert_eq!(res_roll.total_count, MAX_DOMESTIC_IM_BYPASS_CIDRS);
        assert_eq!(res_roll.added_count, 5);
        assert_eq!(&res_roll.cidrs[..5], batch_newer.as_slice());
        assert_eq!(res_roll.cidrs[5], make_public_slash24(5, 0));
        assert!(!res_roll.cidrs.contains(&make_public_slash24(
            5,
            (MAX_DOMESTIC_IM_BYPASS_CIDRS - 1) as u8
        )));
    }

    #[test]
    fn load_effective_cidrs_enforces_all_four_gates_and_fake_ip_filter() {
        let tmp = TempTestDir::new("gates");
        let now = Utc::now();
        let cidr_a = make_public_slash24(5, 5);
        let cidr_b = make_public_slash24(6, 6);
        let res = merge_and_persist_cache_at(
            tmp.path(),
            &[cidr_a.clone(), cidr_b.clone()],
            DOMESTIC_IM_BYPASS_DOMAINS.len(),
            2,
            &["198.18.0.0/15"],
            now,
        );
        assert!(res.changed);

        // All four gates satisfied -> returns cached CIDRs.
        let effective = load_effective_domestic_im_bypass_cidrs(
            tmp.path(),
            true,
            true,
            true,
            false,
            &["198.18.0.0/15", "198.19.0.1/16"],
        );
        assert_eq!(effective, vec![cidr_a.clone(), cidr_b.clone()]);

        // Any single disabled gate must immediately return an empty list.
        assert!(
            load_effective_domestic_im_bypass_cidrs(
                tmp.path(),
                false,
                true,
                true,
                false,
                &["198.18.0.0/15"],
            )
            .is_empty()
        );
        assert!(
            load_effective_domestic_im_bypass_cidrs(
                tmp.path(),
                true,
                false,
                true,
                false,
                &["198.18.0.0/15"],
            )
            .is_empty()
        );
        assert!(
            load_effective_domestic_im_bypass_cidrs(
                tmp.path(),
                true,
                true,
                false,
                false,
                &["198.18.0.0/15"],
            )
            .is_empty()
        );
        assert!(
            load_effective_domestic_im_bypass_cidrs(
                tmp.path(),
                true,
                true,
                true,
                true,
                &["198.18.0.0/15"],
            )
            .is_empty()
        );

        // Overlapping custom Fake-IP range filters out only the colliding `/24`.
        let collide_a = format!("{}/25", Ipv4Addr::new(223, 5, 5, 128));
        let filtered = load_effective_domestic_im_bypass_cidrs(
            tmp.path(),
            true,
            true,
            true,
            false,
            &["198.18.0.0/15", collide_a.as_str()],
        );
        assert_eq!(filtered, vec![cidr_b]);
    }

    #[test]
    fn runtime_observed_domestic_im_connections_capture_bare_ip_pools_and_reject_noise() {
        let mk_conn = |process: &str,
                       chains: &[&str],
                       conn_type: &str,
                       host: &str,
                       dst_ip: String,
                       dst_port: &str| ActiveConnection {
            process: process.to_string(),
            chains: chains.iter().map(|s| s.to_string()).collect(),
            conn_type: conn_type.to_string(),
            host: host.to_string(),
            destination_ip: dst_ip,
            destination_port: dst_port.to_string(),
            ..Default::default()
        };

        // Construct test IPv4s programmatically (left branch < 128 = CN, right branch >= 128 = SG).
        let ip_qq_443 = Ipv4Addr::new(39, 156, 125, 20);
        let ip_qq_14000 = Ipv4Addr::new(39, 156, 140, 12);
        let ip_wechat_sg = Ipv4Addr::new(223, 5, 5, 8);
        let ip_browser = Ipv4Addr::new(223, 6, 6, 6);
        let ip_chrome = Ipv4Addr::new(39, 156, 126, 9);
        let ip_proxied = Ipv4Addr::new(1, 1, 1, 1);
        let ip_high_port = Ipv4Addr::new(39, 156, 127, 1);
        let ip_non_tun = Ipv4Addr::new(39, 156, 128, 1);
        let ip_fake = Ipv4Addr::new(198, 19, 0, 5);

        let conns = vec![
            // Valid: NTQQ hard-coded carrier IP pool over TUN DIRECT on :443 and :14000
            mk_conn("QQ.exe", &["DIRECT"], "Tun", "", ip_qq_443.to_string(), "443"),
            mk_conn("QQEX.exe", &["DIRECT"], "Tun", "", ip_qq_14000.to_string(), "14000"),
            // Valid: WeChat direct IM domain
            mk_conn("WeChat.exe", &["DIRECT"], "Tun", "szlong.weixin.qq.com", ip_wechat_sg.to_string(), "443"),
            // Rejected: QQ embedded browser visiting unrelated third-party site
            mk_conn("QQ.exe", &["DIRECT"], "Tun", "random.example.org", ip_browser.to_string(), "443"),
            // Rejected: non-IM process
            mk_conn("chrome.exe", &["DIRECT"], "Tun", "", ip_chrome.to_string(), "443"),
            // Rejected: proxied connection (not pure DIRECT)
            mk_conn("QQ.exe", &["PROXY", "DIRECT"], "Tun", "", ip_proxied.to_string(), "443"),
            // Rejected: non-IM random high port on bare IP
            mk_conn("QQ.exe", &["DIRECT"], "Tun", "", ip_high_port.to_string(), "54321"),
            // Rejected: non-TUN mixed proxy connection
            mk_conn("QQ.exe", &["DIRECT"], "HTTP", "", ip_non_tun.to_string(), "443"),
            // Rejected: Fake-IP / LAN
            mk_conn("QQ.exe", &["DIRECT"], "Tun", "", ip_fake.to_string(), "443"),
        ];

        let extracted = extract_observed_domestic_im_direct_ipv4s(&conns);
        assert_eq!(extracted, vec![ip_qq_443, ip_qq_14000, ip_wechat_sg]);

        // Persist through strict MMDB verification (left branch <128 = CN, right >=128 = SG):
        // ip_qq_443 & ip_qq_14000 pass CN, while ip_wechat_sg is rejected as SG by MMDB!
        let tmp = TempTestDir::new("observed-im");
        let mmdb = MmdbCountryReader::from_bytes(build_two_branch_test_mmdb(Some("CN"), "SG"))
            .expect("valid test MMDB");
        let t0 = DateTime::parse_from_rfc3339("2026-12-07T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let res = record_observed_domestic_im_ips_with_mmdb_at(
            tmp.path(),
            tmp.path(),
            &["198.18.0.0/15", "198.19.0.1/16"],
            &extracted,
            Some(&mmdb),
            t0,
        );
        let expected_cidr_1 = format!("{}/24", Ipv4Addr::new(39, 156, 125, 0));
        let expected_cidr_2 = format!("{}/24", Ipv4Addr::new(39, 156, 140, 0));
        assert!(res.changed);
        assert_eq!(res.added_count, 2);
        assert_eq!(res.cidrs, vec![expected_cidr_1, expected_cidr_2]);

        // Re-observing the same `/24`s is a zero-write no-op.
        let res_noop = record_observed_domestic_im_ips_with_mmdb_at(
            tmp.path(),
            tmp.path(),
            &["198.18.0.0/15", "198.19.0.1/16"],
            &[Ipv4Addr::new(39, 156, 125, 99)],
            Some(&mmdb),
            t0 + TimeDelta::seconds(60),
        );
        assert!(!res_noop.changed);
        assert_eq!(res_noop.added_count, 0);
    }

    #[test]
    fn applied_tun_meta_prevents_deleted_manual_slash24_resurrection_and_enforces_strict_cidr() {
        // Strict CIDR format rejects whitespace around slash and leading zeros.
        let cn_a = format!("{}/24", Ipv4Addr::new(223, 5, 5, 0));
        let cn_manual = format!("{}/24", Ipv4Addr::new(119, 29, 29, 0));
        let foreign_manual = format!("{}/24", Ipv4Addr::new(1, 2, 3, 0));
        let bad_space = format!("{} / 24", Ipv4Addr::new(223, 5, 5, 0));
        let bad_zero = format!("{}/024", Ipv4Addr::new(223, 5, 5, 0));
        assert!(validate_bypass_slash24_str(&cn_a, &["198.18.0.0/15"]).is_some());
        assert!(validate_bypass_slash24_str(&bad_space, &["198.18.0.0/15"]).is_none());
        assert!(validate_bypass_slash24_str(&bad_zero, &["198.18.0.0/15"]).is_none());

        let tmp = TempTestDir::new("applied-tun-meta");
        let yaml_path = tmp.path().join("runtime.yaml");
        let yaml_bytes = b"tun:\n  enable: true\n";
        std::fs::write(&yaml_path, yaml_bytes).unwrap();
        let yaml_sha = sha256_hex(yaml_bytes);

        // Initial config had IM bypass (`cn_a`) PLUS manual excludes (`cn_manual`, `foreign_manual`).
        let mut initial_cfg = AppConfig::default();
        initial_cfg.tun.enabled = true;
        initial_cfg.tun.auto_route = true;
        initial_cfg.tun.bypass_domestic_im_tun = true;
        initial_cfg.rules_override.domestic_direct_enabled = true;
        initial_cfg.rules_override.custom_rules_only = false;
        initial_cfg.tun.route_exclude_addresses = vec![cn_manual.clone(), foreign_manual.clone()];

        let meta = build_applied_tun_route_exclude_meta(&yaml_sha, &initial_cfg, &[cn_a.clone()]);
        write_applied_tun_route_exclude_meta(tmp.path(), &meta).unwrap();

        let live_excl = vec![
            "192.168.0.0/16".to_string(),
            cn_manual.clone(),
            foreign_manual.clone(),
            cn_a.clone(),
        ];

        // User deletes BOTH manual `/24` entries from config.json, while `cn_a` aged out of cache.
        let mut updated_cfg = initial_cfg.clone();
        updated_cfg.tun.route_exclude_addresses.clear();

        let adopted = adopt_live_im_bypass_cidrs_with_meta(
            tmp.path(),
            &yaml_path,
            &updated_cfg,
            &[],
            Some(&live_excl),
        );
        // MUST keep aged-out IM `cn_a`, and MUST NOT resurrect deleted `cn_manual` or `foreign_manual`!
        assert_eq!(adopted, vec![cn_a.clone()]);

        // When user newly enables IM bypass (`meta.im_bypass_enabled == false` -> `true`),
        // `select_l2_safe_im_bypass_cidrs_for_cli` MUST preserve `disk_im_cidrs` so L3 triggers.
        let mut disabled_meta = meta.clone();
        disabled_meta.im_bypass_enabled = false;
        disabled_meta.applied_im_cidrs.clear();
        write_applied_tun_route_exclude_meta(tmp.path(), &disabled_meta).unwrap();
        let selected_on_enable = select_l2_safe_im_bypass_cidrs_for_cli(
            tmp.path(),
            &yaml_path,
            &updated_cfg,
            &[cn_a.clone()],
            Some(&["192.168.0.0/16".to_string()]),
        );
        assert_eq!(selected_on_enable, vec![cn_a.clone()]);

        // Stale meta (mismatched runtime.yaml SHA) is ignored; legacy fallback rejects foreign `/24`.
        std::fs::write(&yaml_path, b"tun:\n  enable: true\n  mtu: 1400\n").unwrap();
        assert!(read_applied_tun_route_exclude_meta_matching_yaml(tmp.path(), &yaml_path).is_none());
        let fallback_adopted = adopt_live_im_bypass_cidrs_with_meta(
            tmp.path(),
            &yaml_path,
            &updated_cfg,
            &[],
            Some(&["192.168.0.0/16".to_string(), foreign_manual, cn_a.clone()]),
        );
        assert_eq!(fallback_adopted, vec![cn_a]);
    }

    #[test]
    fn runtime_observed_domestic_remote_desktop_connections_capture_udp_and_reject_noise() {
        let mk_conn = |process: &str,
                       chains: &[&str],
                       conn_type: &str,
                       host: &str,
                       dst_ip: String,
                       dst_port: &str| ActiveConnection {
            process: process.to_string(),
            chains: chains.iter().map(|s| s.to_string()).collect(),
            conn_type: conn_type.to_string(),
            host: host.to_string(),
            destination_ip: dst_ip,
            destination_port: dst_port.to_string(),
            ..Default::default()
        };

        let ip_todesk_udp = Ipv4Addr::new(120, 221, 179, 10);
        let ip_gv_host = Ipv4Addr::new(36, 151, 63, 20);
        let ip_gv_foreign = Ipv4Addr::new(203, 0, 113, 8);
        let ip_todesk_bad_host = Ipv4Addr::new(111, 48, 61, 5);

        let conns = vec![
            mk_conn("ToDesk.exe", &["DIRECT"], "Tun", "", ip_todesk_udp.to_string(), "41234"),
            mk_conn(
                "GameViewerServer.exe",
                &["DIRECT"],
                "Tun",
                "sig-3303-e.nrd.nie.163.com",
                ip_gv_host.to_string(),
                "443",
            ),
            mk_conn(
                "GameViewerService.exe",
                &["DIRECT"],
                "Tun",
                "",
                ip_gv_foreign.to_string(),
                "62806",
            ),
            // Unrelated third-party hostname from ToDesk must still be rejected.
            mk_conn(
                "ToDesk.exe",
                &["DIRECT"],
                "Tun",
                "random.example.org",
                ip_todesk_bad_host.to_string(),
                "443",
            ),
        ];

        let extracted = extract_observed_domestic_im_direct_ipv4s(&conns);
        assert_eq!(extracted, vec![ip_todesk_udp, ip_gv_host]);
    }

    #[test]
    fn moonlight_streaming_targets_stay_narrow_slash32_and_reject_future_clock_skew() {
        let tmp = TempTestDir::new("moonlight-skew");
        let now = Utc::now();
        // Inject a future-dated entry (1 day ahead of clock) -> must be evicted on load.
        let future_ts = format_utc_rfc3339(now + TimeDelta::days(1));
        let stale_payload = DomesticImBypassCacheFile {
            version: CACHE_SCHEMA_VERSION,
            updated_at: Some(format_utc_rfc3339(now)),
            entries: vec![CachedBypassCidrEntry {
                cidr: make_public_slash24(5, 6),
                last_seen: future_ts,
            }],
        };
        std::fs::write(
            cache_file_path(tmp.path()),
            serde_json::to_vec(&stale_payload).unwrap(),
        )
        .unwrap();
        let status = read_cache_status_at(tmp.path(), now);
        assert!(status.cached_cidrs.is_empty(), "far-future entry must be rejected");

        // Moonlight direct connection to a CN-classified public IP must only learn `/32`, never `/24`.
        let mmdb_bytes = build_two_branch_test_mmdb(Some("US"), "CN");
        let mmdb = MmdbCountryReader::from_bytes(mmdb_bytes).unwrap();
        let ip_ml = Ipv4Addr::new(223, 5, 5, 44);
        let expected_ml = format!("{ip_ml}/32");
        let conns = vec![ActiveConnection {
            process: "Moonlight.exe".to_string(),
            chains: vec!["DIRECT".to_string()],
            conn_type: "Tun".to_string(),
            host: String::new(),
            destination_ip: ip_ml.to_string(),
            destination_port: "47989".to_string(),
            ..Default::default()
        }];
        let targets = extract_observed_domestic_bypass_targets(&conns);
        assert_eq!(
            targets,
            vec![ObservedBypassTarget {
                ip: ip_ml,
                allow_slash24: false
            }]
        );
        let res = record_observed_domestic_bypass_targets_with_mmdb_at(
            tmp.path(),
            tmp.path(),
            &["198.18.0.0/15"],
            &targets,
            Some(&mmdb),
            now,
        );
        assert_eq!(res.cidrs, vec![expected_ml]);
    }
}
