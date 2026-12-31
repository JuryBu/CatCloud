use crate::config::{load_or_default, validate_config};
use crate::core_adapter::binary_resolver::resolve_mihomo_binary;
use crate::core_adapter::config_compiler::{
    CompileInput, CompiledCoreConfig, TUN_CLOUDFLARE_TUNNEL_ROUTE_EXCLUDE_CIDRS,
    build_tun_route_exclude_addresses_with_all_extras,
    compile_mihomo_config_with_tun_excludes_and_affinities,
    config_has_explicit_tun_route_exclude_override, is_effective_domestic_im_tun_bypass_enabled,
    is_public_relay_host_cidr,
};
use crate::core_adapter::domestic_im_bypass::{
    AppliedTunRouteExcludeMeta, adopt_live_im_bypass_cidrs_with_meta,
    build_applied_tun_route_exclude_meta, config_fake_ip_ranges, is_valid_cn_im_bypass_slash24,
    is_valid_public_im_bypass_slash24, load_mmdb_from_runtime_dir,
    read_applied_tun_route_exclude_meta_matching_yaml, remove_applied_tun_route_exclude_meta,
    write_applied_tun_route_exclude_meta,
};
use crate::core_adapter::helper_service::{StopCoreRpcParams, rpc_stop_core};
use crate::core_adapter::mihomo::{
    MihomoAdapter, generate_controller_secret, read_live_runtime_controller_meta,
    remove_runtime_controller_meta, verify_config_with_binary,
};
use crate::core_adapter::port_guard::{
    AllocatedPorts, PortShiftNotice, allocate_safe_ports_for_hosts, is_port_available_tcp_udp,
};
use crate::core_adapter::stream_client::StreamCancelToken;
use crate::core_adapter::{CoreRuntimeStatus, CoreStartRequest, ReloadLevel, ReloadOutcome};
use crate::error::{CatError, CatResult};
use crate::models::{AppConfig, HostRelayAffinity, MultiGroup, PreAccelRelay, ProxyNode};
use crate::paths::AppPaths;
use crate::storage::Storage;
use chrono::Utc;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::task::JoinHandle;

/// Default filesystem event debounce window (300ms) for hot-reload watcher.
pub const DEFAULT_DEBOUNCE_WINDOW: Duration = Duration::from_millis(300);

/// Decision returned by `HotReloadDebouncer::evaluate_and_consume`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebounceDecision {
    NoPendingEvent,
    Wait(Duration),
    SkipDuplicate { sha256: String },
    TriggerReload { sha256: String },
}

/// Pure, deterministic state machine implementing 300ms debounce and SHA-256 content deduplication.
#[derive(Debug, Clone)]
pub struct HotReloadDebouncer {
    debounce_window: Duration,
    last_event_at: Option<Instant>,
    last_applied_hash: Option<String>,
}

impl HotReloadDebouncer {
    pub fn new(debounce_window: Duration) -> Self {
        Self {
            debounce_window,
            last_event_at: None,
            last_applied_hash: None,
        }
    }

    pub fn with_initial_hash(debounce_window: Duration, initial_hash: impl Into<String>) -> Self {
        Self {
            debounce_window,
            last_event_at: None,
            last_applied_hash: Some(initial_hash.into()),
        }
    }

    pub fn debounce_window(&self) -> Duration {
        self.debounce_window
    }

    pub fn last_applied_hash(&self) -> Option<&str> {
        self.last_applied_hash.as_deref()
    }

    pub fn record_event(&mut self, now: Instant) {
        self.last_event_at = Some(now);
    }

    pub fn has_pending_event(&self) -> bool {
        self.last_event_at.is_some()
    }

    pub fn time_until_ready(&self, now: Instant) -> Option<Duration> {
        let last = self.last_event_at?;
        let elapsed = now.saturating_duration_since(last);
        if elapsed >= self.debounce_window {
            Some(Duration::ZERO)
        } else {
            Some(self.debounce_window - elapsed)
        }
    }

    pub fn is_ready(&self, now: Instant) -> bool {
        self.time_until_ready(now) == Some(Duration::ZERO)
    }

    /// Evaluate the pending event against `now` and the current content bytes.
    ///
    /// - Returns `Wait(remaining)` if still inside the debounce window.
    /// - Returns `SkipDuplicate` if the window elapsed and content SHA-256 matches the last applied digest.
    /// - Returns `TriggerReload` and updates `last_applied_hash` when content actually changed.
    pub fn evaluate_and_consume(&mut self, now: Instant, content_bytes: &[u8]) -> DebounceDecision {
        let Some(remaining) = self.time_until_ready(now) else {
            return DebounceDecision::NoPendingEvent;
        };
        if !remaining.is_zero() {
            return DebounceDecision::Wait(remaining);
        }

        // Consume the pending trigger.
        self.last_event_at = None;
        let sha256 = Self::compute_fingerprint(&[content_bytes]);
        if self.last_applied_hash.as_deref() == Some(sha256.as_str()) {
            return DebounceDecision::SkipDuplicate { sha256 };
        }
        self.last_applied_hash = Some(sha256.clone());
        DebounceDecision::TriggerReload { sha256 }
    }

    /// Record a freshly applied fingerprint after a direct or forced reload.
    pub fn force_commit_hash(&mut self, sha256: String) {
        self.last_applied_hash = Some(sha256);
        self.last_event_at = None;
    }

    /// Compute a stable SHA-256 fingerprint across one or more byte slices.
    pub fn compute_fingerprint(parts: &[&[u8]]) -> String {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
        hex::encode(hasher.finalize())
    }
}

/// Returns true when structural TUN settings changed (stack, device, MTU, manual route excludes, etc.).
/// `bypass_domestic_im_tun` is intentionally excluded here and gated by step 6b's actual compiled
/// `tun.route-exclude-address` set comparison so toggling it when the IM cache is empty never
/// triggers a pointless L3 core restart.
pub fn tun_config_requires_l3_diff(old: &AppConfig, new: &AppConfig) -> bool {
    let mut old_tun = old.tun.clone();
    let mut new_tun = new.tun.clone();
    old_tun.bypass_domestic_im_tun = false;
    new_tun.bypass_domestic_im_tun = false;
    old_tun != new_tun
}

/// Classify the reload tier required when transitioning from `old` to `new`:
/// - `L3CoreRestart`: listening ports, bind/controller/DNS addresses, port guard auto-shift,
///   TUN interface/stack settings, kernel kind/binary path, or Go runtime memory/GC parameters.
/// - `L2HotReload`: DNS settings, rules/override pipeline, geodata mode/loader, domestic pre-accel,
///   core IPv6, unified-delay, tcp-concurrent, find-process-mode, log-level, controller secret, or profile persistence.
/// - `L1Rest`: mode-only switches (`rule`/`global`/`direct`) or pure UI/behavior/system-proxy changes.
pub fn classify_config_diff(old: &AppConfig, new: &AppConfig) -> ReloadLevel {
    let requires_l3 = old.mixed_port != new.mixed_port
        || old.socks_port != new.socks_port
        || old.http_port != new.http_port
        || old.redir_port != new.redir_port
        || old.tproxy_port != new.tproxy_port
        || old.allow_lan != new.allow_lan
        || old.bind_address != new.bind_address
        || old.controller_host != new.controller_host
        || old.controller_port != new.controller_port
        || old.dns_listen_host != new.dns_listen_host
        || old.dns_listen_port != new.dns_listen_port
        || old.port_guard_auto_shift != new.port_guard_auto_shift
        || old.tun.enabled != new.tun.enabled
        || (new.tun.enabled && tun_config_requires_l3_diff(old, new))
        || (new.tun.enabled && old.dns.fake_ip_range.trim() != new.dns.fake_ip_range.trim())
        || old.core_runtime.kernel_kind != new.core_runtime.kernel_kind
        || old.core_runtime.custom_binary_path != new.core_runtime.custom_binary_path
        || old.core_runtime.memory_tier != new.core_runtime.memory_tier
        || old.core_runtime.gogc != new.core_runtime.gogc;

    if requires_l3 {
        return ReloadLevel::L3CoreRestart;
    }

    let bypass_im_effective_toggled = new.tun.enabled
        && old.tun.bypass_domestic_im_tun != new.tun.bypass_domestic_im_tun
        && (is_effective_domestic_im_tun_bypass_enabled(old)
            || is_effective_domestic_im_tun_bypass_enabled(new));

    let requires_l2 = old.route_mode != new.route_mode
        || bypass_im_effective_toggled
        || old.active_single_node_id != new.active_single_node_id
        || old.active_group_id != new.active_group_id
        || old.controller_secret != new.controller_secret
        || old.unified_delay != new.unified_delay
        || old.tcp_concurrent != new.tcp_concurrent
        || old.find_process_mode != new.find_process_mode
        || old.log_level != new.log_level
        || old.core_ipv6 != new.core_ipv6
        || old.dns != new.dns
        || old.dns.direct_nameserver != new.dns.direct_nameserver
        || old.rules_override != new.rules_override
        || old.rules_override.block_quic_udp_443 != new.rules_override.block_quic_udp_443
        || old.rules_override.domestic_direct_enabled != new.rules_override.domestic_direct_enabled
        || old.geodata != new.geodata
        || preaccel_affects_main_core(&old.preaccel, &new.preaccel)
        || old.core_runtime.store_selected != new.core_runtime.store_selected
        || old.core_runtime.store_fake_ip != new.core_runtime.store_fake_ip
        || old.core_runtime.compile_all_nodes != new.core_runtime.compile_all_nodes;

    if requires_l2 {
        return ReloadLevel::L2HotReload;
    }

    ReloadLevel::L1Rest
}

/// Returns true when any `PreAccelConfig` field affecting the compiled main Mihomo core YAML
/// changed, ignoring standalone WinDivert-only settings (`standalone_windivert_enabled`,
/// `global_bypass_enabled`, `global_scope`, `global_target_processes`,
/// `global_excluded_processes`, `windivert_dir`) so tweaking third-party process exclusions or
/// standalone WinDivert switches does not trigger an unnecessary main-core hot reload.
fn preaccel_affects_main_core(
    old: &crate::models::PreAccelConfig,
    new: &crate::models::PreAccelConfig,
) -> bool {
    old.enabled != new.enabled
        || old.skip_443_native != new.skip_443_native
        || old.probe_url != new.probe_url
        || old.fallback_probe_url != new.fallback_probe_url
        || old.probe_interval_sec != new.probe_interval_sec
        || old.active_relay_id != new.active_relay_id
        || old.auto_failover != new.auto_failover
        || old.dispatch_strategy != new.dispatch_strategy
        || old.lb_strategy != new.lb_strategy
        || old.campus_portal_guard != new.campus_portal_guard
        || old.campus_direct_domains != new.campus_direct_domains
}

/// Returns true if any core-relevant setting (including `proxy_mode`) changed between `old` and `new`.
pub fn has_core_config_changes(old: &AppConfig, new: &AppConfig) -> bool {
    old.proxy_mode != new.proxy_mode
        || !matches!(classify_config_diff(old, new), ReloadLevel::L1Rest)
}

/// Optional in-memory snapshot injected into `apply_disk_reload` (decoupled from SQLite for tests).
#[derive(Debug, Clone, Default)]
pub struct DiskReloadSnapshot {
    pub nodes: Vec<ProxyNode>,
    pub groups: Vec<MultiGroup>,
    pub relays: Vec<PreAccelRelay>,
}

/// Execution options for a single `apply_disk_reload` run.
#[derive(Debug, Clone)]
pub struct DiskReloadOptions {
    /// Bypass SHA-256 deduplication and force at least an L2 reload (or L3 if ports/TUN/binary changed).
    pub force: bool,
    /// Run `mihomo -t -f <candidate>` pre-flight check when a Mihomo binary is available.
    pub verify_with_binary: bool,
    /// Maximum time allowed for `mihomo -t` verification.
    pub binary_verify_timeout: Duration,
    /// Allow L3 core subprocess restart when `classify_config_diff` returns `L3CoreRestart`.
    pub allow_l3_restart: bool,
    /// Whether the current process has OS privileges/capabilities to enable TUN mode.
    /// When `false`, any `tun.enabled = true` loaded from disk is masked to `false` in memory
    /// during diffing, YAML compilation, and restart without mutating `config.json`.
    pub allow_tun: bool,
    /// Optional override for nodes/groups/relays instead of reading SQLite.
    pub snapshot_override: Option<DiskReloadSnapshot>,
    /// Optional override for per-host relay affinities captured alongside `snapshot_override`
    /// under the same storage lock, avoiding redundant DB opens and preventing `SQLITE_BUSY`
    /// from silently dropping `tested_relay_hosts` filters.
    pub host_affinities_override: Option<HashMap<String, HostRelayAffinity>>,
    /// Extra high-priority rules prepended after anti-loop rules (e.g., temporary campus portal rules).
    pub extra_prepend_rules: Vec<String>,
    /// Extra temporary fake-ip-filter entries (e.g., captive portal redirect host).
    pub extra_fake_ip_filters: Vec<String>,
    /// Extra validated dynamic domestic IM L3 TUN bypass CIDRs (`/24`) pinned for the active core
    /// session so background cache updates never accidentally escalate L2 hot reloads into L3.
    pub extra_tun_route_exclude_cidrs: Vec<String>,
    /// Optional hard-gate filtered member lists keyed by `group.id` or `group.name`.
    pub group_filtered_members: HashMap<String, Vec<String>>,
    /// When `true` (default), if `tun.route-exclude-address` differs from the live running core
    /// SOLELY due to domestic pre-acceleration relay `/32` (or `/128`) host entries being added,
    /// enabled, disabled, or removed (with no changes to `tun.enable`, MTU, `inet4-address`,
    /// user-configured `route_exclude_addresses`, `fake-ip-range`, IM bypass, or explicit override
    /// YAML), preserve the live core's `tun.route-exclude-address` list and apply the new relay
    /// proxies/groups immediately via zero-downtime L2 hot reload instead of escalating to L3 core
    /// restart or rejecting under `allow_l3_restart = false`.
    pub defer_relay_route_exclude_l3: bool,
    /// When `true` (e.g. headless offline CLI L3 restart via `CatCloudHelperService`),
    /// detaches the newly launched helper-service core on adapter drop so the core keeps
    /// running and `runtime-controller.json` is preserved after the CLI process exits.
    pub detach_on_drop: bool,
    /// When `true`, `HotReloadCoordinator`'s seeded `last_applied_config` was synthesized from the
    /// live `runtime.yaml` + current `config.json` (stateless CLI process) rather than observed
    /// from an in-process previous config, so `is_relay_only_tun_route_exclude_diff_with_meta`
    /// must NOT treat `prev_cfg` as authoritative for `route_exclude_addresses` or IM bypass state.
    pub prev_cfg_synthesized_from_runtime: bool,
}

impl Default for DiskReloadOptions {
    fn default() -> Self {
        Self {
            force: false,
            verify_with_binary: true,
            binary_verify_timeout: Duration::from_secs(8),
            allow_l3_restart: true,
            allow_tun: true,
            snapshot_override: None,
            host_affinities_override: None,
            extra_prepend_rules: Vec::new(),
            extra_fake_ip_filters: Vec::new(),
            extra_tun_route_exclude_cidrs: Vec::new(),
            group_filtered_members: HashMap::new(),
            defer_relay_route_exclude_l3: true,
            detach_on_drop: false,
            prev_cfg_synthesized_from_runtime: false,
        }
    }
}

#[derive(Debug, Default)]
struct CoordinatorState {
    last_applied_config: Option<AppConfig>,
    last_compiled_hash: Option<String>,
    last_snapshot_fingerprint: Option<String>,
    last_allocated_ports: Option<AllocatedPorts>,
    last_effective_tun_mtu: Option<u16>,
    last_tun_route_exclude: Option<Vec<String>>,
    last_tun_inet4_address: Option<Vec<String>>,
    controller_secret: Option<String>,
    last_binary_path: Option<PathBuf>,
    last_node_count: usize,
    last_rule_count: usize,
    last_active_selections: BTreeMap<String, String>,
}

/// Default TUN MTU assumed by Mihomo when `tun.enable: true` is active without an explicit `mtu` key.
const DEFAULT_LIVE_TUN_MTU: u16 = 1500;

fn compiled_tun_enabled(doc: &serde_yaml_ng::Value) -> bool {
    doc.get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(|v| v.as_bool())
        == Some(true)
}

fn parse_yaml_tun_enabled_bytes(bytes: &[u8]) -> Option<bool> {
    let raw = std::str::from_utf8(bytes).ok()?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut doc = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text).ok()?;
    let _ = doc.apply_merge();
    Some(compiled_tun_enabled(&doc))
}

/// Inspect on-disk `runtime.yaml` with tri-state error reporting:
/// - `Ok(None)`: file does not exist yet
/// - `Ok(Some(enabled))`: file parsed cleanly and `tun.enable` extracted (UTF-8 BOM & YAML merge safe)
/// - `Err(())`: file exists but could not be read or parsed (fail-closed for TUN protection)
fn read_runtime_yaml_tun_enabled_checked(runtime_yaml_path: &Path) -> Result<Option<bool>, ()> {
    match std::fs::read(runtime_yaml_path) {
        Ok(bytes) => parse_yaml_tun_enabled_bytes(&bytes).map(Some).ok_or(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

fn read_runtime_yaml_tun_enabled(runtime_yaml_path: &Path) -> bool {
    matches!(
        read_runtime_yaml_tun_enabled_checked(runtime_yaml_path),
        Ok(Some(true))
    )
}

/// Inspect on-disk `runtime.yaml` to recover the active effective `tun.mtu` when TUN is enabled.
pub fn read_runtime_yaml_tun_mtu(runtime_yaml_path: &Path) -> Option<u16> {
    let raw = std::fs::read_to_string(runtime_yaml_path).ok()?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).ok()?;
    let _ = doc.apply_merge();
    let tun = doc.get("tun")?;
    if !tun.get("enable").and_then(|v| v.as_bool()).unwrap_or(false) {
        return None;
    }
    tun.get("mtu")
        .and_then(|v| v.as_u64())
        .and_then(|v| u16::try_from(v).ok())
}

/// Public alias for inspecting the live `tun.mtu` value directly from an on-disk `runtime.yaml` path.
pub fn read_live_tun_mtu_from_path(path: &Path) -> Option<u16> {
    read_runtime_yaml_tun_mtu(path)
}

/// Extract normalized `tun.route-exclude-address` string entries from a compiled YAML document.
pub fn compiled_tun_route_exclude(doc: &serde_yaml_ng::Value) -> Vec<String> {
    doc.get("tun")
        .and_then(|t| t.get("route-exclude-address"))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|item| item.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Returns `true` when the difference between `prev_excl` (live running core's
/// `tun.route-exclude-address`) and `next_excl` (newly compiled `tun.route-exclude-address`) is
/// strictly and provably limited to auto-generated, L2-deferrable entries:
/// - public single-host domestic relay CIDRs (`/32` / `/128`), and/or
/// - dynamic domestic IM bypass `/24` CIDRs when IM TUN bypass is effectively enabled and none of
///   the user's TUN/IM configuration fields changed (and, when `prev_cfg` is unavailable as in
///   stateless CLI runs, the live core already carried dynamic IM `/24` entries so newly enabling
///   the IM switch never bypasses L3).
///
/// Any change to explicit override YAML, user-configured `tun.route_exclude_addresses`,
/// `dns.fake_ip_range`, IM bypass toggle/eligibility settings, or private/LAN subnets MUST return
/// `false` so the L3 restart gate remains fail-closed for genuine TUN routing changes.
pub fn is_relay_only_tun_route_exclude_diff(
    effective_cfg: &AppConfig,
    prev_cfg: Option<&AppConfig>,
    extra_im_cidrs: &[String],
    prev_excl: &[String],
    next_excl: &[String],
) -> bool {
    is_relay_only_tun_route_exclude_diff_with_meta(
        effective_cfg,
        prev_cfg,
        None,
        None,
        extra_im_cidrs,
        prev_excl,
        next_excl,
    )
}

/// Authoritative variant of [`is_relay_only_tun_route_exclude_diff`] incorporating the persisted
/// `<runtime_dir>/tun-route-exclude-applied.json` baseline whenever present.
#[allow(clippy::too_many_arguments)]
pub fn is_relay_only_tun_route_exclude_diff_with_meta(
    effective_cfg: &AppConfig,
    prev_cfg: Option<&AppConfig>,
    applied_meta: Option<&AppliedTunRouteExcludeMeta>,
    runtime_dir: Option<&Path>,
    extra_im_cidrs: &[String],
    prev_excl: &[String],
    next_excl: &[String],
) -> bool {
    if config_has_explicit_tun_route_exclude_override(effective_cfg)
        || !effective_cfg
            .rules_override
            .override_merge_path
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
    {
        return false;
    }
    if let Some(prev) = prev_cfg {
        if config_has_explicit_tun_route_exclude_override(prev)
            || !prev
                .rules_override
                .override_merge_path
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            || prev.tun.auto_route != effective_cfg.tun.auto_route
            || prev.tun.route_exclude_addresses != effective_cfg.tun.route_exclude_addresses
            || prev.dns.fake_ip_range.trim() != effective_cfg.dns.fake_ip_range.trim()
            || prev.tun.bypass_domestic_im_tun != effective_cfg.tun.bypass_domestic_im_tun
            || prev.rules_override.domestic_direct_enabled
                != effective_cfg.rules_override.domestic_direct_enabled
            || prev.rules_override.custom_rules_only
                != effective_cfg.rules_override.custom_rules_only
        {
            return false;
        }
    }

    let im_enabled = is_effective_domestic_im_tun_bypass_enabled(effective_cfg);
    if let Some(meta) = applied_meta {
        if meta.has_explicit_override
            || meta.has_override_merge_path
            || meta.auto_route != effective_cfg.tun.auto_route
            || meta.user_route_excludes != effective_cfg.tun.route_exclude_addresses
            || meta.fake_ip_range.trim() != effective_cfg.dns.fake_ip_range.trim()
            || meta.im_bypass_enabled != im_enabled
        {
            return false;
        }
    }

    // Build the deterministic static baseline (private/LAN subnets + Fake-IP range + user manual
    // `tun.route_exclude_addresses`), intentionally excluding dynamic auto-refreshed IM `/24`
    // cache entries so rolling 7-day IM cache expiry or DoH updates never deadlock L2 hot reloads.
    let base_expected_vec = build_tun_route_exclude_addresses_with_all_extras(
        &[&effective_cfg.dns.fake_ip_range],
        &[],
        &effective_cfg.tun.route_exclude_addresses,
        &[],
    );
    let base_set: std::collections::BTreeSet<&str> =
        base_expected_vec.iter().map(|s| s.trim()).collect();
    let base_without_cf: std::collections::BTreeSet<&str> = base_set
        .iter()
        .copied()
        .filter(|entry| !TUN_CLOUDFLARE_TUNNEL_ROUTE_EXCLUDE_CIDRS.contains(entry))
        .collect();
    let prev_set: std::collections::BTreeSet<&str> =
        prev_excl.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    let next_set: std::collections::BTreeSet<&str> =
        next_excl.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();

    if prev_set == next_set {
        return false;
    }
    // Every static baseline entry (private LAN, Fake-IP, user manual excludes) must remain intact
    // on both sides so manual or structural TUN changes never slip through.
    // Permit seamless L2 upgrades from older cores whose baseline lacked built-in cloudflared CIDRs
    // (`base_without_cf.is_subset(&prev_set)`), while strictly requiring full `base_set` on `next_set`.
    if !base_without_cf.is_subset(&prev_set) || !base_set.is_subset(&next_set) {
        return false;
    }

    let is_oneway_cf_tunnel_addition = |entry: &str| -> bool {
        TUN_CLOUDFLARE_TUNNEL_ROUTE_EXCLUDE_CIDRS.contains(&entry)
            && next_set.contains(entry)
            && !prev_set.contains(entry)
    };

    let fake_ranges = config_fake_ip_ranges(effective_cfg);
    if let Some(meta) = applied_meta {
        let allowed_im: HashSet<&str> = meta
            .applied_im_cidrs
            .iter()
            .chain(extra_im_cidrs.iter())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        return prev_set.symmetric_difference(&next_set).all(|entry| {
            is_public_relay_host_cidr(entry)
                || is_oneway_cf_tunnel_addition(entry)
                || (im_enabled
                    && allowed_im.contains(entry)
                    && is_valid_public_im_bypass_slash24(entry, &fake_ranges))
        });
    }

    // Fallback when authoritative `applied_meta` is absent:
    // - If `prev_cfg` is known (in-process desktop), allow CN IM `/24` drift when IM is enabled;
    // - If `prev_cfg` is absent (stateless CLI), require the live core to ALREADY carry CN IM `/24`
    //   entries so newly enabling IM bypass (0 -> N) never slips past the L3 restart gate, and
    //   strictly reject non-CN public `/24` differences (e.g. deleted manual foreign `/24`).
    let mmdb = runtime_dir.and_then(load_mmdb_from_runtime_dir);
    let prev_has_dynamic_im = prev_set.iter().any(|entry| {
        !base_set.contains(entry)
            && is_valid_cn_im_bypass_slash24(entry, &fake_ranges, mmdb.as_ref()).is_some()
    });
    let allow_im_slash24_drift = im_enabled && (prev_cfg.is_some() || prev_has_dynamic_im);

    prev_set.symmetric_difference(&next_set).all(|entry| {
        is_public_relay_host_cidr(entry)
            || is_oneway_cf_tunnel_addition(entry)
            || (allow_im_slash24_drift
                && is_valid_cn_im_bypass_slash24(entry, &fake_ranges, mmdb.as_ref()).is_some())
    })
}

fn preserve_live_tun_route_exclude_on_compiled(
    compiled: &mut CompiledCoreConfig,
    live_route_exclude: &[String],
) -> CatResult<()> {
    let Some(root_map) = compiled.value.as_mapping_mut() else {
        return Err(CatError::Validation(
            "compiled Mihomo YAML root is not a mapping".to_string(),
        ));
    };
    let Some(tun_map) = root_map
        .get_mut(serde_yaml_ng::Value::String("tun".to_string()))
        .and_then(serde_yaml_ng::Value::as_mapping_mut)
    else {
        return Ok(());
    };
    let key = serde_yaml_ng::Value::String("route-exclude-address".to_string());
    if live_route_exclude.is_empty() {
        tun_map.shift_remove(&key);
    } else {
        let seq = serde_yaml_ng::Value::Sequence(
            live_route_exclude
                .iter()
                .map(|s| serde_yaml_ng::Value::String(s.clone()))
                .collect(),
        );
        tun_map.insert(key, seq);
    }
    let yaml = serde_yaml_ng::to_string(&compiled.value).map_err(|e| {
        CatError::Validation(format!(
            "failed to serialize YAML after preserving live tun.route-exclude-address: {e}"
        ))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(yaml.as_bytes());
    compiled.sha256 = hex::encode(hasher.finalize());
    compiled.yaml = yaml;
    Ok(())
}

/// Inspect on-disk `runtime.yaml` to recover the active `tun.route-exclude-address` list when TUN
/// is enabled and the key is explicitly present (returns `None` when TUN is disabled or the key is
/// omitted in a minimal/legacy `runtime.yaml`, while still returning `Some(vec![])` for an
/// explicit `route-exclude-address: []`).
pub fn read_live_tun_route_exclude_from_path(path: &Path) -> Option<Vec<String>> {
    let raw = std::fs::read_to_string(path).ok()?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).ok()?;
    let _ = doc.apply_merge();
    if !compiled_tun_enabled(&doc) {
        return None;
    }
    doc.get("tun")?.get("route-exclude-address")?;
    Some(compiled_tun_route_exclude(&doc))
}

/// Extract the effective IPv4 TUN address entries from a compiled YAML document.
/// Mihomo v1.19.34 derives the actual TUN IPv4 address from `dns.fake-ip-range` (`/30`), so we
/// include both the derived CIDR (when `dns.fake-ip-range` is present) and any explicit
/// `tun.inet4-address` list so changing either reliably triggers L3 core restart.
pub fn compiled_tun_inet4_address(doc: &serde_yaml_ng::Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(fake_ip) = doc
        .get("dns")
        .and_then(|d| d.get("fake-ip-range"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push(
            crate::core_adapter::config_compiler::derive_tun_inet4_from_fake_ip_range(fake_ip),
        );
    }
    if let Some(val) = doc.get("tun").and_then(|t| t.get("inet4-address")) {
        match val {
            serde_yaml_ng::Value::Sequence(seq) => {
                for item in seq {
                    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        if !out.iter().any(|existing| existing == s) {
                            out.push(s.to_string());
                        }
                    }
                }
            }
            serde_yaml_ng::Value::String(s) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                    out.push(trimmed.to_string());
                }
            }
            _ => {}
        }
    }
    out
}

/// Inspect on-disk `runtime.yaml` to recover the active effective TUN IPv4 address list when TUN
/// is enabled (returns `None` when TUN is disabled or neither `dns.fake-ip-range` nor
/// `tun.inet4-address` is present).
pub fn read_live_tun_inet4_address_from_path(path: &Path) -> Option<Vec<String>> {
    let raw = std::fs::read_to_string(path).ok()?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).ok()?;
    let _ = doc.apply_merge();
    if !compiled_tun_enabled(&doc) {
        return None;
    }
    let has_tun_inet4 = doc.get("tun").and_then(|t| t.get("inet4-address")).is_some();
    let has_fake_ip = doc.get("dns").and_then(|d| d.get("fake-ip-range")).is_some();
    if !has_tun_inet4 && !has_fake_ip {
        return None;
    }
    Some(compiled_tun_inet4_address(&doc))
}

/// Enforce `tun.enable = false` on a final compiled configuration when the current process lacks
/// TUN privileges (`!options.allow_tun`), preventing `inline_override_yaml` or merge patches from
/// silently re-enabling TUN.
pub fn enforce_tun_disabled_on_compiled(compiled: &mut CompiledCoreConfig) -> CatResult<()> {
    let Some(root_map) = compiled.value.as_mapping_mut() else {
        return Ok(());
    };
    let tun_key = serde_yaml_ng::Value::String("tun".to_string());
    let enable_key = serde_yaml_ng::Value::String("enable".to_string());
    let mut mutated = false;
    match root_map.get_mut(&tun_key) {
        Some(serde_yaml_ng::Value::Mapping(tun_map)) => {
            if tun_map
                .get(&enable_key)
                .and_then(serde_yaml_ng::Value::as_bool)
                != Some(false)
            {
                tun_map.insert(enable_key, serde_yaml_ng::Value::Bool(false));
                mutated = true;
            }
        }
        Some(other) => {
            let mut tun_map = serde_yaml_ng::Mapping::new();
            tun_map.insert(enable_key, serde_yaml_ng::Value::Bool(false));
            *other = serde_yaml_ng::Value::Mapping(tun_map);
            mutated = true;
        }
        None => {}
    }
    if mutated {
        compiled.yaml = serde_yaml_ng::to_string(&compiled.value)?;
        let mut hasher = Sha256::new();
        hasher.update(compiled.yaml.as_bytes());
        compiled.sha256 = hex::encode(hasher.finalize());
    }
    Ok(())
}

/// Orchestrates disk reading, validation, compilation, static anti-loop pre-flight,
/// optional `mihomo -t` check, safe rejection on failure, and 3-tier hot reloading.
#[derive(Debug, Clone)]
pub struct HotReloadCoordinator {
    paths: AppPaths,
    adapter: Arc<MihomoAdapter>,
    state: Arc<Mutex<CoordinatorState>>,
    op_lock: Arc<Mutex<()>>,
    extra_binary_candidates: Arc<RwLock<Vec<PathBuf>>>,
}

impl HotReloadCoordinator {
    pub fn new(paths: AppPaths, adapter: Arc<MihomoAdapter>) -> Self {
        Self {
            paths,
            adapter,
            state: Arc::new(Mutex::new(CoordinatorState::default())),
            op_lock: Arc::new(Mutex::new(())),
            extra_binary_candidates: Arc::new(RwLock::new(Vec::new())),
        }
    }

    pub fn set_extra_binary_candidates(&self, candidates: Vec<PathBuf>) {
        let mut guard = self
            .extra_binary_candidates
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = candidates;
    }

    fn extra_binary_candidates_snapshot(&self) -> Vec<PathBuf> {
        self.extra_binary_candidates
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn adapter(&self) -> &Arc<MihomoAdapter> {
        &self.adapter
    }

    /// Seed the coordinator with the currently running configuration and compiled YAML hash
    /// (typically called right after initial core launch).
    pub async fn seed_active_state(
        &self,
        cfg: AppConfig,
        compiled_hash: String,
        allocated_ports: AllocatedPorts,
        controller_secret: String,
    ) {
        let _op_guard = self.op_lock.lock().await;
        let status = self.adapter.runtime_status().await;
        let active_selections = self.adapter.active_selections_snapshot().await;
        let runtime_yaml_path = self.runtime_yaml_path();
        let seeded_tun_mtu = cfg.tun.enabled.then(|| {
            read_runtime_yaml_tun_mtu(&runtime_yaml_path).unwrap_or_else(|| {
                if read_runtime_yaml_tun_enabled(&runtime_yaml_path) {
                    DEFAULT_LIVE_TUN_MTU
                } else {
                    cfg.tun.mtu
                }
            })
        });
        let seeded_tun_route_exclude = cfg
            .tun
            .enabled
            .then(|| read_live_tun_route_exclude_from_path(&runtime_yaml_path))
            .flatten();
        let seeded_tun_inet4_address = cfg
            .tun
            .enabled
            .then(|| read_live_tun_inet4_address_from_path(&runtime_yaml_path))
            .flatten();
        let mut guard = self.state.lock().await;
        guard.last_applied_config = Some(cfg);
        guard.last_compiled_hash = Some(compiled_hash);
        guard.last_allocated_ports = Some(allocated_ports);
        guard.last_effective_tun_mtu = seeded_tun_mtu;
        guard.last_tun_route_exclude = seeded_tun_route_exclude;
        guard.last_tun_inet4_address = seeded_tun_inet4_address;
        guard.controller_secret = Some(controller_secret);
        if status.binary_path.is_some() {
            guard.last_binary_path = status.binary_path;
        }
        guard.last_node_count = status.node_count;
        guard.last_rule_count = status.rule_count;
        if !active_selections.is_empty() {
            guard.last_active_selections = active_selections;
        }
    }

    /// Reset cached active reload baseline (called after stopping the managed core so subsequent
    /// offline pre-flight validations do not misclassify stale on-disk `runtime.yaml` as a live
    /// TUN transition).
    pub async fn reset_active_state(&self) {
        let _op_guard = self.op_lock.lock().await;
        let mut guard = self.state.lock().await;
        guard.last_applied_config = None;
        guard.last_compiled_hash = None;
        guard.last_snapshot_fingerprint = None;
        guard.last_effective_tun_mtu = None;
        guard.last_tun_route_exclude = None;
        guard.last_tun_inet4_address = None;
    }

    /// Canonical path for the active runtime Mihomo YAML under `paths.runtime_dir`.
    pub fn runtime_yaml_path(&self) -> PathBuf {
        self.paths.runtime_dir.join("runtime.yaml")
    }

    /// Execute the full disk reload pipeline:
    /// read disk -> validate -> compile -> static anti-loop check -> optional `mihomo -t` check ->
    /// safely reject without disturbing active core on any error, or atomically apply & replay selections.
    pub async fn apply_disk_reload(&self, options: DiskReloadOptions) -> ReloadOutcome {
        let _op_guard = self.op_lock.lock().await;

        // 1. Read and validate `config.json` from disk.
        let new_cfg = match load_or_default(&self.paths) {
            Ok(cfg) => cfg,
            Err(err) => {
                return rejected_outcome(
                    ReloadLevel::L2HotReload,
                    format!("failed to read/validate config.json: {err}"),
                );
            }
        };
        if let Err(err) = validate_config(&new_cfg) {
            return rejected_outcome(
                ReloadLevel::L2HotReload,
                format!("config validation rejected reload: {err}"),
            );
        }

        // Mask `tun.enabled` in memory when the current process lacks TUN privilege, preserving
        // the user's persisted intent in `config.json` without ever compiling `tun.enable: true`.
        let mut effective_cfg = new_cfg;
        if !options.allow_tun && effective_cfg.tun.enabled {
            effective_cfg.tun.enabled = false;
        }

        // 2. Load nodes, multi-groups, domestic relays, and per-host affinities from override or SQLite.
        let (snapshot, host_affinities) = match options.snapshot_override.clone() {
            Some(s) => {
                let affinities = match options.host_affinities_override.clone() {
                    Some(affs) => affs,
                    None if self.paths.db_path.is_file() => {
                        match Storage::open(&self.paths.db_path)
                            .and_then(|db| db.list_host_relay_affinities())
                        {
                            Ok(affs) => affs,
                            Err(err) => {
                                return rejected_outcome(
                                    ReloadLevel::L2HotReload,
                                    format!(
                                        "failed to load host relay affinities from SQLite: {err}"
                                    ),
                                );
                            }
                        }
                    }
                    None => HashMap::new(),
                };
                (s, affinities)
            }
            None => match self.load_snapshot_and_affinities_from_storage() {
                Ok((s, db_affs)) => {
                    let affs = options.host_affinities_override.clone().unwrap_or(db_affs);
                    (s, affs)
                }
                Err(err) => {
                    return rejected_outcome(
                        ReloadLevel::L2HotReload,
                        format!("failed to load nodes/groups/relays from SQLite: {err}"),
                    );
                }
            },
        };
        let host_affinities_opt = (!host_affinities.is_empty()).then_some(&host_affinities);

        // 3. Determine reload tier against the last applied config and data snapshot.
        let current_snapshot_fp = compute_snapshot_fingerprint(
            &snapshot,
            &host_affinities,
            &options.extra_prepend_rules,
            &options.extra_fake_ip_filters,
            &options.extra_tun_route_exclude_cidrs,
            &options.group_filtered_members,
        );

        let (
            prev_cfg,
            prev_hash,
            prev_snapshot_fp,
            prev_ports,
            prev_effective_tun_mtu,
            prev_tun_route_exclude,
            prev_tun_inet4_address,
            prev_secret,
            prev_bin,
            prev_node_count,
            prev_rule_count,
            prev_selections,
        ) = {
            let guard = self.state.lock().await;
            (
                guard.last_applied_config.clone(),
                guard.last_compiled_hash.clone(),
                guard.last_snapshot_fingerprint.clone(),
                guard.last_allocated_ports.clone(),
                guard.last_effective_tun_mtu,
                guard.last_tun_route_exclude.clone(),
                guard.last_tun_inet4_address.clone(),
                guard.controller_secret.clone(),
                guard.last_binary_path.clone(),
                guard.last_node_count,
                guard.last_rule_count,
                guard.last_active_selections.clone(),
            )
        };

        let mut level = match &prev_cfg {
            Some(old) => classify_config_diff(old, &effective_cfg),
            None => ReloadLevel::L2HotReload,
        };

        let snapshot_unchanged = prev_snapshot_fp.as_deref() == Some(current_snapshot_fp.as_str());
        let requires_global_node_expansion = !effective_cfg.core_runtime.compile_all_nodes
            && snapshot.nodes.len() > 32
            && prev_cfg.as_ref().is_some_and(|old| {
                old.proxy_mode != effective_cfg.proxy_mode
                    && (old.proxy_mode == crate::models::ProxyMode::Global
                        || effective_cfg.proxy_mode == crate::models::ProxyMode::Global)
            });

        // Fast L1 path when only `proxy_mode` changed, snapshot is identical, not forced, and not
        // explicitly reconciling deferred relay `tun.route-exclude-address` under L3 permission.
        if !options.force
            && (options.defer_relay_route_exclude_l3 || !options.allow_l3_restart)
            && !requires_global_node_expansion
            && level == ReloadLevel::L1Rest
            && snapshot_unchanged
        {
            if let Some(ref old) = prev_cfg {
                if old.proxy_mode != effective_cfg.proxy_mode
                    && self.adapter.has_live_controller().await
                {
                    match self
                        .adapter
                        .patch_proxy_mode(effective_cfg.proxy_mode.clone())
                        .await
                    {
                        Ok(()) => {
                            let mut guard = self.state.lock().await;
                            guard.last_applied_config = Some(effective_cfg);
                            return ReloadOutcome {
                                applied: true,
                                level: ReloadLevel::L1Rest,
                                skipped_unchanged: false,
                                rejected: false,
                                config_hash: prev_hash,
                                replayed_groups: 0,
                                shifted_ports: Vec::new(),
                                warnings: Vec::new(),
                                error: None,
                                applied_at: Utc::now().to_rfc3339(),
                            };
                        }
                        Err(err) => {
                            return rejected_outcome(
                                ReloadLevel::L1Rest,
                                format!("L1 mode switch failed: {err}"),
                            );
                        }
                    }
                }
            }
        }

        if (options.force || !snapshot_unchanged || requires_global_node_expansion)
            && level == ReloadLevel::L1Rest
        {
            level = ReloadLevel::L2HotReload;
        }

        // Hard L3 gate: when a full core restart is required (e.g., listening ports, TUN toggle/stack,
        // binary path, or memory tier) and `allow_l3_restart` is disabled, reject immediately before
        // running port allocation, rewriting `runtime.yaml`, or falling through into L2 hot reload.
        if level == ReloadLevel::L3CoreRestart && !options.allow_l3_restart {
            return rejected_outcome(
                ReloadLevel::L3CoreRestart,
                "L3 core restart is required for these configuration changes (ports, TUN, binary, or memory tier), but allow_l3_restart is disabled; active core and runtime.yaml were left untouched".to_string(),
            );
        }

        // 4. Resolve controller secret and active ports for compilation.
        let secret = match effective_cfg
            .controller_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => explicit.to_string(),
            None => match prev_secret.as_deref() {
                Some(existing) if !existing.is_empty() => existing.to_string(),
                _ => {
                    let from_adapter = self.adapter.controller_secret().await;
                    if from_adapter.is_empty() {
                        generate_controller_secret()
                    } else {
                        from_adapter
                    }
                }
            },
        };

        let current_status = self.adapter.runtime_status().await;
        let mut allocated_ports = if level == ReloadLevel::L3CoreRestart {
            match allocate_l3_ports_respecting_running_core(&effective_cfg, &current_status) {
                Ok(p) => p,
                Err(err) => {
                    return rejected_outcome(
                        ReloadLevel::L3CoreRestart,
                        format!("port_guard rejected L3 port allocation: {err}"),
                    );
                }
            }
        } else {
            prev_ports.clone().unwrap_or_else(|| AllocatedPorts {
                bind_host: if effective_cfg.allow_lan {
                    effective_cfg.bind_address.clone()
                } else {
                    "127.0.0.1".to_string()
                },
                mixed_port: effective_cfg.mixed_port,
                controller_port: effective_cfg.controller_port,
                dns_port: effective_cfg.dns_listen_port,
                shifted: Vec::new(),
            })
        };

        // 5. Compile candidate Mihomo YAML (includes optional YAML Merge Patch override).
        let compile_input = CompileInput {
            config: &effective_cfg,
            nodes: &snapshot.nodes,
            groups: &snapshot.groups,
            relays: &snapshot.relays,
            controller_secret: &secret,
            allocated_ports: &allocated_ports,
            extra_prepend_rules: &options.extra_prepend_rules,
            extra_fake_ip_filters: &options.extra_fake_ip_filters,
            group_filtered_members: &options.group_filtered_members,
        };

        let mut compiled = match compile_mihomo_config_with_tun_excludes_and_affinities(
            &compile_input,
            Some(&self.paths.runtime_dir),
            &options.extra_tun_route_exclude_cidrs,
            host_affinities_opt,
        ) {
            Ok(c) => c,
            Err(err) => {
                return rejected_outcome(level, format!("YAML compilation failed: {err}"));
            }
        };
        if !options.allow_tun {
            if let Err(err) = enforce_tun_disabled_on_compiled(&mut compiled) {
                return rejected_outcome(
                    level,
                    format!("failed to enforce tun.enable=false under !allow_tun: {err}"),
                );
            }
        }

        // 6. Static anti-loop and syntax pre-flight gate: reject before touching active runtime.yaml.
        if !compiled.validation.ok {
            let fallback_hint = super::resolve_default_fallback_group_name(
                &effective_cfg,
                &snapshot.groups,
            );
            let summary = super::format_static_validation_summary_zh(
                &compiled.validation,
                Some(&fallback_hint),
            );
            return rejected_outcome(
                level,
                format!("代理配置静态预检未通过：{summary}"),
            );
        }

        // 6a. Fast no-op deduplication before TUN diff escalation: when not forced, not already
        //     classified as L3, and the compiled YAML SHA-256 matches the last applied digest
        //     verbatim, skip without disturbing the running core or mis-escalating a pure no-op.
        let mut compiled_tun_is_enabled = compiled_tun_enabled(&compiled.value);
        let mut compiled_route_exclude = compiled_tun_route_exclude(&compiled.value);
        let mut compiled_inet4_address = compiled_tun_inet4_address(&compiled.value);
        if !options.force
            && level != ReloadLevel::L3CoreRestart
            && prev_hash.as_deref() == Some(compiled.sha256.as_str())
        {
            let warnings: Vec<String> = compiled
                .validation
                .warnings()
                .iter()
                .map(|w| format!("[{}] {}", w.code, w.message))
                .collect();
            let mut guard = self.state.lock().await;
            guard.last_effective_tun_mtu =
                compiled_tun_is_enabled.then_some(compiled.stats.effective_tun_mtu);
            guard.last_tun_route_exclude = compiled_tun_is_enabled.then_some(compiled_route_exclude);
            guard.last_tun_inet4_address =
                compiled_tun_is_enabled.then_some(compiled_inet4_address);
            guard.last_applied_config = Some(effective_cfg);
            return ReloadOutcome {
                applied: false,
                level,
                skipped_unchanged: true,
                rejected: false,
                config_hash: Some(compiled.sha256),
                replayed_groups: 0,
                shifted_ports: Vec::new(),
                warnings,
                error: None,
                applied_at: Utc::now().to_rfc3339(),
            };
        }

        // 6b. Protect live TUN virtual NIC integrity across L2 hot reloads:
        //     - If the effective compiled `tun.enable` flag flips relative to the active core or
        //       on-disk `runtime.yaml` (e.g., an unprivileged caller accidentally passing
        //       `allow_tun = false` against a live TUN core), escalate to L3CoreRestart so
        //       `allow_l3_restart = false` strictly rejects instead of silently tearing down the
        //       virtual NIC via L2 `PUT /configs`.
        //     - When compiled TUN is enabled (including via `inline_override_yaml`) and either the
        //       compiled effective TUN MTU crosses (e.g. 1500 <-> 1400), `tun.route-exclude-address`
        //       changes, or `tun.inet4-address` changes, escalate to L3CoreRestart so Wintun /
        //       virtual NIC routes rebuild cleanly under `allow_l3_restart`.
        let live_runtime_yaml_path = self.runtime_yaml_path();
        let has_live_baseline = current_status.running || prev_cfg.is_some();
        let disk_tun_checked = if has_live_baseline {
            read_runtime_yaml_tun_enabled_checked(&live_runtime_yaml_path)
        } else {
            Ok(None)
        };
        let live_disk_tun_enabled = matches!(disk_tun_checked, Ok(Some(true)));
        let live_core_managed_tun_off = current_status.running
            && !current_status.tun_active_in_core
            && current_status.pid.is_some()
            && prev_cfg.as_ref().is_none_or(|c| !c.tun.enabled);
        let live_tun_was_enabled = if live_core_managed_tun_off {
            false
        } else if current_status.running && current_status.tun_active_in_core {
            true
        } else if prev_cfg.as_ref().is_some_and(|c| c.tun.enabled) {
            true
        } else {
            match disk_tun_checked {
                Ok(Some(v)) => v,
                Ok(None) => false,
                // Fail-closed: if `runtime.yaml` exists on disk but cannot be read/parsed while a
                // baseline exists, refuse to silently overwrite with `tun.enable: false` over L2.
                Err(()) => !compiled_tun_is_enabled,
            }
        };
        let effective_tun_enable_changed =
            has_live_baseline && (live_tun_was_enabled != compiled_tun_is_enabled);
        let live_prev_tun_mtu = prev_effective_tun_mtu.or_else(|| {
            if has_live_baseline {
                read_live_tun_mtu_from_path(&live_runtime_yaml_path).or_else(|| {
                    live_disk_tun_enabled.then_some(DEFAULT_LIVE_TUN_MTU)
                })
            } else {
                None
            }
        });
        let live_prev_tun_route_exclude = prev_tun_route_exclude.or_else(|| {
            if has_live_baseline {
                read_live_tun_route_exclude_from_path(&live_runtime_yaml_path)
            } else {
                None
            }
        });
        let live_prev_tun_inet4_address = prev_tun_inet4_address.or_else(|| {
            if has_live_baseline {
                read_live_tun_inet4_address_from_path(&live_runtime_yaml_path)
            } else {
                None
            }
        });
        let effective_tun_mtu_changed = compiled_tun_is_enabled
            && live_prev_tun_mtu
                .is_some_and(|prev_mtu| prev_mtu != compiled.stats.effective_tun_mtu);
        let mut effective_tun_route_exclude_changed = compiled_tun_is_enabled
            && live_prev_tun_route_exclude.as_ref().is_some_and(|prev_excl| {
                let prev_set: std::collections::BTreeSet<&str> =
                    prev_excl.iter().map(|s| s.trim()).collect();
                let next_set: std::collections::BTreeSet<&str> =
                    compiled_route_exclude.iter().map(|s| s.trim()).collect();
                prev_set != next_set
            });
        let effective_tun_inet4_address_changed = compiled_tun_is_enabled
            && live_prev_tun_inet4_address
                .as_ref()
                .is_some_and(|prev_addr| prev_addr != &compiled_inet4_address);
        let live_applied_meta = read_applied_tun_route_exclude_meta_matching_yaml(
            &self.paths.runtime_dir,
            &live_runtime_yaml_path,
        );
        let diff_prev_cfg = if options.prev_cfg_synthesized_from_runtime {
            None
        } else {
            prev_cfg.as_ref()
        };
        let mut tun_route_exclude_deferred = false;
        let mut extra_reload_warnings: Vec<String> = Vec::new();
        if effective_tun_route_exclude_changed
            && !effective_tun_enable_changed
            && !effective_tun_mtu_changed
            && !effective_tun_inet4_address_changed
            && level != ReloadLevel::L3CoreRestart
            && options.defer_relay_route_exclude_l3
            && let Some(prev_excl) = live_prev_tun_route_exclude.as_deref()
            && is_relay_only_tun_route_exclude_diff_with_meta(
                &effective_cfg,
                diff_prev_cfg,
                live_applied_meta.as_ref(),
                Some(&self.paths.runtime_dir),
                &options.extra_tun_route_exclude_cidrs,
                prev_excl,
                &compiled_route_exclude,
            )
        {
            let prev_set_for_warn: std::collections::BTreeSet<&str> =
                prev_excl.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
            let next_set_for_warn: std::collections::BTreeSet<&str> = compiled_route_exclude
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            let has_im_diff = prev_set_for_warn
                .symmetric_difference(&next_set_for_warn)
                .any(|entry| !is_public_relay_host_cidr(entry));
            if let Err(err) = preserve_live_tun_route_exclude_on_compiled(&mut compiled, prev_excl) {
                return rejected_outcome(
                    ReloadLevel::L2HotReload,
                    format!("failed to preserve live tun.route-exclude-address for L2 relay reload: {err}"),
                );
            }
            compiled_route_exclude = prev_excl.to_vec();
            effective_tun_route_exclude_changed = false;
            tun_route_exclude_deferred = true;
            let deferred_msg = if has_im_diff {
                "[preaccel_l2_route_exclude_deferred] 配置变更已零断流生效，中转、国内 IM 或默认隧道排除网段差异将在下次核心重启时自动对齐"
            } else {
                "[preaccel_l2_route_exclude_deferred] 国内中转变更已零断流生效，中转公网 IP 物理排除路由将在下次核心重启时自动补齐"
            };
            extra_reload_warnings.push(deferred_msg.to_string());
        }
        if (effective_tun_enable_changed
            || effective_tun_mtu_changed
            || effective_tun_route_exclude_changed
            || effective_tun_inet4_address_changed)
            && level != ReloadLevel::L3CoreRestart
        {
            if !options.allow_l3_restart {
                let detail = if effective_tun_enable_changed {
                    format!(
                        "effective TUN enable state changed ({} -> {})",
                        live_tun_was_enabled, compiled_tun_is_enabled
                    )
                } else if effective_tun_mtu_changed {
                    format!(
                        "effective TUN MTU changed ({} -> {})",
                        live_prev_tun_mtu.unwrap_or(DEFAULT_LIVE_TUN_MTU),
                        compiled.stats.effective_tun_mtu
                    )
                } else if effective_tun_inet4_address_changed {
                    "effective TUN inet4-address changed".to_string()
                } else {
                    "effective TUN route-exclude-address changed".to_string()
                };
                return rejected_outcome(
                    ReloadLevel::L3CoreRestart,
                    format!(
                        "L3 core restart is required because {detail}, but allow_l3_restart is disabled; active core and runtime.yaml were left untouched"
                    ),
                );
            }
            level = ReloadLevel::L3CoreRestart;
            let next_ports = match allocate_l3_ports_respecting_running_core(
                &effective_cfg,
                &current_status,
            ) {
                Ok(p) => p,
                Err(err) => {
                    return rejected_outcome(
                        ReloadLevel::L3CoreRestart,
                        format!(
                            "port_guard rejected L3 port allocation for effective TUN change: {err}"
                        ),
                    );
                }
            };
            let ports_changed = next_ports.bind_host != allocated_ports.bind_host
                || next_ports.mixed_port != allocated_ports.mixed_port
                || next_ports.controller_port != allocated_ports.controller_port
                || next_ports.dns_port != allocated_ports.dns_port;
            allocated_ports = next_ports;
            if ports_changed {
                let recompile_input = CompileInput {
                    config: &effective_cfg,
                    nodes: &snapshot.nodes,
                    groups: &snapshot.groups,
                    relays: &snapshot.relays,
                    controller_secret: &secret,
                    allocated_ports: &allocated_ports,
                    extra_prepend_rules: &options.extra_prepend_rules,
                    extra_fake_ip_filters: &options.extra_fake_ip_filters,
                    group_filtered_members: &options.group_filtered_members,
                };
                compiled = match compile_mihomo_config_with_tun_excludes_and_affinities(
                    &recompile_input,
                    Some(&self.paths.runtime_dir),
                    &options.extra_tun_route_exclude_cidrs,
                    host_affinities_opt,
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        return rejected_outcome(
                            ReloadLevel::L3CoreRestart,
                            format!(
                                "YAML recompilation failed after L3 TUN port allocation: {err}"
                            ),
                        );
                    }
                };
                if !options.allow_tun {
                    if let Err(err) = enforce_tun_disabled_on_compiled(&mut compiled) {
                        return rejected_outcome(
                            ReloadLevel::L3CoreRestart,
                            format!(
                                "failed to enforce tun.enable=false after L3 TUN recompilation: {err}"
                            ),
                        );
                    }
                }
                if !compiled.validation.ok {
                    let fallback_hint = super::resolve_default_fallback_group_name(
                        &effective_cfg,
                        &snapshot.groups,
                    );
                    let summary = super::format_static_validation_summary_zh(
                        &compiled.validation,
                        Some(&fallback_hint),
                    );
                    return rejected_outcome(
                        ReloadLevel::L3CoreRestart,
                        format!("代理配置静态预检未通过（L3 TUN 重载）：{summary}"),
                    );
                }
                compiled_tun_is_enabled = compiled_tun_enabled(&compiled.value);
                compiled_route_exclude = compiled_tun_route_exclude(&compiled.value);
                compiled_inet4_address = compiled_tun_inet4_address(&compiled.value);
            }
        }

        let mut warnings: Vec<String> = compiled
            .validation
            .warnings()
            .iter()
            .map(|w| format!("[{}] {}", w.code, w.message))
            .collect();
        warnings.extend(extra_reload_warnings);

        // 7. SHA-256 content deduplication unless forced or L3 restart is required.
        if !options.force
            && level != ReloadLevel::L3CoreRestart
            && prev_hash.as_deref() == Some(compiled.sha256.as_str())
        {
            let mut guard = self.state.lock().await;
            guard.last_effective_tun_mtu = compiled_tun_is_enabled
                .then_some(compiled.stats.effective_tun_mtu);
            guard.last_tun_route_exclude = compiled_tun_is_enabled
                .then_some(compiled_route_exclude);
            guard.last_tun_inet4_address = compiled_tun_is_enabled
                .then_some(compiled_inet4_address);
            guard.last_applied_config = Some(effective_cfg);
            return ReloadOutcome {
                applied: false,
                level,
                skipped_unchanged: true,
                rejected: false,
                config_hash: Some(compiled.sha256),
                replayed_groups: 0,
                shifted_ports: Vec::new(),
                warnings,
                error: None,
                applied_at: Utc::now().to_rfc3339(),
            };
        }

        // 8. Write staged candidate YAML and run optional `mihomo -t` binary verification.
        let candidate_path = self.paths.runtime_dir.join("runtime-candidate.yaml");
        if let Err(err) = AppPaths::atomic_write(&candidate_path, compiled.yaml.as_bytes()) {
            return rejected_outcome(
                level,
                format!("failed to stage candidate YAML before verification: {err}"),
            );
        }

        let extra_candidates = self.extra_binary_candidates_snapshot();
        let resolved_binary =
            resolve_mihomo_binary(&effective_cfg, &self.paths, &extra_candidates, false)
                .ok()
                .and_then(|r| r.path);

        if options.verify_with_binary {
            if let Some(ref bin_path) = resolved_binary {
                if let Err(err) = verify_config_with_binary(
                    bin_path,
                    &self.paths.runtime_dir,
                    &candidate_path,
                    options.binary_verify_timeout,
                )
                .await
                {
                    let _ = std::fs::remove_file(&candidate_path);
                    return rejected_outcome(level, err.to_string());
                }
            }
        }

        // Pre-validate binary availability before replacing active runtime.yaml on L3 restart.
        if level == ReloadLevel::L3CoreRestart
            && options.allow_l3_restart
            && resolved_binary.is_none()
        {
            let _ = std::fs::remove_file(&candidate_path);
            return rejected_outcome(
                ReloadLevel::L3CoreRestart,
                "L3 restart required, but no Mihomo binary could be resolved".to_string(),
            );
        }

        // 9. Snapshot previous runtime.yaml for rollback, then atomically promote candidate YAML.
        let runtime_yaml = self.runtime_yaml_path();
        let previous_runtime_yaml = std::fs::read(&runtime_yaml).ok();
        if let Err(err) = AppPaths::atomic_write(&runtime_yaml, compiled.yaml.as_bytes()) {
            let _ = std::fs::remove_file(&candidate_path);
            return rejected_outcome(
                level,
                format!("failed to atomically write active runtime.yaml: {err}"),
            );
        }
        let _ = std::fs::remove_file(&candidate_path);

        // 10. Apply via L3 core restart or L2 hot reload with active group selection replay.
        let mut applied_binary_path: Option<PathBuf> = None;
        let replayed_groups = if level == ReloadLevel::L3CoreRestart && options.allow_l3_restart {
            let bin_path = resolved_binary.expect("validated binary path above");
            // Capture previous running core snapshot BEFORE stopping/overwriting state.
            let prev_status = self.adapter.runtime_status().await;
            let prev_adapter_selections = self.adapter.active_selections_snapshot().await;
            let prev_adapter_secret = self.adapter.controller_secret().await;
            let had_previous_core = prev_status.running
                || prev_status.pid.is_some()
                || prev_status.binary_path.is_some()
                || prev_bin.is_some();

            let rollback_request = if had_previous_core && previous_runtime_yaml.is_some() {
                prev_cfg.as_ref().and_then(|old_cfg| {
                    let old_bin = prev_status
                        .binary_path
                        .clone()
                        .or_else(|| prev_bin.clone())
                        .or_else(|| {
                            resolve_mihomo_binary(old_cfg, &self.paths, &extra_candidates, false)
                                .ok()
                                .and_then(|r| r.path)
                        })
                        .filter(|p| p.is_file())?;
                    let old_ports = prev_ports.clone().unwrap_or_else(|| AllocatedPorts {
                        bind_host: prev_status.bind_host.clone(),
                        mixed_port: prev_status.mixed_port,
                        controller_port: prev_status.controller_port,
                        dns_port: prev_status.dns_listen_port,
                        shifted: prev_status.shifted_ports.clone(),
                    });
                    let old_controller_host = if old_cfg.allow_lan {
                        old_cfg.controller_host.clone()
                    } else {
                        "127.0.0.1".to_string()
                    };
                    let old_secret = prev_secret
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(prev_adapter_secret);
                    let old_selections = if !prev_adapter_selections.is_empty() {
                        prev_adapter_selections
                    } else {
                        prev_selections.clone()
                    };
                    let old_node_count = if prev_status.node_count > 0 {
                        prev_status.node_count
                    } else {
                        prev_node_count
                    };
                    let old_rule_count = if prev_status.rule_count > 0 {
                        prev_status.rule_count
                    } else {
                        prev_rule_count
                    };
                    Some(CoreStartRequest {
                        binary_path: old_bin,
                        working_dir: self.paths.runtime_dir.clone(),
                        config_path: runtime_yaml.clone(),
                        config: old_cfg.clone(),
                        allocated_ports: old_ports,
                        controller_host: old_controller_host,
                        controller_secret: old_secret,
                        node_count: old_node_count,
                        rule_count: old_rule_count,
                        active_selections: old_selections,
                        detach_on_drop: options.detach_on_drop,
                    })
                })
            } else {
                None
            };

            let prev_yaml_tun_enabled = previous_runtime_yaml
                .as_deref()
                .and_then(parse_yaml_tun_enabled_bytes)
                .unwrap_or(false);
            let prev_tun_enabled =
                prev_cfg.as_ref().is_some_and(|c| c.tun.enabled) || prev_yaml_tun_enabled;

            let proxy_host = if effective_cfg.allow_lan {
                effective_cfg.bind_address.as_str()
            } else {
                "127.0.0.1"
            };
            let controller_host = if effective_cfg.allow_lan {
                effective_cfg.controller_host.clone()
            } else {
                "127.0.0.1".to_string()
            };
            let dns_host = if effective_cfg.allow_lan {
                effective_cfg.dns_listen_host.as_str()
            } else {
                "127.0.0.1"
            };

            // Before restarting the core: gracefully tear down TUN if active, then explicitly stop
            // the running core (including an externally attached helper-service core under headless
            // CLI L3 mode) and allow any retained ports to finish releasing before spawning.
            let external_service_meta = if !self.adapter.has_managed_service_process() {
                read_live_runtime_controller_meta(&self.paths).filter(|m| m.managed_by_service)
            } else {
                None
            };
            let bound_external_service = (prev_status.managed_by_service
                || self.adapter.is_managed_by_service())
                && !self.adapter.has_managed_service_process();

            if prev_status.running || external_service_meta.is_some() {
                if bound_external_service || external_service_meta.is_some() {
                    let expected_pid = prev_status
                        .pid
                        .or_else(|| external_service_meta.as_ref().and_then(|m| m.pid));
                    let _ = rpc_stop_core(&StopCoreRpcParams {
                        expected_pid,
                        expected_working_dir: Some(self.paths.runtime_dir.clone()),
                        disable_tun_first: true,
                    })
                    .await;
                    remove_runtime_controller_meta(&self.paths.runtime_dir);
                    wait_for_reused_ports_release(
                        proxy_host,
                        &controller_host,
                        dns_host,
                        &allocated_ports,
                        &prev_status,
                    )
                    .await;
                } else {
                    if prev_tun_enabled && !self.adapter.has_managed_service_process() {
                        let _ = self.adapter.disable_tun_gracefully().await;
                    }
                    let _ = self.adapter.stop_process().await;
                    if prev_status.pid.is_some() {
                        wait_for_reused_ports_release(
                            proxy_host,
                            &controller_host,
                            dns_host,
                            &allocated_ports,
                            &prev_status,
                        )
                        .await;
                    }
                }
            }

            let req = CoreStartRequest {
                binary_path: bin_path.clone(),
                working_dir: self.paths.runtime_dir.clone(),
                config_path: runtime_yaml.clone(),
                config: effective_cfg.clone(),
                allocated_ports: allocated_ports.clone(),
                controller_host,
                controller_secret: secret.clone(),
                node_count: compiled.stats.total_proxies,
                rule_count: compiled.stats.total_rules,
                active_selections: compiled.active_selections.clone(),
                detach_on_drop: options.detach_on_drop,
            };
            if let Err(err) = self.adapter.start_with_request(req).await {
                let rollback_note = match previous_runtime_yaml {
                    Some(prev_bytes) => match AppPaths::atomic_write(&runtime_yaml, &prev_bytes) {
                        Ok(()) => {
                            if let Some(rb_req) = rollback_request {
                                match self.adapter.start_with_request(rb_req).await {
                                    Ok(_) => "previous runtime.yaml restored and previous core restarted".to_string(),
                                    Err(rb_err) => format!(
                                        "previous runtime.yaml restored, but restarting previous core failed: {rb_err}"
                                    ),
                                }
                            } else {
                                "previous runtime.yaml restored; no previous core instance to restart".to_string()
                            }
                        }
                        Err(io_err) => format!(
                            "failed to restore previous runtime.yaml ({io_err}); previous core not restarted"
                        ),
                    },
                    None => "no previous runtime.yaml snapshot available for rollback".to_string(),
                };
                return rejected_outcome(
                    ReloadLevel::L3CoreRestart,
                    format!("L3 core restart failed: {err} ({rollback_note})"),
                );
            }
            applied_binary_path = Some(bin_path);
            compiled.active_selections.len()
        } else if self.adapter.has_live_controller().await {
            match self
                .adapter
                .reload_config_with_secret(&runtime_yaml, &compiled.active_selections, Some(&secret))
                .await
            {
                Ok(count) => count,
                Err(err) => {
                    if let Some(prev_bytes) = previous_runtime_yaml {
                        let _ = AppPaths::atomic_write(&runtime_yaml, &prev_bytes);
                    }
                    return rejected_outcome(
                        ReloadLevel::L2HotReload,
                        format!("L2 hot reload failed (active core untouched): {err}"),
                    );
                }
            }
        } else {
            0
        };

        // Persist authoritative TUN `route-exclude-address` baseline metadata tied to the new
        // `runtime.yaml` SHA-256 so subsequent L2 reloads and stateless CLI invocations can
        // distinguish live IM `/24` entries from user-configured excludes without heuristics.
        if compiled_tun_is_enabled {
            let next_meta = if tun_route_exclude_deferred {
                if let Some(mut preserved) = live_applied_meta {
                    preserved.runtime_yaml_sha256 = compiled.sha256.clone();
                    preserved
                } else {
                    let adopted_im = adopt_live_im_bypass_cidrs_with_meta(
                        &self.paths.runtime_dir,
                        &runtime_yaml,
                        &effective_cfg,
                        &options.extra_tun_route_exclude_cidrs,
                        Some(&compiled_route_exclude),
                    );
                    build_applied_tun_route_exclude_meta(
                        &compiled.sha256,
                        &effective_cfg,
                        &adopted_im,
                    )
                }
            } else {
                build_applied_tun_route_exclude_meta(
                    &compiled.sha256,
                    &effective_cfg,
                    &options.extra_tun_route_exclude_cidrs,
                )
            };
            let _ = write_applied_tun_route_exclude_meta(&self.paths.runtime_dir, &next_meta);
        } else {
            remove_applied_tun_route_exclude_meta(&self.paths.runtime_dir);
        }

        let shifted = std::mem::take(&mut allocated_ports.shifted);
        {
            let mut guard = self.state.lock().await;
            guard.last_effective_tun_mtu = compiled_tun_is_enabled
                .then_some(compiled.stats.effective_tun_mtu);
            guard.last_tun_route_exclude = compiled_tun_is_enabled
                .then_some(compiled_route_exclude);
            guard.last_tun_inet4_address = compiled_tun_is_enabled
                .then_some(compiled_inet4_address);
            guard.last_applied_config = Some(effective_cfg);
            guard.last_compiled_hash = Some(compiled.sha256.clone());
            guard.last_snapshot_fingerprint = Some(current_snapshot_fp);
            guard.last_allocated_ports = Some(allocated_ports);
            guard.controller_secret = Some(secret);
            if applied_binary_path.is_some() {
                guard.last_binary_path = applied_binary_path;
            }
            guard.last_node_count = compiled.stats.total_proxies;
            guard.last_rule_count = compiled.stats.total_rules;
            guard.last_active_selections = compiled.active_selections.clone();
        }

        ReloadOutcome {
            applied: true,
            level,
            skipped_unchanged: false,
            rejected: false,
            config_hash: Some(compiled.sha256),
            replayed_groups,
            shifted_ports: shifted,
            warnings,
            error: None,
            applied_at: Utc::now().to_rfc3339(),
        }
    }

    /// Enforce the product guarantee that toggling the main proxy switch off -> on
    /// unconditionally re-reads `config.json` + SQLite from disk and applies the latest state.
    pub async fn force_reload_on_proxy_toggle(
        &self,
        enable_proxy: bool,
        mut options: DiskReloadOptions,
    ) -> ReloadOutcome {
        if !enable_proxy {
            return ReloadOutcome {
                applied: false,
                level: ReloadLevel::L1Rest,
                skipped_unchanged: true,
                rejected: false,
                config_hash: None,
                replayed_groups: 0,
                shifted_ports: Vec::new(),
                warnings: Vec::new(),
                error: None,
                applied_at: Utc::now().to_rfc3339(),
            };
        }

        options.force = true;
        self.apply_disk_reload(options).await
    }

    /// Start a `notify`-backed filesystem watcher monitoring `config.json`, `paths.config_dir`
    /// (override files), and any extra caller-specified paths with 300ms debounce and SHA-256 dedup.
    pub fn start_config_watcher(
        &self,
        extra_watch_paths: Vec<PathBuf>,
        options: DiskReloadOptions,
    ) -> CatResult<ConfigWatcherHandle> {
        let (fs_tx, mut fs_rx) = mpsc::unbounded_channel::<()>();
        let (outcome_tx, _) = broadcast::channel::<ReloadOutcome>(32);

        let config_file_name = self
            .paths
            .config_path
            .file_name()
            .map(|n| n.to_os_string());
        let config_dir = self.paths.config_dir.clone();

        let mut watched_dirs: HashSet<PathBuf> = HashSet::new();
        let mut watched_extra_files: HashSet<PathBuf> = HashSet::new();

        if let Some(parent) = self.paths.config_path.parent() {
            watched_dirs.insert(parent.to_path_buf());
        }
        watched_dirs.insert(config_dir.clone());

        for extra in &extra_watch_paths {
            if extra.is_dir() {
                watched_dirs.insert(extra.clone());
            } else {
                watched_extra_files.insert(extra.clone());
                if let Some(parent) = extra.parent() {
                    if !parent.as_os_str().is_empty() {
                        watched_dirs.insert(parent.to_path_buf());
                    }
                }
            }
        }

        let config_dir_filter = config_dir.clone();
        let extra_files_filter = watched_extra_files.clone();
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            let Ok(event) = res else {
                return;
            };
            if matches!(event.kind, EventKind::Access(_)) {
                return;
            }
            let relevant = event.paths.iter().any(|p| {
                let is_config_json = config_file_name
                    .as_ref()
                    .is_some_and(|name| p.file_name() == Some(name.as_os_str()));
                let in_override_dir = p.starts_with(&config_dir_filter);
                let in_extra = extra_files_filter.iter().any(|f| p == f);
                is_config_json || in_override_dir || in_extra
            });
            if relevant {
                let _ = fs_tx.send(());
            }
        })
        .map_err(|e| CatError::Core(format!("failed to initialize notify watcher: {e}")))?;

        for dir in &watched_dirs {
            if dir.exists() {
                let mode = if dir == &self.paths.config_dir {
                    RecursiveMode::Recursive
                } else {
                    RecursiveMode::NonRecursive
                };
                watcher.watch(dir, mode).map_err(|e| {
                    CatError::Core(format!("failed to watch `{}`: {e}", dir.display()))
                })?;
            }
        }

        let cancel = StreamCancelToken::new();
        let cancel_clone = cancel.clone();
        let coordinator = self.clone();
        let outcome_tx_clone = outcome_tx.clone();
        let tracked_extra_paths = extra_watch_paths;

        let task = tokio::spawn(async move {
            let mut debouncer = HotReloadDebouncer::new(DEFAULT_DEBOUNCE_WINDOW);
            // Seed initial fingerprint so an immediate no-op touch does not trigger redundant reload.
            if let Ok(initial) =
                compute_watched_disk_fingerprint(&coordinator.paths, &tracked_extra_paths)
            {
                debouncer.force_commit_hash(initial);
            }

            loop {
                if let Some(wait_dur) = debouncer.time_until_ready(Instant::now()) {
                    tokio::select! {
                        _ = cancel_clone.cancelled() => break,
                        maybe_evt = fs_rx.recv() => {
                            match maybe_evt {
                                Some(()) => debouncer.record_event(Instant::now()),
                                None => break,
                            }
                        }
                        _ = tokio::time::sleep(wait_dur) => {
                            let bytes = read_watched_disk_bytes(&coordinator.paths, &tracked_extra_paths);
                            match debouncer.evaluate_and_consume(Instant::now(), &bytes) {
                                DebounceDecision::TriggerReload { .. } => {
                                    let outcome = coordinator.apply_disk_reload(options.clone()).await;
                                    let _ = outcome_tx_clone.send(outcome);
                                }
                                DebounceDecision::SkipDuplicate { .. }
                                | DebounceDecision::Wait(_)
                                | DebounceDecision::NoPendingEvent => {}
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        _ = cancel_clone.cancelled() => break,
                        maybe_evt = fs_rx.recv() => {
                            match maybe_evt {
                                Some(()) => debouncer.record_event(Instant::now()),
                                None => break,
                            }
                        }
                    }
                }
            }
        });

        Ok(ConfigWatcherHandle {
            _watcher: watcher,
            cancel,
            task,
            outcome_tx,
        })
    }

    fn load_snapshot_and_affinities_from_storage(
        &self,
    ) -> CatResult<(DiskReloadSnapshot, HashMap<String, HostRelayAffinity>)> {
        if !self.paths.db_path.is_file() {
            return Ok((DiskReloadSnapshot::default(), HashMap::new()));
        }
        let storage = Storage::open(&self.paths.db_path)?;
        let nodes = storage.list_nodes()?;
        let groups = storage.list_multi_groups()?;
        let relays = storage.list_preaccel_relays(false)?;
        let host_affinities = storage.list_host_relay_affinities()?;
        Ok((
            DiskReloadSnapshot {
                nodes,
                groups,
                relays,
            },
            host_affinities,
        ))
    }
}

/// Active filesystem watcher handle; stops cleanly when `stop()` is called or on `Drop`.
pub struct ConfigWatcherHandle {
    _watcher: RecommendedWatcher,
    cancel: StreamCancelToken,
    task: JoinHandle<()>,
    outcome_tx: broadcast::Sender<ReloadOutcome>,
}

impl ConfigWatcherHandle {
    pub fn subscribe(&self) -> broadcast::Receiver<ReloadOutcome> {
        self.outcome_tx.subscribe()
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

impl Drop for ConfigWatcherHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

const L3_PORT_MAX_SHIFT_PROBES: u16 = 512;
const L3_PORT_WRAP_MIN: u16 = 10240;

fn normalize_l3_bind_host(host: &str) -> &str {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed == "*" {
        "0.0.0.0"
    } else {
        trimmed
    }
}

fn next_l3_probe_port(current: u16) -> u16 {
    if current == u16::MAX {
        L3_PORT_WRAP_MIN
    } else {
        current + 1
    }
}

/// Allocate L3 restart ports while preserving any port currently bound by our own running core,
/// preventing `port_guard` false conflicts or upward port drift when restarting Mihomo.
fn allocate_l3_ports_respecting_running_core(
    new_cfg: &AppConfig,
    prev_status: &CoreRuntimeStatus,
) -> CatResult<AllocatedPorts> {
    let proxy_host = if new_cfg.allow_lan {
        new_cfg.bind_address.as_str()
    } else {
        "127.0.0.1"
    };
    let controller_host = if new_cfg.allow_lan {
        new_cfg.controller_host.as_str()
    } else {
        "127.0.0.1"
    };
    let dns_host = if new_cfg.allow_lan {
        new_cfg.dns_listen_host.as_str()
    } else {
        "127.0.0.1"
    };

    if !prev_status.running {
        return allocate_safe_ports_for_hosts(
            proxy_host,
            controller_host,
            dns_host,
            new_cfg.mixed_port,
            new_cfg.controller_port,
            new_cfg.dns_listen_port,
            new_cfg.port_guard_auto_shift,
        );
    }

    let mut owned_by_prev_core: HashSet<u16> = HashSet::with_capacity(3);
    if prev_status.mixed_port > 0 {
        owned_by_prev_core.insert(prev_status.mixed_port);
    }
    if prev_status.controller_port > 0 {
        owned_by_prev_core.insert(prev_status.controller_port);
    }
    if prev_status.dns_listen_port > 0 {
        owned_by_prev_core.insert(prev_status.dns_listen_port);
    }

    let mut reserved = HashSet::with_capacity(3);
    let mut shifted = Vec::new();

    let mixed_port = allocate_single_l3_role(
        "mixed",
        proxy_host,
        new_cfg.mixed_port,
        new_cfg.port_guard_auto_shift,
        &owned_by_prev_core,
        &mut reserved,
        &mut shifted,
    )?;
    let controller_port = allocate_single_l3_role(
        "controller",
        controller_host,
        new_cfg.controller_port,
        new_cfg.port_guard_auto_shift,
        &owned_by_prev_core,
        &mut reserved,
        &mut shifted,
    )?;
    let dns_port = allocate_single_l3_role(
        "dns",
        dns_host,
        new_cfg.dns_listen_port,
        new_cfg.port_guard_auto_shift,
        &owned_by_prev_core,
        &mut reserved,
        &mut shifted,
    )?;

    Ok(AllocatedPorts {
        bind_host: normalize_l3_bind_host(proxy_host).to_string(),
        mixed_port,
        controller_port,
        dns_port,
        shifted,
    })
}

fn allocate_single_l3_role(
    role: &str,
    host: &str,
    desired: u16,
    auto_shift: bool,
    owned_by_prev_core: &HashSet<u16>,
    reserved: &mut HashSet<u16>,
    shifted: &mut Vec<PortShiftNotice>,
) -> CatResult<u16> {
    if desired == 0 {
        return Err(CatError::Core(format!(
            "port_guard: desired {role} port cannot be 0"
        )));
    }

    if !reserved.contains(&desired)
        && (owned_by_prev_core.contains(&desired) || is_port_available_tcp_udp(host, desired))
    {
        reserved.insert(desired);
        return Ok(desired);
    }

    let reason = if reserved.contains(&desired) {
        format!("port {desired} collides with another CatCloud listener role")
    } else {
        format!("port {desired} on `{host}` is already occupied on TCP or UDP")
    };

    if !auto_shift {
        return Err(CatError::Core(format!(
            "port_guard: cannot bind {role} listener ({reason}); auto_shift is disabled"
        )));
    }

    let mut candidate = next_l3_probe_port(desired);
    for _ in 0..L3_PORT_MAX_SHIFT_PROBES {
        if !reserved.contains(&candidate)
            && (owned_by_prev_core.contains(&candidate)
                || is_port_available_tcp_udp(host, candidate))
        {
            reserved.insert(candidate);
            shifted.push(PortShiftNotice {
                role: role.to_string(),
                desired_port: desired,
                actual_port: candidate,
                reason,
            });
            return Ok(candidate);
        }
        candidate = next_l3_probe_port(candidate);
    }

    Err(CatError::Core(format!(
        "port_guard: exhausted {L3_PORT_MAX_SHIFT_PROBES} upward probes for {role} port starting from {desired} on `{host}`"
    )))
}

async fn wait_for_reused_ports_release(
    proxy_host: &str,
    controller_host: &str,
    dns_host: &str,
    ports: &AllocatedPorts,
    prev_status: &CoreRuntimeStatus,
) {
    let prev_ports = [
        prev_status.mixed_port,
        prev_status.controller_port,
        prev_status.dns_listen_port,
    ];
    let mut watched: Vec<(&str, u16)> = Vec::new();
    if prev_ports.contains(&ports.mixed_port) {
        watched.push((proxy_host, ports.mixed_port));
    }
    if prev_ports.contains(&ports.controller_port) {
        watched.push((controller_host, ports.controller_port));
    }
    if prev_ports.contains(&ports.dns_port) {
        watched.push((dns_host, ports.dns_port));
    }
    if watched.is_empty() {
        return;
    }

    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        if watched
            .iter()
            .all(|(host, port)| is_port_available_tcp_udp(host, *port))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn rejected_outcome(level: ReloadLevel, error: String) -> ReloadOutcome {
    ReloadOutcome {
        applied: false,
        level,
        skipped_unchanged: false,
        rejected: true,
        config_hash: None,
        replayed_groups: 0,
        shifted_ports: Vec::new(),
        warnings: Vec::new(),
        error: Some(error),
        applied_at: Utc::now().to_rfc3339(),
    }
}

fn read_watched_disk_bytes(paths: &AppPaths, extra_paths: &[PathBuf]) -> Vec<u8> {
    let mut combined = Vec::new();
    append_file_bytes(&mut combined, &paths.config_path);

    if let Ok(entries) = std::fs::read_dir(&paths.config_dir) {
        let mut override_files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        override_files.sort();
        for file in override_files {
            append_file_bytes(&mut combined, &file);
        }
    }

    for extra in extra_paths {
        if extra.is_file() {
            append_file_bytes(&mut combined, extra);
        }
    }
    combined
}

fn compute_watched_disk_fingerprint(paths: &AppPaths, extra_paths: &[PathBuf]) -> CatResult<String> {
    let bytes = read_watched_disk_bytes(paths, extra_paths);
    Ok(HotReloadDebouncer::compute_fingerprint(&[&bytes]))
}

fn compute_snapshot_fingerprint(
    snapshot: &DiskReloadSnapshot,
    host_affinities: &HashMap<String, HostRelayAffinity>,
    extra_prepend_rules: &[String],
    extra_fake_ip_filters: &[String],
    extra_tun_route_exclude_cidrs: &[String],
    group_filtered_members: &HashMap<String, Vec<String>>,
) -> String {
    let mut hasher = Sha256::new();
    if let Ok(bytes) = serde_json::to_vec(&snapshot.nodes) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(&snapshot.groups) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(&snapshot.relays) {
        hasher.update(bytes);
    }
    let mut aff_keys: Vec<&String> = host_affinities.keys().collect();
    aff_keys.sort();
    for key in aff_keys {
        hasher.update(key.as_bytes());
        hasher.update([0u8]);
        if let Some(aff) = host_affinities.get(key) {
            for rid in &aff.relay_ids {
                hasher.update(rid.as_bytes());
                hasher.update([1u8]);
            }
            hasher.update([2u8]);
            for th in &aff.tested_relay_hosts {
                hasher.update(th.as_bytes());
                hasher.update([3u8]);
            }
            hasher.update([4u8]);
        }
    }
    if let Ok(bytes) = serde_json::to_vec(extra_prepend_rules) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(extra_fake_ip_filters) {
        hasher.update(bytes);
    }
    if let Ok(bytes) = serde_json::to_vec(extra_tun_route_exclude_cidrs) {
        hasher.update(bytes);
    }
    let mut keys: Vec<&String> = group_filtered_members.keys().collect();
    keys.sort();
    for key in keys {
        hasher.update(key.as_bytes());
        if let Some(members) = group_filtered_members.get(key) {
            for m in members {
                hasher.update(m.as_bytes());
                hasher.update([0u8]);
            }
        }
    }
    hex::encode(hasher.finalize())
}

fn append_file_bytes(dst: &mut Vec<u8>, path: &Path) {
    let label = path.to_string_lossy();
    dst.extend_from_slice(label.as_bytes());
    dst.push(0);
    if let Ok(data) = std::fs::read(path) {
        dst.extend_from_slice(&(data.len() as u64).to_le_bytes());
        dst.extend_from_slice(&data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::save;
    use crate::models::{MemoryLimitTier, OverrideMode, ProxyMode, RouteTargetMode, TunStackMode};
    use crate::process_guard::JobGuard;
    use uuid::Uuid;

    fn temp_paths(tag: &str) -> AppPaths {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-hotreload-test-{tag}-{}",
            Uuid::new_v4()
        ));
        AppPaths::from_data_dir(dir, true).expect("create temp paths")
    }

    #[test]
    fn debouncer_enforces_300ms_window_and_sha256_deduplication() {
        let mut debouncer = HotReloadDebouncer::new(DEFAULT_DEBOUNCE_WINDOW);
        let t0 = Instant::now();

        assert_eq!(
            debouncer.evaluate_and_consume(t0, b"v1"),
            DebounceDecision::NoPendingEvent
        );

        debouncer.record_event(t0);
        // 150ms later: still waiting
        let t1 = t0 + Duration::from_millis(150);
        assert!(matches!(
            debouncer.evaluate_and_consume(t1, b"v1"),
            DebounceDecision::Wait(_)
        ));

        // Burst event at t1 resets debounce window
        debouncer.record_event(t1);
        let t2 = t0 + Duration::from_millis(320); // only 170ms since t1
        assert!(matches!(
            debouncer.evaluate_and_consume(t2, b"v1"),
            DebounceDecision::Wait(_)
        ));

        // 300ms after t1 -> triggers first reload
        let t3 = t1 + Duration::from_millis(300);
        let decision = debouncer.evaluate_and_consume(t3, b"v1");
        assert!(matches!(decision, DebounceDecision::TriggerReload { .. }));

        // Another event with identical content -> skipped via SHA-256 dedup
        let t4 = t3 + Duration::from_millis(10);
        debouncer.record_event(t4);
        let t5 = t4 + Duration::from_millis(300);
        assert!(matches!(
            debouncer.evaluate_and_consume(t5, b"v1"),
            DebounceDecision::SkipDuplicate { .. }
        ));

        // Modified content triggers a fresh reload
        let t6 = t5 + Duration::from_millis(10);
        debouncer.record_event(t6);
        let t7 = t6 + Duration::from_millis(300);
        assert!(matches!(
            debouncer.evaluate_and_consume(t7, b"v2"),
            DebounceDecision::TriggerReload { .. }
        ));
    }

    #[test]
    fn classify_config_diff_distinguishes_l1_l2_and_l3_accurately() {
        let base = AppConfig::default();

        // L1: proxy mode or UI personalization only
        let mut l1 = base.clone();
        l1.proxy_mode = ProxyMode::Global;
        l1.personalization.animations_enabled = false;
        assert_eq!(classify_config_diff(&base, &l1), ReloadLevel::L1Rest);

        // L2: DNS / rules / preaccel / core IPv6
        let mut l2_dns = base.clone();
        l2_dns.dns.prefer_h3 = true;
        assert_eq!(classify_config_diff(&base, &l2_dns), ReloadLevel::L2HotReload);

        let mut l2_direct_ns = base.clone();
        l2_direct_ns.dns.direct_nameserver = vec!["114.114.114.114".to_string()];
        assert_eq!(
            classify_config_diff(&base, &l2_direct_ns),
            ReloadLevel::L2HotReload
        );

        let mut l2_rules = base.clone();
        l2_rules
            .rules_override
            .global_prepend_rules
            .push("DOMAIN,example.com,DIRECT".to_string());
        assert_eq!(
            classify_config_diff(&base, &l2_rules),
            ReloadLevel::L2HotReload
        );

        let mut l2_quic = base.clone();
        l2_quic.rules_override.block_quic_udp_443 = !base.rules_override.block_quic_udp_443;
        assert_eq!(
            classify_config_diff(&base, &l2_quic),
            ReloadLevel::L2HotReload
        );

        let mut l2_domestic = base.clone();
        l2_domestic.rules_override.domestic_direct_enabled =
            !base.rules_override.domestic_direct_enabled;
        assert_eq!(
            classify_config_diff(&base, &l2_domestic),
            ReloadLevel::L2HotReload
        );

        let mut l2_preaccel = base.clone();
        l2_preaccel.preaccel.enabled = true;
        assert_eq!(
            classify_config_diff(&base, &l2_preaccel),
            ReloadLevel::L2HotReload
        );

        let mut l2_active_group = base.clone();
        l2_active_group.active_group_id = Some("grp-ai".to_string());
        assert_eq!(
            classify_config_diff(&base, &l2_active_group),
            ReloadLevel::L2HotReload
        );
        assert!(has_core_config_changes(&base, &l2_active_group));

        let mut l2_route_mode = base.clone();
        l2_route_mode.route_mode = RouteTargetMode::Single;
        assert_eq!(
            classify_config_diff(&base, &l2_route_mode),
            ReloadLevel::L2HotReload
        );
        assert!(has_core_config_changes(&base, &l2_route_mode));

        let mut l2_single_node = base.clone();
        l2_single_node.active_single_node_id = Some("node-jp-1".to_string());
        assert_eq!(
            classify_config_diff(&base, &l2_single_node),
            ReloadLevel::L2HotReload
        );
        assert!(has_core_config_changes(&base, &l2_single_node));

        let mut l2_compile_all = base.clone();
        l2_compile_all.core_runtime.compile_all_nodes = true;
        assert_eq!(
            classify_config_diff(&base, &l2_compile_all),
            ReloadLevel::L2HotReload
        );
        assert!(has_core_config_changes(&base, &l2_compile_all));

        // L3: ports / TUN stack / binary path / memory tier
        let mut l3_port = base.clone();
        l3_port.mixed_port = 27890;
        assert_eq!(
            classify_config_diff(&base, &l3_port),
            ReloadLevel::L3CoreRestart
        );

        // Editing TUN stack/MTU while TUN is disabled must NOT trigger an unnecessary L3 restart.
        let mut l1_tun_inactive = base.clone();
        l1_tun_inactive.tun.stack_mode = TunStackMode::Gvisor;
        l1_tun_inactive.tun.mtu = 1400;
        assert_eq!(
            classify_config_diff(&base, &l1_tun_inactive),
            ReloadLevel::L1Rest
        );

        // Enabling TUN or changing TUN stack/MTU while TUN is enabled MUST trigger L3 restart.
        let mut l3_tun_on = base.clone();
        l3_tun_on.tun.enabled = true;
        assert_eq!(
            classify_config_diff(&base, &l3_tun_on),
            ReloadLevel::L3CoreRestart
        );
        let mut l3_tun_stack = l3_tun_on.clone();
        l3_tun_stack.tun.stack_mode = TunStackMode::Gvisor;
        assert_eq!(
            classify_config_diff(&l3_tun_on, &l3_tun_stack),
            ReloadLevel::L3CoreRestart
        );

        let mut l3_bin = base.clone();
        l3_bin.core_runtime.custom_binary_path = Some("C:/opt/mihomo.exe".to_string());
        assert_eq!(
            classify_config_diff(&base, &l3_bin),
            ReloadLevel::L3CoreRestart
        );

        let mut l3_mem = base.clone();
        l3_mem.core_runtime.memory_tier = MemoryLimitTier::Mb96;
        assert_eq!(
            classify_config_diff(&base, &l3_mem),
            ReloadLevel::L3CoreRestart
        );

        let mut l3_gogc = base.clone();
        l3_gogc.core_runtime.gogc = 35;
        assert_eq!(
            classify_config_diff(&base, &l3_gogc),
            ReloadLevel::L3CoreRestart
        );

        let mut l2_skip443 = base.clone();
        l2_skip443.preaccel.skip_443_native = !base.preaccel.skip_443_native;
        assert_eq!(
            classify_config_diff(&base, &l2_skip443),
            ReloadLevel::L2HotReload
        );

        let mut l1_lang = base.clone();
        l1_lang.personalization.language = "en".to_string();
        assert_eq!(classify_config_diff(&base, &l1_lang), ReloadLevel::L1Rest);
        assert!(!has_core_config_changes(&base, &l1_lang));
    }

    #[tokio::test]
    async fn disk_reload_safely_rejects_broken_override_without_clobbering_active_yaml() {
        let paths = temp_paths("reject-broken");
        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = Arc::new(MihomoAdapter::new(guard).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), adapter);

        // 1. Apply an initial valid configuration.
        let good_cfg = AppConfig::default();
        save(&paths, &good_cfg).unwrap();
        let initial_outcome = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                ..Default::default()
            })
            .await;
        assert!(initial_outcome.applied, "initial error: {:?}", initial_outcome.error);
        let original_yaml = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();

        // 2. Inject a malformed YAML merge patch and re-trigger reload -> must safely reject.
        let bad_patch_path = paths.config_dir.join("broken_patch.yaml");
        std::fs::write(&bad_patch_path, "dns: [unclosed_yaml").unwrap();
        let mut broken_cfg = good_cfg.clone();
        broken_cfg.rules_override.override_mode = OverrideMode::MergePatch;
        broken_cfg.rules_override.override_merge_path =
            Some(bad_patch_path.to_string_lossy().to_string());
        save(&paths, &broken_cfg).unwrap();

        let rejected = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                ..Default::default()
            })
            .await;
        assert!(rejected.rejected);
        assert!(!rejected.applied);
        assert!(rejected.error.is_some());

        // Active runtime.yaml must remain completely untouched.
        let still_original = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        assert_eq!(still_original, original_yaml);

        // 3. Proxy toggle off -> on forces reload when config is fixed again.
        save(&paths, &good_cfg).unwrap();
        let toggle_off = coordinator
            .force_reload_on_proxy_toggle(
                false,
                DiskReloadOptions {
                    verify_with_binary: false,
                    ..Default::default()
                },
            )
            .await;
        assert!(toggle_off.skipped_unchanged);

        let toggle_on = coordinator
            .force_reload_on_proxy_toggle(
                true,
                DiskReloadOptions {
                    verify_with_binary: false,
                    ..Default::default()
                },
            )
            .await;
        assert!(toggle_on.applied);
        assert!(!toggle_on.skipped_unchanged);

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn l2_secret_rotation_updates_adapter_secret_without_401_desync() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let old_secret = "old_secret_token_0123456789abcdef".to_string();
        let new_secret = "new_secret_token_fedcba9876543210".to_string();
        let old_auth = format!("Bearer {old_secret}");
        let new_auth = format!("Bearer {new_secret}");

        let server = tokio::spawn(async move {
            let mut active_auth = old_auth;
            for _ in 0..4 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut raw_bytes = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw_bytes.extend_from_slice(&chunk[..n]);
                    if raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") || raw_bytes.len() >= 8192 {
                        break;
                    }
                }
                if raw_bytes.is_empty() {
                    continue;
                }
                let raw = String::from_utf8_lossy(&raw_bytes).to_string();
                let first_line = raw.lines().next().unwrap_or_default().to_string();
                let (status_line, body) = if !raw.contains(&active_auth) {
                    ("HTTP/1.1 401 Unauthorized", r#"{"message":"unauthorized"}"#)
                } else if first_line.starts_with("PUT /configs?force=true") {
                    // Simulate Mihomo rotating its controller secret immediately after reload.
                    active_auth = new_auth.clone();
                    ("HTTP/1.1 204 No Content", "")
                } else if first_line.starts_with("PUT /proxies/") {
                    ("HTTP/1.1 204 No Content", "")
                } else if first_line.starts_with("GET /version") {
                    ("HTTP/1.1 200 OK", r#"{"version":"v1.19.0"}"#)
                } else {
                    ("HTTP/1.1 404 Not Found", "")
                };
                let response = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        let paths = temp_paths("l2-secret-rotation");
        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = Arc::new(
            MihomoAdapter::with_controller_endpoint(guard, "127.0.0.1", port, old_secret.clone())
                .unwrap(),
        );
        let coordinator = HotReloadCoordinator::new(paths.clone(), Arc::clone(&adapter));

        let mut initial_cfg = AppConfig::default();
        initial_cfg.controller_port = port;
        initial_cfg.controller_secret = Some(old_secret.clone());
        let ports = AllocatedPorts {
            bind_host: "127.0.0.1".to_string(),
            mixed_port: initial_cfg.mixed_port,
            controller_port: port,
            dns_port: initial_cfg.dns_listen_port,
            shifted: Vec::new(),
        };
        coordinator
            .seed_active_state(initial_cfg.clone(), "initial-hash".into(), ports, old_secret)
            .await;

        let mut rotated_cfg = initial_cfg;
        rotated_cfg.controller_secret = Some(new_secret.clone());
        save(&paths, &rotated_cfg).unwrap();

        let outcome = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                ..Default::default()
            })
            .await;
        assert!(outcome.applied, "unexpected reload error: {:?}", outcome.error);
        assert_eq!(outcome.level, ReloadLevel::L2HotReload);
        assert_eq!(adapter.controller_secret().await, new_secret);
        assert_eq!(adapter.fetch_version().await.unwrap(), "v1.19.0");

        server.abort();
        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn disk_reload_passes_runtime_dir_for_geodata_file_detection() {
        let paths = temp_paths("runtime-geodata");
        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = Arc::new(MihomoAdapter::new(guard).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), adapter);

        let cfg = AppConfig::default();
        save(&paths, &cfg).unwrap();

        // Without geosite.dat / Country.mmdb in runtime_dir -> safe fallback rules, no GEOSITE/GEOIP
        let outcome_no_geo = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                ..Default::default()
            })
            .await;
        assert!(outcome_no_geo.applied, "err: {:?}", outcome_no_geo.error);
        let yaml_no_geo = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        assert!(!yaml_no_geo.contains("GEOSITE,cn,DIRECT"));
        assert!(!yaml_no_geo.contains("GEOIP,CN,DIRECT,no-resolve"));

        // Place geosite.dat and Country.mmdb in runtime_dir and force reload -> GEOSITE/GEOIP enabled
        std::fs::write(paths.runtime_dir.join("geosite.dat"), b"stub").unwrap();
        std::fs::write(paths.runtime_dir.join("Country.mmdb"), b"stub").unwrap();
        let outcome_with_geo = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                ..Default::default()
            })
            .await;
        assert!(outcome_with_geo.applied, "err: {:?}", outcome_with_geo.error);
        let yaml_with_geo = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        assert!(yaml_with_geo.contains("GEOSITE,private,DIRECT"));
        assert!(yaml_with_geo.contains("GEOSITE,cn,DIRECT"));
        assert!(yaml_with_geo.contains("GEOIP,CN,DIRECT,no-resolve"));

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[test]
    fn l3_port_allocation_retains_running_core_ports_without_self_conflict_or_drift() {
        use std::net::{TcpListener, UdpSocket};

        fn hold_tcp_udp_port() -> (u16, TcpListener, UdpSocket) {
            for _ in 0..64 {
                let tcp = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
                let port = tcp.local_addr().unwrap().port();
                if let Ok(udp) = UdpSocket::bind(format!("127.0.0.1:{port}")) {
                    return (port, tcp, udp);
                }
            }
            panic!("failed to reserve ephemeral test port pair");
        }

        let (p_mixed, _t1, _u1) = hold_tcp_udp_port();
        let (p_ctrl, _t2, _u2) = hold_tcp_udp_port();
        let (p_dns, _t3, _u3) = hold_tcp_udp_port();
        let (p_external, _t4, _u4) = hold_tcp_udp_port();

        let prev_status = CoreRuntimeStatus {
            running: true,
            mixed_port: p_mixed,
            controller_port: p_ctrl,
            dns_listen_port: p_dns,
            ..Default::default()
        };

        // Even with auto_shift=false, ports owned by the running core must be retained verbatim.
        let mut cfg_no_shift = AppConfig::default();
        cfg_no_shift.mixed_port = p_mixed;
        cfg_no_shift.controller_port = p_ctrl;
        cfg_no_shift.dns_listen_port = p_dns;
        cfg_no_shift.port_guard_auto_shift = false;

        let kept = allocate_l3_ports_respecting_running_core(&cfg_no_shift, &prev_status)
            .expect("running core's own ports must not self-conflict");
        assert_eq!(kept.mixed_port, p_mixed);
        assert_eq!(kept.controller_port, p_ctrl);
        assert_eq!(kept.dns_port, p_dns);
        assert!(kept.shifted.is_empty());

        // With auto_shift=true, ports owned by the running core must also stay pinned without drift.
        let mut cfg_auto_shift = cfg_no_shift.clone();
        cfg_auto_shift.port_guard_auto_shift = true;
        let pinned = allocate_l3_ports_respecting_running_core(&cfg_auto_shift, &prev_status)
            .expect("running core's own ports must not drift");
        assert_eq!(pinned.mixed_port, p_mixed);
        assert_eq!(pinned.controller_port, p_ctrl);
        assert_eq!(pinned.dns_port, p_dns);
        assert!(pinned.shifted.is_empty());

        // Switching mixed_port to an externally occupied port still triggers conflict / shift,
        // while keeping unchanged controller & DNS ports pinned.
        let mut cfg_ext_conflict = cfg_no_shift.clone();
        cfg_ext_conflict.mixed_port = p_external;
        assert!(
            allocate_l3_ports_respecting_running_core(&cfg_ext_conflict, &prev_status).is_err(),
            "external occupancy must still fail when auto_shift is disabled"
        );
        cfg_ext_conflict.port_guard_auto_shift = true;
        let shifted = allocate_l3_ports_respecting_running_core(&cfg_ext_conflict, &prev_status)
            .expect("auto_shift must shift only the externally conflicted port");
        assert_ne!(shifted.mixed_port, p_external);
        assert_eq!(shifted.controller_port, p_ctrl);
        assert_eq!(shifted.dns_port, p_dns);
        assert_eq!(shifted.shifted.len(), 1);
        assert_eq!(shifted.shifted[0].role, "mixed");

        // When previous core is NOT running, occupied ports must never be bypassed.
        let stopped_status = CoreRuntimeStatus {
            running: false,
            ..prev_status
        };
        assert!(
            allocate_l3_ports_respecting_running_core(&cfg_no_shift, &stopped_status).is_err(),
            "stopped core must not suppress port occupancy checks"
        );
    }

    #[tokio::test]
    async fn extra_binary_candidates_are_stored_and_tun_disabled_gracefully_before_l3_restart() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_port = listener.local_addr().unwrap().port();
        let secret = "tun_graceful_secret_0123456789abcdef".to_string();
        let tun_patch_received = Arc::new(AtomicBool::new(false));
        let tun_flag = Arc::clone(&tun_patch_received);

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                if raw.starts_with("PATCH /configs")
                    && raw.contains("\"tun\"")
                    && raw.contains("\"enable\":false")
                {
                    tun_flag.store(true, Ordering::SeqCst);
                }
                let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let paths = temp_paths("l3-extra-candidates-tun");
        let extra_bin_dir = paths.root_data_dir.join("bundled-extra");
        std::fs::create_dir_all(&extra_bin_dir).unwrap();
        let fake_bin = extra_bin_dir.join(crate::core_adapter::mihomo_binary_name());
        std::fs::write(&fake_bin, b"not-a-real-binary").unwrap();

        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = Arc::new(
            MihomoAdapter::with_controller_endpoint(guard, "127.0.0.1", ctrl_port, secret.clone())
                .unwrap(),
        );
        let coordinator = HotReloadCoordinator::new(paths.clone(), adapter);
        coordinator.set_extra_binary_candidates(vec![fake_bin.clone()]);
        assert_eq!(coordinator.extra_binary_candidates_snapshot(), vec![fake_bin]);

        let mut old_cfg = AppConfig::default();
        old_cfg.controller_port = ctrl_port;
        old_cfg.controller_secret = Some(secret.clone());
        old_cfg.tun.enabled = true;
        old_cfg.port_guard_auto_shift = false;

        let ports = AllocatedPorts {
            bind_host: "127.0.0.1".to_string(),
            mixed_port: old_cfg.mixed_port,
            controller_port: ctrl_port,
            dns_port: old_cfg.dns_listen_port,
            shifted: Vec::new(),
        };
        coordinator
            .seed_active_state(old_cfg.clone(), "prev-hash".into(), ports, secret)
            .await;

        let mut next_cfg = old_cfg;
        next_cfg.tun.stack_mode = TunStackMode::Gvisor;
        save(&paths, &next_cfg).unwrap();

        // Trigger L3 restart: controller_port is held by our mock server (matching prev_status),
        // candidate binary comes from `extra_binary_candidates`, and TUN must be patched off first.
        let outcome = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                ..Default::default()
            })
            .await;
        assert!(outcome.rejected, "fake binary spawn should reject & rollback");
        assert_eq!(outcome.level, ReloadLevel::L3CoreRestart);
        assert!(
            !outcome
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("no Mihomo binary could be resolved"),
            "extra_binary_candidates must resolve the fake binary: {:?}",
            outcome.error
        );
        assert!(
            tun_patch_received.load(Ordering::SeqCst),
            "disable_tun_gracefully must be invoked before L3 restart when old core had TUN enabled"
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn independent_routing_toggle_triggers_l2_hot_reload_and_updates_rules() {
        let paths = temp_paths("independent-routing-l2");
        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = Arc::new(MihomoAdapter::new(guard).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), adapter);

        let mut cfg = AppConfig::default();
        cfg.active_group_id = Some("grp-main".to_string());
        save(&paths, &cfg).unwrap();

        let node = ProxyNode {
            id: "n-jp".to_string(),
            sub_id: "sub-1".to_string(),
            name: "Node-JP-01".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.50".to_string(),
            port: 443,
            raw_config: serde_json::json!({
                "name": "Node-JP-01",
                "type": "trojan",
                "server": "203.0.113.50",
                "port": 443,
                "password": "demo"
            }),
            region_code: "JP".to_string(),
            multiplier: 1.0,
            is_443_native: true,
            ..Default::default()
        };

        let active_group = MultiGroup {
            id: "grp-main".to_string(),
            name: "Main-Group".to_string(),
            member_node_ids: vec!["n-jp".to_string()],
            ..Default::default()
        };
        let mut ai_group = MultiGroup {
            id: "grp-ai".to_string(),
            name: "AI-Dedicated".to_string(),
            match_rules: vec!["DOMAIN-SUFFIX,openai.com".to_string()],
            member_node_ids: vec!["n-jp".to_string()],
            independent_routing: false,
            ..Default::default()
        };

        // 1. Initial apply with independent_routing = false -> AI rules excluded.
        let out1 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                snapshot_override: Some(DiskReloadSnapshot {
                    nodes: vec![node.clone()],
                    groups: vec![active_group.clone(), ai_group.clone()],
                    relays: Vec::new(),
                }),
                ..Default::default()
            })
            .await;
        assert!(out1.applied, "initial error: {:?}", out1.error);
        let yaml1 = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        assert!(!yaml1.contains("DOMAIN-SUFFIX,openai.com,AI-Dedicated"));

        // 2. Toggle independent_routing = true without changing config.json -> must trigger L2 reload.
        ai_group.independent_routing = true;
        let out2 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                snapshot_override: Some(DiskReloadSnapshot {
                    nodes: vec![node.clone()],
                    groups: vec![active_group.clone(), ai_group.clone()],
                    relays: Vec::new(),
                }),
                ..Default::default()
            })
            .await;
        assert!(out2.applied, "toggle-on error: {:?}", out2.error);
        assert!(!out2.skipped_unchanged);
        assert_eq!(out2.level, ReloadLevel::L2HotReload);
        let yaml2 = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        assert!(yaml2.contains("DOMAIN-SUFFIX,openai.com,AI-Dedicated"));

        // 3. Toggle independent_routing = false -> must trigger L2 reload again and strip rule.
        ai_group.independent_routing = false;
        let out3 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                snapshot_override: Some(DiskReloadSnapshot {
                    nodes: vec![node],
                    groups: vec![active_group, ai_group],
                    relays: Vec::new(),
                }),
                ..Default::default()
            })
            .await;
        assert!(out3.applied, "toggle-off error: {:?}", out3.error);
        assert!(!out3.skipped_unchanged);
        assert_eq!(out3.level, ReloadLevel::L2HotReload);
        let yaml3 = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        assert!(!yaml3.contains("DOMAIN-SUFFIX,openai.com,AI-Dedicated"));

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn disk_reload_masks_tun_when_not_allowed_without_mutating_disk_or_triggering_l3() {
        let paths = temp_paths("allow-tun-gate");
        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = Arc::new(MihomoAdapter::new(guard).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), adapter);

        // 1. Persist `tun.enabled = true` on disk, then reload with `allow_tun = false`.
        let mut disk_cfg = AppConfig::default();
        disk_cfg.tun.enabled = true;
        disk_cfg.tun.mtu = 1450;
        save(&paths, &disk_cfg).unwrap();

        let out1 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_tun: false,
                ..Default::default()
            })
            .await;
        assert!(out1.applied, "initial masked reload failed: {:?}", out1.error);
        assert_eq!(out1.level, ReloadLevel::L2HotReload);

        let yaml1: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            &std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap(),
        )
        .expect("parse runtime.yaml");
        assert_eq!(yaml1["tun"]["enable"].as_bool(), Some(false));

        // On-disk `config.json` must remain untouched with user intent `tun.enabled == true`.
        let persisted = load_or_default(&paths).expect("re-read disk config.json");
        assert!(persisted.tun.enabled);

        // 2. Second reload with unchanged config -> cleanly deduplicated without L3 jitter.
        let out2 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_tun: false,
                ..Default::default()
            })
            .await;
        assert!(!out2.applied);
        assert!(out2.skipped_unchanged);
        assert_ne!(out2.level, ReloadLevel::L3CoreRestart);

        // 3. Changing TUN stack/MTU on disk while `allow_tun = false` must NOT trigger L3 restart.
        disk_cfg.tun.stack_mode = TunStackMode::Gvisor;
        disk_cfg.tun.mtu = 1400;
        save(&paths, &disk_cfg).unwrap();
        let out3 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_tun: false,
                ..Default::default()
            })
            .await;
        assert!(!out3.rejected, "unexpected rejection: {:?}", out3.error);
        assert_ne!(out3.level, ReloadLevel::L3CoreRestart);

        // 4. Subsequent L2 change keeps `tun.enable: false` in runtime.yaml without L3 restart.
        disk_cfg.log_level = crate::models::CoreLogLevel::Warning;
        save(&paths, &disk_cfg).unwrap();
        let out4 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_tun: false,
                ..Default::default()
            })
            .await;
        assert!(out4.applied, "l2 reload under masked tun failed: {:?}", out4.error);
        assert_eq!(out4.level, ReloadLevel::L2HotReload);
        let yaml4: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            &std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap(),
        )
        .expect("parse runtime.yaml after l2");
        assert_eq!(yaml4["tun"]["enable"].as_bool(), Some(false));
        assert!(load_or_default(&paths).unwrap().tun.enabled);

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn l3_hard_gate_rejects_without_port_shift_yaml_overwrite_or_l2_fallback() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_port = listener.local_addr().unwrap().port();
        let secret = "l3_hard_gate_secret_0123456789abcdef".to_string();
        let http_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&http_hits);

        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let resp =
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let paths = temp_paths("l3-hard-gate");
        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = Arc::new(
            MihomoAdapter::with_controller_endpoint(guard, "127.0.0.1", ctrl_port, secret.clone())
                .unwrap(),
        );
        let coordinator = HotReloadCoordinator::new(paths.clone(), adapter);

        let mut old_cfg = AppConfig::default();
        old_cfg.controller_port = ctrl_port;
        old_cfg.controller_secret = Some(secret.clone());
        old_cfg.tun.enabled = false;
        let ports = AllocatedPorts {
            bind_host: "127.0.0.1".to_string(),
            mixed_port: old_cfg.mixed_port,
            controller_port: ctrl_port,
            dns_port: old_cfg.dns_listen_port,
            shifted: Vec::new(),
        };
        coordinator
            .seed_active_state(old_cfg.clone(), "seed-hash".into(), ports, secret)
            .await;

        let sentinel_yaml = "# SENTINEL_ACTIVE_RUNTIME_YAML\nmixed-port: 7890\n";
        std::fs::write(coordinator.runtime_yaml_path(), sentinel_yaml).unwrap();

        // Persist an L3-requiring change (port + TUN toggle) on disk.
        let mut next_cfg = old_cfg;
        next_cfg.mixed_port = 27890;
        next_cfg.tun.enabled = true;
        save(&paths, &next_cfg).unwrap();

        let outcome = coordinator
            .apply_disk_reload(DiskReloadOptions {
                allow_l3_restart: false,
                verify_with_binary: false,
                ..Default::default()
            })
            .await;

        assert!(outcome.rejected, "L3 reload must be rejected when allow_l3_restart=false");
        assert!(!outcome.applied, "L3 reload must never fall through into L2 apply");
        assert_eq!(outcome.level, ReloadLevel::L3CoreRestart);
        assert!(outcome.shifted_ports.is_empty());
        assert!(outcome.error.as_deref().unwrap_or_default().contains("allow_l3_restart"));
        assert_eq!(
            std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap(),
            sentinel_yaml,
            "active runtime.yaml must remain completely untouched"
        );
        assert_eq!(
            http_hits.load(Ordering::SeqCst),
            0,
            "must never send PUT /configs?force=true to the active core"
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn effective_tun_mtu_transition_escalates_to_l3_and_respects_allow_l3_gate() {
        let paths = temp_paths("tun-mtu-l3-escalation");
        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = Arc::new(MihomoAdapter::new(guard).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), adapter);

        let relay = PreAccelRelay {
            id: "relay-mtu-test".to_string(),
            name: "Relay-MTU-443".to_string(),
            provider: "cloud-a".to_string(),
            region: "CN-East".to_string(),
            server: "203.0.113.10".to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "demo-mtu-password".to_string(),
            sni: None,
            skip_cert_verify: true,
            priority: 10,
            expires_at: None,
            enabled: true,
            supports_ipv6: false,
            last_probe_ms: None,
            last_mbps: None,
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: None,
        };
        let mut non443_node = ProxyNode {
            id: "n-mtu-8443".to_string(),
            sub_id: "sub-mtu".to_string(),
            name: "Node-8443".to_string(),
            protocol: "ss".to_string(),
            server: "198.51.100.30".to_string(),
            port: 8443,
            is_443_native: false,
            preaccel_eligible: true,
            preaccel_override: None,
            enabled: true,
            raw_config: serde_json::json!({
                "name": "Node-8443",
                "type": "ss",
                "server": "198.51.100.30",
                "port": 8443,
                "cipher": "aes-128-gcm",
                "password": "demo-ss-password"
            }),
            ..Default::default()
        };
        let native443_node = ProxyNode {
            id: "n-mtu-443".to_string(),
            sub_id: "sub-mtu".to_string(),
            name: "Node-443-Native".to_string(),
            protocol: "trojan".to_string(),
            server: "198.51.100.44".to_string(),
            port: 443,
            is_443_native: true,
            entry_is_cn: Some(true),
            entry_direct_verified: false,
            preaccel_eligible: true,
            preaccel_override: None,
            enabled: true,
            raw_config: serde_json::json!({
                "name": "Node-443-Native",
                "type": "trojan",
                "server": "198.51.100.44",
                "port": 443,
                "password": "demo-trojan-password"
            }),
            ..Default::default()
        };

        // 1. Baseline: TUN enabled (MTU 1500), preaccel disabled -> effective MTU = 1500.
        let mut cfg = AppConfig::default();
        cfg.tun.enabled = true;
        cfg.tun.mtu = 1500;
        cfg.preaccel.enabled = false;
        save(&paths, &cfg).unwrap();

        let snapshot_with_non443 = DiskReloadSnapshot {
            nodes: vec![non443_node.clone()],
            groups: Vec::new(),
            relays: vec![relay.clone()],
        };
        let out1 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snapshot_with_non443.clone()),
                ..Default::default()
            })
            .await;
        assert!(out1.applied, "initial baseline reload failed: {:?}", out1.error);
        assert_eq!(out1.level, ReloadLevel::L2HotReload);
        let baseline_yaml = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        let baseline_doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(&baseline_yaml).unwrap();
        assert_eq!(baseline_doc["tun"]["mtu"].as_u64(), Some(1500));

        // 2. Enable preaccel with non-443 node -> effective MTU drops 1500 -> 1400.
        //    With allow_l3_restart=false, must reject as L3CoreRestart without touching runtime.yaml.
        cfg.preaccel.enabled = true;
        save(&paths, &cfg).unwrap();
        let out_blocked = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snapshot_with_non443.clone()),
                ..Default::default()
            })
            .await;
        assert!(out_blocked.rejected);
        assert_eq!(out_blocked.level, ReloadLevel::L3CoreRestart);
        assert!(
            out_blocked
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("effective TUN MTU changed (1500 -> 1400)")
        );
        assert_eq!(
            std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap(),
            baseline_yaml
        );

        // 3. With allow_l3_restart=true (and no binary in temp_paths), it escalates to L3CoreRestart
        //    and hits the L3 binary resolution guard instead of silently applying as L2.
        let out_escalated = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: true,
                allow_tun: true,
                snapshot_override: Some(snapshot_with_non443.clone()),
                ..Default::default()
            })
            .await;
        assert_eq!(out_escalated.level, ReloadLevel::L3CoreRestart);
        assert!(out_escalated.rejected);
        assert!(
            out_escalated
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("no Mihomo binary could be resolved")
        );

        // 4. Reverse direction (1400 -> 1500): seed runtime.yaml with mtu=1400, disable preaccel.
        let mut seeded_cfg = cfg.clone();
        seeded_cfg.preaccel.enabled = true;
        let seeded_yaml = "tun:\n  enable: true\n  mtu: 1400\n";
        std::fs::write(coordinator.runtime_yaml_path(), seeded_yaml).unwrap();
        let ports = AllocatedPorts {
            bind_host: "127.0.0.1".to_string(),
            mixed_port: seeded_cfg.mixed_port,
            controller_port: seeded_cfg.controller_port,
            dns_port: seeded_cfg.dns_listen_port,
            shifted: Vec::new(),
        };
        coordinator
            .seed_active_state(
                seeded_cfg.clone(),
                "seed-1400".into(),
                ports.clone(),
                "0123456789abcdef0123456789abcdef".into(),
            )
            .await;

        seeded_cfg.preaccel.enabled = false;
        save(&paths, &seeded_cfg).unwrap();
        let out_reverse = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snapshot_with_non443),
                ..Default::default()
            })
            .await;
        assert!(out_reverse.rejected);
        assert_eq!(out_reverse.level, ReloadLevel::L3CoreRestart);
        assert!(
            out_reverse
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("effective TUN MTU changed (1400 -> 1500)")
        );

        // 5. No MTU crossing (all nodes skipped native 443 -> effective MTU stays 1500): stays L2HotReload.
        let seeded_yaml_1500 = "tun:\n  enable: true\n  mtu: 1500\n";
        std::fs::write(coordinator.runtime_yaml_path(), seeded_yaml_1500).unwrap();
        seeded_cfg.preaccel.enabled = false;
        coordinator
            .seed_active_state(
                seeded_cfg.clone(),
                "seed-1500".into(),
                ports,
                "0123456789abcdef0123456789abcdef".into(),
            )
            .await;
        seeded_cfg.preaccel.enabled = true;
        seeded_cfg.preaccel.skip_443_native = true;
        save(&paths, &seeded_cfg).unwrap();
        non443_node.enabled = false;
        let out_same_mtu = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(DiskReloadSnapshot {
                    nodes: vec![native443_node, non443_node],
                    groups: Vec::new(),
                    relays: vec![relay],
                }),
                ..Default::default()
            })
            .await;
        assert!(
            out_same_mtu.applied,
            "same-MTU preaccel toggle must stay L2: {:?}",
            out_same_mtu.error
        );
        assert_eq!(out_same_mtu.level, ReloadLevel::L2HotReload);

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn apply_disk_reload_locks_tun_disabled_when_allow_tun_false_even_with_inline_override_yaml()
    {
        let paths = temp_paths("allow-tun-false-inline-lock");
        let adapter = Arc::new(MihomoAdapter::new(Arc::new(JobGuard::new().unwrap())).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), Arc::clone(&adapter));

        let mut cfg = AppConfig::default();
        cfg.tun.enabled = true;
        cfg.rules_override.override_mode = OverrideMode::Disabled;
        cfg.rules_override.inline_override_yaml = Some("tun:\n  enable: true\n  mtu: 1480\n".to_string());
        save(&paths, &cfg).unwrap();

        let out = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: false,
                snapshot_override: Some(DiskReloadSnapshot::default()),
                ..Default::default()
            })
            .await;
        assert!(out.applied, "reload under !allow_tun failed: {:?}", out.error);

        let written = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(&written).unwrap();
        assert_eq!(
            doc["tun"]["enable"],
            serde_yaml_ng::Value::Bool(false),
            "inline_override_yaml must not bypass !allow_tun to enable TUN"
        );

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn seed_active_state_ignores_stale_runtime_yaml_tun_mtu_when_tun_disabled() {
        let paths = temp_paths("seed-active-state-tun-disabled");
        let adapter = Arc::new(MihomoAdapter::new(Arc::new(JobGuard::new().unwrap())).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), Arc::clone(&adapter));

        // Leave a stale runtime.yaml with tun.enable: true on disk.
        std::fs::create_dir_all(&paths.runtime_dir).unwrap();
        std::fs::write(
            coordinator.runtime_yaml_path(),
            "tun:\n  enable: true\n  mtu: 1400\n",
        )
        .unwrap();

        let mut cfg = AppConfig::default();
        cfg.tun.enabled = false;
        cfg.tun.mtu = 1500;
        let ports = AllocatedPorts {
            bind_host: "127.0.0.1".to_string(),
            mixed_port: cfg.mixed_port,
            controller_port: cfg.controller_port,
            dns_port: cfg.dns_listen_port,
            shifted: Vec::new(),
        };
        coordinator
            .seed_active_state(
                cfg,
                "seed-tun-off".into(),
                ports,
                "0123456789abcdef0123456789abcdef".into(),
            )
            .await;

        let guard = coordinator.state.lock().await;
        assert_eq!(
            guard.last_effective_tun_mtu, None,
            "seed_active_state must not seed stale runtime.yaml MTU when cfg.tun.enabled is false"
        );
        drop(guard);

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn apply_disk_reload_detects_mtu_change_when_override_enables_tun_and_live_yaml_omits_mtu()
    {
        let paths = temp_paths("override-tun-and-omit-mtu");
        let adapter = Arc::new(MihomoAdapter::new(Arc::new(JobGuard::new().unwrap())).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), Arc::clone(&adapter));

        let relay = PreAccelRelay {
            id: "relay-ov".to_string(),
            name: "Relay-OV".to_string(),
            provider: "aliyun".to_string(),
            region: "CN".to_string(),
            server: "203.0.113.21".to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "demo-password".to_string(),
            sni: None,
            skip_cert_verify: true,
            priority: 10,
            expires_at: None,
            enabled: true,
            last_probe_ms: None,
            last_mbps: None,
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: None,
            supports_ipv6: false,
        };
        let non443_node = ProxyNode {
            id: "node-non443-ov".to_string(),
            sub_id: "sub-ov".to_string(),
            name: "Node-8443-OV".to_string(),
            protocol: "trojan".to_string(),
            server: "198.51.100.88".to_string(),
            port: 8443,
            is_443_native: false,
            preaccel_eligible: true,
            preaccel_override: None,
            enabled: true,
            raw_config: serde_json::json!({
                "name": "Node-8443-OV",
                "type": "trojan",
                "server": "198.51.100.88",
                "port": 8443,
                "password": "demo-trojan-password"
            }),
            ..Default::default()
        };
        let snapshot = DiskReloadSnapshot {
            nodes: vec![non443_node],
            groups: Vec::new(),
            relays: vec![relay],
        };

        // Case 1: cfg.tun.enabled == false, but inline_override_yaml enables TUN under allow_tun=true.
        // Baseline reload compiles tun.enable=true & effective_tun_mtu=1500.
        let mut cfg = AppConfig::default();
        cfg.tun.enabled = false;
        cfg.tun.mtu = 1500;
        cfg.preaccel.enabled = false;
        cfg.rules_override.inline_override_yaml = Some("tun:\n  enable: true\n".to_string());
        save(&paths, &cfg).unwrap();

        let out1 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snapshot.clone()),
                ..Default::default()
            })
            .await;
        assert!(out1.applied, "override-enabled TUN baseline failed: {:?}", out1.error);

        // Now enable preaccel -> dialer-proxy clamps effective TUN MTU 1500 -> 1400.
        // Even though cfg.tun.enabled is still false, compiled tun.enable==true must trigger L3!
        cfg.preaccel.enabled = true;
        save(&paths, &cfg).unwrap();
        let out_l3 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snapshot.clone()),
                ..Default::default()
            })
            .await;
        assert!(out_l3.rejected);
        assert_eq!(out_l3.level, ReloadLevel::L3CoreRestart);
        assert!(
            out_l3
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("effective TUN MTU changed (1500 -> 1400)"),
            "unexpected error: {:?}",
            out_l3.error
        );

        // Case 2: Live runtime.yaml enables TUN (`tun.enable: true`) but OMITS the `mtu` key so
        // `read_live_tun_mtu_from_path` returns None -> must fall back to 1500 baseline and detect
        // transition to 1400!
        std::fs::write(coordinator.runtime_yaml_path(), "tun:\n  enable: true\n").unwrap();
        assert_eq!(
            read_live_tun_mtu_from_path(&coordinator.runtime_yaml_path()),
            None
        );
        {
            let mut guard = coordinator.state.lock().await;
            guard.last_effective_tun_mtu = None;
        }
        let out_omitted_mtu = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snapshot),
                ..Default::default()
            })
            .await;
        assert!(out_omitted_mtu.rejected);
        assert_eq!(out_omitted_mtu.level, ReloadLevel::L3CoreRestart);
        assert!(
            out_omitted_mtu
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("effective TUN MTU changed (1500 -> 1400)"),
            "expected omitted-mtu 1500 -> 1400 escalation, got: {:?}",
            out_omitted_mtu.error
        );

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn tun_fake_ip_range_and_route_exclude_changes_escalate_to_l3_restart() {
        let mut old_cfg = AppConfig::default();
        old_cfg.tun.enabled = true;
        let mut new_cfg = old_cfg.clone();
        new_cfg.dns.fake_ip_range = "10.20.0.1/16".to_string();
        assert_eq!(
            classify_config_diff(&old_cfg, &new_cfg),
            ReloadLevel::L3CoreRestart,
            "changing dns.fake_ip_range while TUN is enabled must escalate to L3CoreRestart"
        );

        let mut no_tun_old = old_cfg.clone();
        no_tun_old.tun.enabled = false;
        let mut no_tun_new = new_cfg.clone();
        no_tun_new.tun.enabled = false;
        assert_eq!(
            classify_config_diff(&no_tun_old, &no_tun_new),
            ReloadLevel::L2HotReload,
            "changing dns.fake_ip_range while TUN is disabled stays L2HotReload"
        );

        let paths = temp_paths("tun-route-exclude-l3");
        let mut cfg = AppConfig::default();
        cfg.tun.enabled = true;
        save(&paths, &cfg).unwrap();

        let adapter = Arc::new(MihomoAdapter::new(Arc::new(JobGuard::new().unwrap())).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), Arc::clone(&adapter));
        let snapshot = DiskReloadSnapshot::default();

        let out1 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: true,
                allow_tun: true,
                snapshot_override: Some(snapshot.clone()),
                ..Default::default()
            })
            .await;
        assert!(out1.applied, "baseline TUN apply failed: {:?}", out1.error);

        // Overriding tun.route-exclude-address via inline_override_yaml must also trigger L3 gate.
        cfg.rules_override.inline_override_yaml =
            Some("tun:\n  route-exclude-address: []\n".to_string());
        save(&paths, &cfg).unwrap();
        let out_l3 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snapshot),
                ..Default::default()
            })
            .await;
        assert!(out_l3.rejected);
        assert_eq!(out_l3.level, ReloadLevel::L3CoreRestart);
        assert!(
            out_l3
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("route-exclude-address changed"),
            "unexpected error: {:?}",
            out_l3.error
        );

        // Overriding tun.inet4-address via inline_override_yaml must also trigger L3 gate.
        cfg.rules_override.inline_override_yaml =
            Some("tun:\n  inet4-address:\n    - 198.19.254.1/30\n".to_string());
        save(&paths, &cfg).unwrap();
        let out_inet4_l3 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(DiskReloadSnapshot::default()),
                ..Default::default()
            })
            .await;
        assert!(out_inet4_l3.rejected);
        assert_eq!(out_inet4_l3.level, ReloadLevel::L3CoreRestart);
        assert!(
            out_inet4_l3
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("inet4-address changed"),
            "unexpected error: {:?}",
            out_inet4_l3.error
        );

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[test]
    fn windivert_only_preaccel_changes_do_not_trigger_main_core_hot_reload() {
        let base = AppConfig::default();
        let mut modified = base.clone();
        modified.preaccel.standalone_windivert_enabled = false;
        modified.preaccel.global_bypass_enabled = true;
        modified.preaccel.global_scope = crate::models::GlobalPreAccelScope::AllNon443Tcp;
        modified
            .preaccel
            .global_target_processes
            .push("custom.exe".to_string());
        modified
            .preaccel
            .global_excluded_processes
            .push("clash-meta-serv.exe".to_string());
        modified.preaccel.windivert_dir = Some(r"C:\Temp\WinDivert".to_string());

        assert_eq!(
            classify_config_diff(&base, &modified),
            ReloadLevel::L1Rest,
            "WinDivert-only preaccel tweaks must not trigger a main Mihomo core hot reload"
        );

        // Main-core-relevant preaccel fields still trigger L2HotReload.
        let mut main_core_change = base.clone();
        main_core_change.preaccel.enabled = true;
        assert_eq!(
            classify_config_diff(&base, &main_core_change),
            ReloadLevel::L2HotReload
        );
    }

    #[tokio::test]
    async fn l2_hot_reload_refuses_silent_tun_teardown_even_when_seeded_baseline_was_masked() {
        let paths = temp_paths("l2-no-silent-tun-teardown");
        let mut cfg = AppConfig::default();
        cfg.tun.enabled = true;
        cfg.system_proxy.enabled = true;
        save(&paths, &cfg).unwrap();

        let adapter = Arc::new(MihomoAdapter::new(Arc::new(JobGuard::new().unwrap())).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), Arc::clone(&adapter));

        // 1. Establish a live runtime.yaml with `tun.enable: true`.
        let out_init = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: true,
                allow_tun: true,
                snapshot_override: Some(DiskReloadSnapshot::default()),
                ..Default::default()
            })
            .await;
        assert!(out_init.applied, "initial TUN write failed: {:?}", out_init.error);
        let original_yaml = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        assert!(read_runtime_yaml_tun_enabled(&coordinator.runtime_yaml_path()));

        // 2. Simulate a buggy/stale handoff seed where `last_applied_config.tun.enabled` was
        //    clamped to `false` while disk `runtime.yaml` still runs `tun.enable: true`.
        let mut masked_seed_cfg = cfg.clone();
        masked_seed_cfg.tun.enabled = false;
        coordinator
            .seed_active_state(
                masked_seed_cfg,
                "stale-hash".to_string(),
                AllocatedPorts {
                    bind_host: "127.0.0.1".to_string(),
                    mixed_port: cfg.mixed_port,
                    controller_port: cfg.controller_port,
                    dns_port: cfg.dns_listen_port,
                    shifted: Vec::new(),
                },
                "test-secret".to_string(),
            )
            .await;

        // 3. Trigger an L2-only reload (`allow_l3_restart = false`) with `allow_tun = false`
        //    after a benign L2 config change. The 6b gate MUST reject instead of silently
        //    overwriting `runtime.yaml` with `tun.enable: false`.
        cfg.log_level = crate::models::CoreLogLevel::Warning;
        save(&paths, &cfg).unwrap();
        let out_blocked = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: false,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: false,
                snapshot_override: Some(DiskReloadSnapshot::default()),
                ..Default::default()
            })
            .await;
        assert!(
            out_blocked.rejected,
            "L2 reload must reject silent TUN teardown; got: {:?}",
            out_blocked
        );
        assert_eq!(out_blocked.level, ReloadLevel::L3CoreRestart);
        assert!(
            out_blocked
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("effective TUN enable state changed (true -> false)"),
            "unexpected error detail: {:?}",
            out_blocked.error
        );
        let after_yaml = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        assert_eq!(
            after_yaml, original_yaml,
            "rejected reload must leave on-disk runtime.yaml completely untouched"
        );
        assert!(read_runtime_yaml_tun_enabled(&coordinator.runtime_yaml_path()));

        // 4. After stopping core and calling `reset_active_state()`, offline pre-flight validation
        //    under `allow_tun = false` must NOT be falsely rejected due to the stale on-disk YAML.
        coordinator.reset_active_state().await;
        let out_offline = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: false,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: false,
                snapshot_override: Some(DiskReloadSnapshot::default()),
                ..Default::default()
            })
            .await;
        assert!(
            out_offline.applied && !out_offline.rejected,
            "offline reload after reset_active_state must succeed; got: {:?}",
            out_offline
        );

        // 5. UTF-8 BOM-prefixed runtime.yaml parses `tun.enable: true` reliably.
        let bom_yaml = "\u{feff}tun:\n  enable: true\n";
        assert_eq!(parse_yaml_tun_enabled_bytes(bom_yaml.as_bytes()), Some(true));

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[test]
    fn bypass_domestic_im_tun_diff_classifies_l3_only_when_effective_state_flips() {
        let mut base = AppConfig::default();
        base.tun.enabled = true;
        base.tun.auto_route = true;
        base.tun.bypass_domestic_im_tun = true;
        base.rules_override.domestic_direct_enabled = true;
        base.rules_override.custom_rules_only = false;

        // 1. Toggling bypass_domestic_im_tun while all gates are active -> L2HotReload in pure diff
        //    so empty caches avoid pointless L3 restarts while non-empty cache changes are caught by
        //    step 6b's unordered `effective_tun_route_exclude_changed` set check.
        let mut toggled_effective = base.clone();
        toggled_effective.tun.bypass_domestic_im_tun = false;
        assert_eq!(
            classify_config_diff(&base, &toggled_effective),
            ReloadLevel::L2HotReload
        );
        assert!(!tun_config_requires_l3_diff(&base, &toggled_effective));

        // 2. Toggling bypass_domestic_im_tun while domestic_direct_enabled == false (ineffective) -> no L3 restart (L1Rest).
        let mut inactive_old = base.clone();
        inactive_old.rules_override.domestic_direct_enabled = false;
        let mut inactive_new = inactive_old.clone();
        inactive_new.tun.bypass_domestic_im_tun = false;
        assert_eq!(
            classify_config_diff(&inactive_old, &inactive_new),
            ReloadLevel::L1Rest
        );

        // 3. Toggling domestic_direct_enabled alone (without changing bypass_domestic_im_tun) stays L2 in pure diff
        //    so empty IM bypass caches never cause spurious L3 restarts (6b gate handles actual YAML diff).
        let mut domestic_only_off = base.clone();
        domestic_only_off.rules_override.domestic_direct_enabled = false;
        assert_eq!(
            classify_config_diff(&base, &domestic_only_off),
            ReloadLevel::L2HotReload
        );

        // 4. Toggling bypass_domestic_im_tun while TUN is disabled requires no core reload (L1Rest).
        let mut tun_off_old = base.clone();
        tun_off_old.tun.enabled = false;
        let mut tun_off_new = tun_off_old.clone();
        tun_off_new.tun.bypass_domestic_im_tun = false;
        assert_eq!(
            classify_config_diff(&tun_off_old, &tun_off_new),
            ReloadLevel::L1Rest
        );
    }

    #[tokio::test]
    async fn tun_relay_only_route_exclude_diff_applies_l2_without_l3_rejection_and_still_blocks_manual_excludes() {
        let paths = temp_paths("tun-relay-l2-defer");
        let mut cfg = AppConfig::default();
        cfg.tun.enabled = true;
        cfg.preaccel.enabled = true;
        save(&paths, &cfg).unwrap();

        let make_relay = |id: &str, name: &str, ip: &str, priority: i32| PreAccelRelay {
            id: id.to_string(),
            name: name.to_string(),
            provider: "aliyun".to_string(),
            region: "CN-HZ".to_string(),
            protocol: "anytls".to_string(),
            server: ip.to_string(),
            port: 443,
            password: "test-password".to_string(),
            sni: None,
            skip_cert_verify: true,
            enabled: true,
            priority,
            expires_at: None,
            last_probe_ms: None,
            last_mbps: None,
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: None,
            supports_ipv6: false,
        };
        let node = ProxyNode {
            id: "node-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW-Test".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.50".to_string(),
            port: 443,
            region_code: "TW".to_string(),
            multiplier: 1.0,
            enabled: true,
            raw_config: serde_json::json!({
                "name": "TW-Test",
                "type": "trojan",
                "server": "203.0.113.50",
                "port": 443,
                "password": "p"
            }),
            ..Default::default()
        };

        let relay1 = make_relay("r1", "CN-Relay-1", "223.5.5.5", 1);
        let relay2 = make_relay("r2", "CN-Relay-2 (¥68/yr)", "119.29.29.29", 2);

        let adapter = Arc::new(MihomoAdapter::new(Arc::new(JobGuard::new().unwrap())).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), Arc::clone(&adapter));

        // 1. Baseline TUN + 1 enabled domestic relay (MTU already 1400, 223.5.5.5/32 excluded).
        let snap1 = DiskReloadSnapshot {
            nodes: vec![node.clone()],
            groups: Vec::new(),
            relays: vec![relay1.clone()],
        };
        let out1 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: true,
                allow_tun: true,
                snapshot_override: Some(snap1),
                ..Default::default()
            })
            .await;
        assert!(out1.applied && !out1.rejected, "baseline failed: {:?}", out1.error);
        let baseline_excl =
            read_live_tun_route_exclude_from_path(&coordinator.runtime_yaml_path()).unwrap();
        assert!(baseline_excl.iter().any(|c| c == "223.5.5.5/32"));

        // 2. Positive: enabling a 2nd relay under `allow_l3_restart = false` MUST succeed as
        //    zero-downtime L2HotReload, compile the 2nd relay (with `/` -> `／`) into proxies,
        //    and preserve live `tun.route-exclude-address` without triggering L3 rejection.
        let snap2 = DiskReloadSnapshot {
            nodes: vec![node.clone()],
            groups: Vec::new(),
            relays: vec![relay1.clone(), relay2.clone()],
        };
        let out2 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snap2),
                ..Default::default()
            })
            .await;
        assert!(
            out2.applied && !out2.rejected && out2.level == ReloadLevel::L2HotReload,
            "adding 2nd relay must apply as L2HotReload without L3 rejection; got: {:?}",
            out2
        );
        let yaml2 = std::fs::read_to_string(coordinator.runtime_yaml_path()).unwrap();
        assert!(
            yaml2.contains("CN-Relay-2 (¥68／yr)"),
            "2nd relay must be compiled into runtime.yaml with sanitized name"
        );
        let excl2 =
            read_live_tun_route_exclude_from_path(&coordinator.runtime_yaml_path()).unwrap();
        assert_eq!(
            excl2, baseline_excl,
            "L2 deferred relay reload must preserve live tun.route-exclude-address"
        );

        // 3. Positive: disabling/removing relay1 while keeping relay2 under `allow_l3_restart = false`
        //    must also apply as L2HotReload without deadlocking.
        let snap3 = DiskReloadSnapshot {
            nodes: vec![node.clone()],
            groups: Vec::new(),
            relays: vec![relay2.clone()],
        };
        let out3 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snap3.clone()),
                ..Default::default()
            })
            .await;
        assert!(
            out3.applied && !out3.rejected && out3.level == ReloadLevel::L2HotReload,
            "disabling relay1 while relay2 remains must stay L2HotReload; got: {:?}",
            out3
        );

        // 4. Negative (fail-closed anti-bypass): manually adding a public /32 into user-configured
        //    `cfg.tun.route_exclude_addresses` under `allow_l3_restart = false` MUST still be
        //    rejected as L3CoreRestart!
        cfg.tun.route_exclude_addresses = vec!["1.1.1.1/32".to_string()];
        save(&paths, &cfg).unwrap();
        let out_manual_l3 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                snapshot_override: Some(snap3),
                ..Default::default()
            })
            .await;
        assert!(
            out_manual_l3.rejected && out_manual_l3.level == ReloadLevel::L3CoreRestart,
            "manual user tun.route_exclude_addresses change must still require L3CoreRestart; got: {:?}",
            out_manual_l3
        );

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[tokio::test]
    async fn tun_dynamic_im_slash24_drift_defers_l2_without_deadlock_while_blocking_manual_im_toggle() {
        let paths = temp_paths("tun-im-slash24-l2-defer");
        let mut cfg = AppConfig::default();
        cfg.tun.enabled = true;
        cfg.tun.auto_route = true;
        cfg.tun.bypass_domestic_im_tun = true;
        cfg.rules_override.domestic_direct_enabled = true;
        cfg.rules_override.custom_rules_only = false;
        cfg.preaccel.enabled = true;
        save(&paths, &cfg).unwrap();

        let make_relay = |id: &str, name: &str, ip: &str, priority: i32| PreAccelRelay {
            id: id.to_string(),
            name: name.to_string(),
            provider: "aliyun".to_string(),
            region: "CN-HZ".to_string(),
            protocol: "anytls".to_string(),
            server: ip.to_string(),
            port: 443,
            password: "test-password".to_string(),
            sni: None,
            skip_cert_verify: true,
            enabled: true,
            priority,
            expires_at: None,
            last_probe_ms: None,
            last_mbps: None,
            last_up_mbps: None,
            last_down_mbps: None,
            last_direct_up_mbps: None,
            last_direct_down_mbps: None,
            last_speed_ref_node: None,
            supports_ipv6: false,
        };
        let node = ProxyNode {
            id: "node-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW-Test".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.50".to_string(),
            port: 443,
            region_code: "TW".to_string(),
            multiplier: 1.0,
            enabled: true,
            raw_config: serde_json::json!({
                "name": "TW-Test",
                "type": "trojan",
                "server": "203.0.113.50",
                "port": 443,
                "password": "p"
            }),
            ..Default::default()
        };
        let make_test_public_slash24 = |b: u8, c: u8| format!("{}.{b}.{c}.0/24", 223u8);
        let im_keep_a = make_test_public_slash24(5, 10);
        let im_keep_b = make_test_public_slash24(5, 11);
        let im_aged_out = make_test_public_slash24(5, 12);
        let im_new_obs = make_test_public_slash24(5, 13);
        let manual_slash24 = make_test_public_slash24(6, 20);

        let r1 = make_relay("r1", "CN-Relay-1", "223.5.5.5", 1);
        let r2 = make_relay("r2", "CN-Relay-2", "119.29.29.29", 2);
        let snap = DiskReloadSnapshot {
            nodes: vec![node],
            groups: Vec::new(),
            relays: vec![r1, r2],
        };

        let adapter = Arc::new(MihomoAdapter::new(Arc::new(JobGuard::new().unwrap())).unwrap());
        let coordinator = HotReloadCoordinator::new(paths.clone(), Arc::clone(&adapter));

        // 1. Baseline L3 startup with 3 dynamic IM /24 CIDRs (simulating 7 days ago).
        let initial_im = vec![im_keep_a.clone(), im_keep_b.clone(), im_aged_out.clone()];
        let out1 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                verify_with_binary: false,
                allow_l3_restart: true,
                allow_tun: true,
                extra_tun_route_exclude_cidrs: initial_im.clone(),
                snapshot_override: Some(snap.clone()),
                ..Default::default()
            })
            .await;
        assert!(out1.applied && !out1.rejected, "baseline failed: {:?}", out1.error);
        let baseline_excl =
            read_live_tun_route_exclude_from_path(&coordinator.runtime_yaml_path()).unwrap();
        assert!(baseline_excl.iter().any(|c| c == &im_aged_out));

        // 2. Positive: one IM /24 aged out of 7-day cache + another newly observed
        //    during an automatic preaccel relay failover under `allow_l3_restart = false`.
        //    MUST apply cleanly as L2HotReload while preserving live `tun.route-exclude-address`!
        cfg.preaccel.active_relay_id = Some("r2".to_string());
        save(&paths, &cfg).unwrap();
        let drifted_im = vec![im_keep_a.clone(), im_keep_b.clone(), im_new_obs.clone()];
        let out_l2 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                extra_tun_route_exclude_cidrs: drifted_im.clone(),
                snapshot_override: Some(snap.clone()),
                ..Default::default()
            })
            .await;
        assert!(
            out_l2.applied && !out_l2.rejected && out_l2.level == ReloadLevel::L2HotReload,
            "IM /24 cache drift must NOT deadlock L2 failover reload; got: {:?}",
            out_l2
        );
        let excl_after_l2 =
            read_live_tun_route_exclude_from_path(&coordinator.runtime_yaml_path()).unwrap();
        assert_eq!(
            excl_after_l2, baseline_excl,
            "deferred L2 reload must preserve live tun.route-exclude-address intact"
        );

        // 2b (v0.3.27): Reconciling the deferred route-exclude diff with `force: false` and
        //    `defer_relay_route_exclude_l3: false` MUST detect the compiled YAML diff BEFORE
        //    `skipped_unchanged` and escalate to L3CoreRestart (without needing `force: true`),
        //    whereas keeping `defer_relay_route_exclude_l3: true` stays cleanly deduplicated.
        let out_reconcile_non_force = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: false,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                extra_tun_route_exclude_cidrs: drifted_im.clone(),
                defer_relay_route_exclude_l3: false,
                snapshot_override: Some(snap.clone()),
                ..Default::default()
            })
            .await;
        assert!(
            !out_reconcile_non_force.skipped_unchanged
                && out_reconcile_non_force.rejected
                && out_reconcile_non_force.level == ReloadLevel::L3CoreRestart,
            "non-forced explicit reconcile (defer=false) must escalate to L3 instead of unchanged; got: {:?}",
            out_reconcile_non_force
        );

        // 3. Negative (explicit IM refresh button): `defer_relay_route_exclude_l3 = false` still
        //    escalates to L3CoreRestart when `allow_l3_restart = false`.
        let out_explicit_refresh = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                extra_tun_route_exclude_cidrs: drifted_im.clone(),
                defer_relay_route_exclude_l3: false,
                snapshot_override: Some(snap.clone()),
                ..Default::default()
            })
            .await;
        assert!(
            out_explicit_refresh.rejected
                && out_explicit_refresh.level == ReloadLevel::L3CoreRestart,
            "explicit IM refresh with defer=false must still require L3; got: {:?}",
            out_explicit_refresh
        );

        // 4. Negative (user manually disables `bypass_domestic_im_tun`): MUST still require L3.
        cfg.tun.bypass_domestic_im_tun = false;
        save(&paths, &cfg).unwrap();
        let out_toggle_off = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                extra_tun_route_exclude_cidrs: Vec::new(),
                snapshot_override: Some(snap.clone()),
                ..Default::default()
            })
            .await;
        assert!(
            out_toggle_off.rejected && out_toggle_off.level == ReloadLevel::L3CoreRestart,
            "manual bypass_domestic_im_tun toggle must still require L3; got: {:?}",
            out_toggle_off
        );

        // 5. Negative (user manually adds a public /24 into `cfg.tun.route_exclude_addresses`):
        //    MUST still require L3 even with `bypass_domestic_im_tun = true`.
        cfg.tun.bypass_domestic_im_tun = true;
        cfg.tun.route_exclude_addresses = vec![manual_slash24];
        save(&paths, &cfg).unwrap();
        let out_manual_slash24 = coordinator
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                extra_tun_route_exclude_cidrs: initial_im,
                snapshot_override: Some(snap),
                ..Default::default()
            })
            .await;
        assert!(
            out_manual_slash24.rejected && out_manual_slash24.level == ReloadLevel::L3CoreRestart,
            "manual user public /24 exclude must still require L3; got: {:?}",
            out_manual_slash24
        );

        // 6. Negative (stateless CLI `prev_cfg = None`): enabling IM bypass from 0 live IM /24
        //    entries to 1+ IM /24 entries MUST NOT be deferred as L2.
        let mut fresh_cfg = AppConfig::default();
        fresh_cfg.tun.enabled = true;
        fresh_cfg.tun.auto_route = true;
        fresh_cfg.tun.bypass_domestic_im_tun = true;
        fresh_cfg.rules_override.domestic_direct_enabled = true;
        fresh_cfg.rules_override.custom_rules_only = false;
        let base_only = build_tun_route_exclude_addresses_with_all_extras(
            &[&fresh_cfg.dns.fake_ip_range],
            &[],
            &[],
            &[],
        );
        let mut with_new_im = base_only.clone();
        with_new_im.push(im_keep_a.clone());
        assert!(
            !is_relay_only_tun_route_exclude_diff(
                &fresh_cfg,
                None,
                std::slice::from_ref(&im_keep_a),
                &base_only,
                &with_new_im,
            ),
            "stateless CLI enabling IM bypass from 0 live IM entries must require L3"
        );
        // Conversely, when live core already had IM /24 entries and 1 aged out, stateless CLI
        // allows L2 deferral.
        let mut with_two_im = with_new_im.clone();
        with_two_im.push(im_aged_out);
        assert!(
            is_relay_only_tun_route_exclude_diff(
                &fresh_cfg,
                None,
                std::slice::from_ref(&im_keep_a),
                &with_two_im,
                &with_new_im,
            ),
            "stateless CLI with aged-out IM /24 must allow L2 deferral"
        );

        // 7. Negative (user deletes a previously configured manual CN `/24` exclude):
        //    authoritative `tun-route-exclude-applied.json` MUST catch the deletion and require L3,
        //    even when `prev_cfg_synthesized_from_runtime = true` (stateless CLI reload) and IM
        //    bypass is enabled!
        let paths_manual = temp_paths("tun-im-delete-manual");
        let manual_cn_slash24 = format!("{}.{}.{}.0/24", 119u8, 29u8, 29u8);
        let mut cfg_with_manual = AppConfig::default();
        cfg_with_manual.tun.enabled = true;
        cfg_with_manual.tun.auto_route = true;
        cfg_with_manual.tun.bypass_domestic_im_tun = true;
        cfg_with_manual.rules_override.domestic_direct_enabled = true;
        cfg_with_manual.rules_override.custom_rules_only = false;
        cfg_with_manual.tun.route_exclude_addresses = vec![manual_cn_slash24.clone()];
        save(&paths_manual, &cfg_with_manual).unwrap();
        let seed_coord = HotReloadCoordinator::new(paths_manual.clone(), Arc::clone(&adapter));
        let out_seed_manual = seed_coord
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                allow_l3_restart: true,
                allow_tun: true,
                extra_tun_route_exclude_cidrs: vec![im_keep_a.clone()],
                snapshot_override: Some(DiskReloadSnapshot::default()),
                ..Default::default()
            })
            .await;
        assert!(
            out_seed_manual.applied && !out_seed_manual.rejected,
            "seed manual failed: {:?}",
            out_seed_manual.error
        );

        // Now delete the manual CN `/24` and simulate a stateless CLI reload with synthesized baseline.
        cfg_with_manual.tun.route_exclude_addresses.clear();
        save(&paths_manual, &cfg_with_manual).unwrap();
        let cli_coord = HotReloadCoordinator::new(paths_manual.clone(), Arc::clone(&adapter));
        let seeded_ports = AllocatedPorts {
            bind_host: "127.0.0.1".to_string(),
            mixed_port: cfg_with_manual.mixed_port,
            controller_port: cfg_with_manual.controller_port,
            dns_port: cfg_with_manual.dns_listen_port,
            shifted: Vec::new(),
        };
        cli_coord
            .seed_active_state(
                cfg_with_manual.clone(),
                String::new(),
                seeded_ports,
                "secret".to_string(),
            )
            .await;
        let out_delete_manual = cli_coord
            .apply_disk_reload(DiskReloadOptions {
                force: true,
                verify_with_binary: false,
                allow_l3_restart: false,
                allow_tun: true,
                extra_tun_route_exclude_cidrs: vec![im_keep_a.clone()],
                prev_cfg_synthesized_from_runtime: true,
                snapshot_override: Some(DiskReloadSnapshot::default()),
                ..Default::default()
            })
            .await;
        assert!(
            out_delete_manual.rejected && out_delete_manual.level == ReloadLevel::L3CoreRestart,
            "deleting a manual CN /24 must trigger L3 even in stateless CLI reload; got: {:?}",
            out_delete_manual
        );
        let _ = std::fs::remove_dir_all(&paths_manual.root_data_dir);

        // 8. Negative (removing explicit override or changing auto_route): MUST return false.
        let mut prev_override_cfg = fresh_cfg.clone();
        prev_override_cfg.rules_override.inline_override_yaml =
            Some("tun:\n  route-exclude-address:\n    - 192.168.0.0/16\n".to_string());
        assert!(
            !is_relay_only_tun_route_exclude_diff(
                &fresh_cfg,
                Some(&prev_override_cfg),
                std::slice::from_ref(&im_keep_a),
                &with_two_im,
                &with_new_im,
            ),
            "removing explicit override YAML must require L3"
        );
        let mut merge_path_cfg = fresh_cfg.clone();
        merge_path_cfg.rules_override.override_merge_path = Some("custom-override.yaml".into());
        assert!(
            !is_relay_only_tun_route_exclude_diff(
                &merge_path_cfg,
                Some(&fresh_cfg),
                std::slice::from_ref(&im_keep_a),
                &with_two_im,
                &with_new_im,
            ),
            "non-empty override_merge_path must require L3"
        );

        let _ = std::fs::remove_dir_all(&paths.root_data_dir);
    }

    #[test]
    fn cloudflare_tunnel_cidrs_allow_oneway_l2_upgrade_and_reject_unexpected_removal() {
        let mut cfg = AppConfig::default();
        cfg.tun.enabled = true;
        cfg.tun.auto_route = true;
        cfg.tun.bypass_domestic_im_tun = false;

        let next_full = build_tun_route_exclude_addresses_with_all_extras(
            &[&cfg.dns.fake_ip_range],
            &[],
            &cfg.tun.route_exclude_addresses,
            &[],
        );
        assert!(next_full.iter().any(|c| c == "198.41.192.0/24"));
        assert!(next_full.iter().any(|c| c == "198.41.200.0/24"));

        // Pre-v0.3.30 live core without built-in cloudflared CIDRs -> one-way addition is L2-safe
        // both WITHOUT `applied_meta` and WITH `applied_meta`.
        let prev_legacy: Vec<String> = next_full
            .iter()
            .filter(|c| !TUN_CLOUDFLARE_TUNNEL_ROUTE_EXCLUDE_CIDRS.contains(&c.as_str()))
            .cloned()
            .collect();
        assert!(
            is_relay_only_tun_route_exclude_diff(&cfg, Some(&cfg), &[], &prev_legacy, &next_full),
            "one-way cloudflared CIDR upgrade without applied_meta must allow L2 deferral"
        );
        assert!(
            is_relay_only_tun_route_exclude_diff(&cfg, None, &[], &prev_legacy, &next_full),
            "stateless CLI one-way cloudflared CIDR upgrade without applied_meta must allow L2 deferral"
        );
        let meta = build_applied_tun_route_exclude_meta("sha-legacy", &cfg, &[]);
        assert!(
            is_relay_only_tun_route_exclude_diff_with_meta(
                &cfg,
                None,
                Some(&meta),
                None,
                &[],
                &prev_legacy,
                &next_full,
            ),
            "one-way cloudflared CIDR upgrade with applied_meta must allow L2 deferral"
        );

        // Negative: removing cloudflared CIDRs (next lacks them while prev has them) MUST be rejected!
        assert!(
            !is_relay_only_tun_route_exclude_diff(&cfg, Some(&cfg), &[], &next_full, &prev_legacy),
            "unexpected removal of cloudflared CIDRs without applied_meta must require L3"
        );
        assert!(
            !is_relay_only_tun_route_exclude_diff_with_meta(
                &cfg,
                None,
                Some(&meta),
                None,
                &[],
                &next_full,
                &prev_legacy,
            ),
            "unexpected removal of cloudflared CIDRs with applied_meta must require L3"
        );

        // Negative: missing a standard private LAN CIDR in prev_excl must STILL require L3.
        let prev_missing_lan: Vec<String> = prev_legacy
            .iter()
            .filter(|c| c.as_str() != "192.168.0.0/16")
            .cloned()
            .collect();
        assert!(
            !is_relay_only_tun_route_exclude_diff(
                &cfg,
                Some(&cfg),
                &[],
                &prev_missing_lan,
                &next_full,
            ),
            "missing private LAN baseline CIDR in prev_excl must still require L3"
        );
    }

    #[test]
    fn compute_snapshot_fingerprint_reflects_tested_relay_hosts_changes() {
        let snap = DiskReloadSnapshot::default();
        let empty_filtered = HashMap::new();
        let aff_unfalsified = HashMap::from([(
            "198.51.100.170".to_string(),
            HostRelayAffinity {
                host_key: "198.51.100.170".to_string(),
                relay_ids: vec!["r-cm".to_string()],
                tested_relay_hosts: vec!["198.51.100.20".to_string()],
                updated_at: "2026-12-31T00:00:00Z".to_string(),
            },
        )]);
        let aff_falsified = HashMap::from([(
            "198.51.100.170".to_string(),
            HostRelayAffinity {
                host_key: "198.51.100.170".to_string(),
                relay_ids: vec!["r-cm".to_string()],
                tested_relay_hosts: vec![
                    "198.51.100.20".to_string(),
                    "203.0.113.10".to_string(),
                ],
                updated_at: "2026-12-31T00:00:00Z".to_string(),
            },
        )]);
        let fp1 = compute_snapshot_fingerprint(&snap, &aff_unfalsified, &[], &[], &[], &empty_filtered);
        let fp2 = compute_snapshot_fingerprint(&snap, &aff_falsified, &[], &[], &[], &empty_filtered);
        assert_ne!(
            fp1, fp2,
            "tested_relay_hosts mutation must change snapshot fingerprint to prevent false unchanged skips"
        );
    }
}
