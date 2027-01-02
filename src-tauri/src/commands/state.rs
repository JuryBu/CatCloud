use std::collections::HashMap;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::time::Duration;
use std::time::Instant;
use catcloud_core::config;
use catcloud_core::core_adapter::binary_resolver::mihomo_binary_name;
#[cfg(target_os = "windows")]
use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary_with_exe_dir;
use catcloud_core::core_adapter::config_compiler::PreAccelTransportDiagnostics;
use catcloud_core::core_adapter::hot_reload::HotReloadCoordinator;
use catcloud_core::core_adapter::mihomo::MihomoAdapter;
use catcloud_core::core_adapter::stream_client::CoreTelemetryStore;
use catcloud_core::core_adapter::stream_client::MihomoStreamClient;
use catcloud_core::core_adapter::stream_client::StreamSessionHandle;
use catcloud_core::core_adapter::CoreLogLine;
use catcloud_core::core_adapter::CoreRuntimeStatus;
use catcloud_core::core_adapter::DnsTlsDiagnostics;
use catcloud_core::core_adapter::TunServiceSnapshot;
use catcloud_core::core_adapter::TunServiceStatus;
use catcloud_core::core_adapter::analyze_dns_tls_diagnostics_from_log_file;
#[cfg(target_os = "windows")]
use catcloud_core::core_adapter::probe_tun_service_snapshot;
use catcloud_core::models::AppConfig;
use catcloud_core::models::CoreLogLevel;
use catcloud_core::models::GlobalPreAccelScope;
use catcloud_core::models::MemoryLimitTier;
use catcloud_core::models::MultiGroup;
use catcloud_core::models::PersonalizationConfig;
use catcloud_core::models::PreAccelConfig;
use catcloud_core::models::PreAccelDispatchStrategy;
use catcloud_core::models::PreAccelLbStrategy;
use catcloud_core::models::ProbeSnapshot;
use catcloud_core::models::ProxyMode;
use catcloud_core::models::ThemeDaySchedule;
use catcloud_core::models::ThemeMode;
use catcloud_core::models::TrayIconMode;
use catcloud_core::models::TunStackMode;
use catcloud_core::models::UpdateApplyMode;
use catcloud_core::models::UpdateConfig;
use catcloud_core::models::normalize_ui_language;
use catcloud_core::platform::default_platform;
use catcloud_core::preaccel::campus::CampusBypassTracker;
use catcloud_core::preaccel::global_tunnel::GlobalPreAccelManager;
use catcloud_core::preaccel::global_tunnel::GlobalPreAccelStatus;
use catcloud_core::process_guard::JobGuard;
use catcloud_core::storage::Storage;
use catcloud_core::strategy::health_pool::GroupSelectionOriginRecord;
use catcloud_core::strategy::health_pool::NodeHealthHintDto;
use catcloud_core::strategy::health_pool::NodeHealthPool;
use catcloud_core::strategy::health_pool::RuntimeDualHealth;
use catcloud_core::strategy::health_pool::WatchdogCooldownNodeEntry;
use catcloud_core::strategy::health_pool::WatchdogDecisionEvent;
use catcloud_core::strategy::health_pool::WatchdogGroupBackoffEntry;
use catcloud_core::strategy::health_pool::WatchdogStateSnapshot;
use catcloud_core::strategy::health_pool::read_watchdog_state_snapshot;
use catcloud_core::strategy::health_pool::write_watchdog_state_snapshot;
use catcloud_core::subscription::live_capture::LiveCaptureManager;
use catcloud_core::subscription::AdapterCooldownGuard;
use catcloud_core::AppPaths;
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use crate::app_log;
use crate::app_log::APP_EVENT_PREFIX;
use crate::app_log::RotatingAppLogger;
use crate::lan_sync::LanSyncManager;
use crate::shortcuts::ShortcutBindings;

pub(in crate::commands) mod routing;
mod routing_relay_paths;

use routing::RoutingPublication;

pub const EVENT_TRAFFIC: &str = "catcloud://traffic";

pub const EVENT_RUNTIME: &str = "catcloud://runtime";

pub const EVENT_CORE_LOG: &str = "catcloud://core-log";

pub const EVENT_PROBE_PROGRESS: &str = "catcloud://probe-progress";

pub const EVENT_TUN_NEEDS_ADMIN: &str = "catcloud://tun-needs-admin";

pub const EVENT_STRATEGY_SWITCH: &str = "catcloud://strategy-switch";

pub const EVENT_CONFIG_UPDATED: &str = "catcloud://config-updated";

pub const EVENT_UPDATE_READY: &str = "catcloud://update-ready";

pub const EVENT_GROUPS_UPDATED: &str = "catcloud://groups-updated";

pub const EVENT_RELAYS_UPDATED: &str = "catcloud://relays-updated";

pub const EVENT_NODES_UPDATED: &str = "catcloud://nodes-updated";

pub const EVENT_SUBSCRIPTIONS_UPDATED: &str = "catcloud://subscriptions-updated";

pub const EVENT_NAVIGATE: &str = "catcloud://navigate";

pub const EVENT_ACCOUNT_GUARD: &str = "catcloud://account-guard";


pub const NO_ENABLED_RELAY_ERROR: &str = "NO_ENABLED_RELAY: 请先添加并启用至少一条国内提速线路";

/// Short cache TTL for probing Windows `CatCloudHelperService` without blocking tray rendering.
pub const TUN_SERVICE_SNAPSHOT_TTL: Duration = Duration::from_secs(2);

/// Shared TTL (10 minutes) for cross-module batch soft-hold (`RelayBatchSoftHoldState`), ensuring
/// `ctrl.rs` (including latency-only failover triggers) and `preaccel_guard` Subcase 3c enforce
/// the exact same blind-switch protection window.
pub const RELAY_BATCH_SOFT_HOLD_TTL: Duration = Duration::from_secs(600);


/// Pending expedited domestic relay throughput audit request consumed by `pool_maintenance`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveRelayAuditRequest {
    /// Monotonic sequence number preventing stale `pool_maintenance` completions from clearing a
    /// newer failover/suspect audit request that arrived while benchmarking was in flight.
    pub seq: u64,
    /// Compiled proxy name or relay ID of the active/newly-pinned domestic relay to prioritize.
    pub relay_hint: Option<String>,
    /// Monotonic timestamp when this audit request was recorded.
    pub requested_at: Instant,
    /// True when triggered right after a guard failover into a backup relay (applies a brief
    /// post-switch stabilization delay before probing); false when triggered by live widespread
    /// L1 timeouts over domestic pre-acceleration.
    pub from_backup_pin: bool,
}

/// Short-TTL cross-module soft-hold recorded when a same-batch two-hop throughput audit observes
/// `>= 2` comparable relays all missing bidirectional `>= 3.0 Mbps` while some remained usable
/// (`>= 1.0 Mbps` both ways), preventing `preaccel_guard` Subcase 3c from bypassing `ctrl.rs`'s
/// blind-switch guard into stale unprobed DB caches.
#[derive(Debug, Clone)]
pub struct RelayBatchSoftHoldState {
    pub version: u64,
    pub recorded_at: Instant,
    /// `relay_id -> endpoint_fp` (empty fp means legacy/unscoped membership).
    pub moderate_non_collapsed_relays: HashMap<String, String>,
}

/// Versioned slot wrapping `Option<RelayBatchSoftHoldState>` so even empty-slot transitions carry a
/// monotonic CAS token (`version`), guaranteeing concurrent clears/evictions/updates can NEVER be
/// silently clobbered by a stale batch's final confirm, clear, or rollback.
#[derive(Debug, Clone, Default)]
pub struct RelayBatchSoftHoldSlot {
    pub version: u64,
    pub state: Option<RelayBatchSoftHoldState>,
}

/// Maximum TTL (20 minutes) for a first-round moderate one-way relay dip debounce entry.
/// Older observations expire back to 0 so an isolated dip 30+ minutes ago never merges with a
/// subsequent dip into a false "consecutive 2 rounds confirmed" demotion.
pub const RELAY_MODERATE_DIP_STREAK_TTL: Duration = Duration::from_secs(20 * 60);

/// Direction of a first-round moderate one-way relay throughput dip so opposite-direction
/// glitches (`upload` vs `download`) are tracked independently instead of merging into a false
/// consecutive 2-round confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelayModerateDipStreakDirection {
    #[default]
    Any,
    UpOnly,
    DownOnly,
}

/// Per-relay consecutive moderate one-way low-speed debounce streak bound to endpoint fingerprint,
/// monotonic maintenance batch sequence, monotonic tombstone generation (eliminating
/// `0 -> 1 -> 0` ABA even across lightweight same-endpoint saves), last-update timestamp (20-min
/// TTL expiry), and dip direction (`UpOnly` / `DownOnly`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayModerateDipStreakEntry {
    pub streak: u32,
    pub endpoint_fp: String,
    pub batch_seq: u64,
    pub generation: u64,
    pub updated_at: Instant,
    pub direction: RelayModerateDipStreakDirection,
}

/// Outcome of an atomic `(streak-CAS + SQLite write + health-epoch bump)` transaction executed
/// while the caller holds `storage.lock()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayStreakTxOutcome {
    Committed,
    StreakConflict,
    EndpointRejected,
}

/// Physical-pixel anchor tracked during custom Win32 floating capsule dragging (zero HTCAPTION / Aero Snap).
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub struct CapsuleDragAnchor {
    pub rx: f64,
    pub ry: f64,
    pub offset_x: i32,
    pub offset_y: i32,
    pub width: i32,
    pub height: i32,
}


/// Per-subscription traffic-sync backoff window tracked in memory by `(sub_id, url)`.
#[derive(Debug, Clone, Copy)]
pub struct SubTrafficBackoffEntry {
    pub until: Instant,
    pub direct_only_transient: bool,
}


#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub struct TopologyVersion {
    pub core_session_id: u64,
    pub topology_gen: u64,
    pub route_selection_gen: u64,
}

/// Shared backend state managed by Tauri across commands, tray callbacks, streams, and shortcuts.
pub struct AppState {
    pub paths: AppPaths,
    pub config: RwLock<Arc<AppConfig>>,
    pub storage: Arc<Mutex<Storage>>,
    pub job_guard: Arc<JobGuard>,
    pub global_preaccel: Arc<GlobalPreAccelManager>,
    pub live_capture: Arc<LiveCaptureManager>,
    pub lan_sync: Arc<LanSyncManager>,
    pub refreshing_sub_ids: Mutex<HashSet<String>>,
    pub refreshing_traffic_sub_ids: Mutex<HashSet<String>>,
    pub sub_traffic_wake_notify: Arc<tokio::sync::Notify>,
    pub sub_traffic_backoff: Mutex<HashMap<(String, String), SubTrafficBackoffEntry>>,
    /// URLs replaced on unlocked subscriptions while awaiting an explicit user action
    /// ("Update Nodes" or manual "Refresh Traffic"), preventing background/on-page-visit
    /// traffic probes from burning single-use / burn-after-reading URLs ahead of time.
    pub pending_manual_node_refresh_urls: Mutex<HashMap<String, String>>,
    pub capsule_drag: Mutex<Option<CapsuleDragAnchor>>,
    pub node_health_pool: Arc<RwLock<NodeHealthPool>>,
    pub windivert_installing: Arc<AtomicBool>,
    pub adapter: Arc<MihomoAdapter>,
    pub hot_reload: Arc<HotReloadCoordinator>,
    pub telemetry: Arc<CoreTelemetryStore>,
    pub stream_session: Mutex<Option<StreamSessionHandle>>,
    pub campus_tracker: Mutex<CampusBypassTracker>,
    pub resource_dir: RwLock<Option<PathBuf>>,
    pub cached_runtime: RwLock<CoreRuntimeStatus>,
    pub cached_metrics: RwLock<CachedRealtimeMetrics>,
    pub probe_running: Arc<AtomicBool>,
    pub probe_cancel_tx: Arc<Mutex<Option<tokio::sync::watch::Sender<bool>>>>,
    pub switching_active: Arc<AtomicBool>,
    pub switching_depth: Arc<AtomicUsize>,
    /// Short lock serializing `(switching_depth, switching_active)` transitions inside
    /// `SwitchingActiveGuard` so the last drop and next enter can never interleave and clobber
    /// `switching_active` to `false` while `switching_depth > 0`.
    pub switching_state_lock: Arc<Mutex<()>>,
    pub core_session_gen: Arc<AtomicU64>,
    routing: RwLock<RoutingPublication>,
    pub config_generation: Arc<AtomicU64>,
    pub last_heap_reclaim_at: Mutex<Option<Instant>>,
    pub group_backoff_until: RwLock<HashMap<String, Instant>>,
    pub last_hotkey_bindings: Mutex<Option<ShortcutBindings>>,
    pub adapter_cooldown: Arc<AdapterCooldownGuard>,
    pub shutting_down: Arc<AtomicBool>,
    /// Tracks whether the user/app currently expects the managed proxy core to be running.
    /// Set to `true` after `start_core` / zero-downtime handoff adoption succeeds and `false`
    /// immediately on explicit `stop_core`, allowing `core_supervisor` to distinguish real crashes
    /// from intentional stops with zero race windows.
    pub desired_core_running: Arc<AtomicBool>,
    pub config_transition_lock: Arc<tokio::sync::Mutex<()>>,
    pub core_lifecycle_lock: Arc<tokio::sync::Mutex<()>>,
    pub update_staging_lock: Arc<tokio::sync::Mutex<()>>,
    pub update_download_lock: Arc<tokio::sync::Mutex<()>>,
    pub update_download_cancel: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    pub dismissed_update_prompt_version: RwLock<Option<String>>,
    pub update_apply_in_progress: AtomicBool,
    pub exit_cleanup_done: AtomicBool,
    /// Set to `true` right before exiting for a zero-downtime portable shell swap so final exit
    /// hooks skip core teardown, TUN shutdown, and OS system-proxy removal.
    pub handoff_exit_active: AtomicBool,
    pub system_proxy_lock: Arc<std::sync::Mutex<()>>,
    pub node_proxy_name_map: RwLock<HashMap<String, String>>,
    pub compiled_group_ids: RwLock<Option<HashSet<String>>>,
    pub last_effective_tun_mtu: RwLock<Option<u16>>,
    pub last_log_level: RwLock<CoreLogLevel>,
    pub app_logger: Arc<RotatingAppLogger>,
    pub last_app_error: RwLock<Option<String>>,
    /// Human-readable reason explaining why TUN fell back to system-proxy-only mode (e.g. Wintun
    /// activation failure or address/route collision), surfaced prominently on the home dashboard.
    pub tun_fallback_reason: RwLock<Option<String>>,
    /// Human-readable third-party active proxy TUN conflict summary cached for home UI warnings.
    pub third_party_tun_conflict: RwLock<Option<String>>,
    /// Shared per-group automatic switch cooldown timestamps across watchdog & storm-guard paths.
    pub group_last_auto_switch_at: RwLock<HashMap<String, Instant>>,
    /// Shared per-group `(node_id, switched_at)` timestamp written by ALL automatic switch paths
    /// (`watchdog`, `account_guard`, `pool_maintenance`) so watchdog's 25s rapid bad-backup escape
    /// remains armed immediately after background preaccel return or slow-speed switches.
    pub group_last_auto_switch_into: RwLock<HashMap<String, (String, Instant)>>,
    /// Persisted provenance of each group's active node selection (`AutoFailover` vs `Manual`),
    /// loaded once from `watchdog-state.json` at startup and synced atomically on every transition.
    pub group_selection_origins: RwLock<HashMap<String, GroupSelectionOriginRecord>>,
    /// Monotonic revision assigned under `group_selection_origins.write()` so concurrent disk
    /// writes under `watchdog_snapshot.lock()` never overwrite newer origin state out-of-order.
    group_selection_origins_rev: AtomicU64,
    group_selection_origins_persisted_rev: AtomicU64,
    pub started_at: Instant,
    pub app_started_at: Instant,
    /// In-memory `(was_sys_proxy, was_eff_tun)` takeover combination captured before power-off
    /// (never persisted to disk; cold startup always begins with `None`).
    pub power_off_takeover_memory: Mutex<Option<(bool, bool)>>,
    /// Pending route queued when a tray/background action rebuilds the main window from windowless mode.
    pub pending_nav: Mutex<Option<String>>,
    /// Cached `(modified_ms, file_len, tail_bytes, diagnostics)` for `catcloud.log` DNS/TLS health scan.
    pub dns_tls_log_cache: Mutex<Option<(u128, u64, usize, DnsTlsDiagnostics)>>,
    /// Short-TTL (2s) cached snapshot of Windows `CatCloudHelperService` status & binary compatibility.
    pub tun_service_snapshot_cache: Mutex<Option<(TunServiceSnapshot, Instant)>>,
    /// Atomic re-entrancy guard preventing concurrent elevated UAC install/sync/uninstall operations.
    pub tun_service_op_in_progress: AtomicBool,
    /// Real-time Mihomo dial-error burst tracker that wakes the group watchdog on session storms.
    pub session_storm_tracker: Mutex<crate::watchdog::SessionStormTracker>,
    pub(crate) chain_runtime: crate::watchdog::ChainRuntime,
    /// Consecutive moderate one-way low-speed streak per domestic pre-accel relay ID
    /// (`1.0 <= weak < 3.0 Mbps` while `strong >= 3.0 Mbps`), bound to endpoint fingerprint,
    /// batch seq, and monotonic tombstone generation.
    pub relay_low_down_streaks: Mutex<HashMap<String, RelayModerateDipStreakEntry>>,
    pub relay_low_down_streak_gen: AtomicU64,
    /// Monotonic publication epoch incremented on every substantive domestic relay health,
    /// throughput, debounce, or runtime hard-fault publication (shared with `ChainRuntime` so
    /// runtime `relay.write()` updates bump it inside the same lock) so local selection commits and
    /// controller dispatches share a linearizable health version with background maintenance.
    pub preaccel_health_publish_epoch: Arc<AtomicU64>,
    /// Per-relay monotonic in-process metric generation `(throughput_ver, rtt_ver)` updated inside
    /// `storage.lock()` on every domestic relay DB write so background maintenance catches same-value
    /// ABA observations in addition to value-signature comparison.
    pub relay_health_row_versions: Mutex<HashMap<String, (u64, u64)>>,
    /// Timestamp of the last automatic domestic pre-acceleration relay switch or smooth return,
    /// enforcing a cooldown window so smooth higher-priority return never ping-pongs.
    pub preaccel_auto_switch_cooldown_at: Mutex<Option<Instant>>,
    /// True ONLY when the current `cfg.preaccel.active_relay_id` was written by automatic
    /// failover away from a higher-priority relay (`maybe_auto_failover_*`); explicit user
    /// selections (`select_preaccel_relay`, `reorder_preaccel_relays`, `failover_preaccel`, and
    /// external CLI/config reload changes) reset this to `false` so smooth return NEVER overrides
    /// intentional user relay choices.
    pub preaccel_active_relay_is_auto_failover: AtomicBool,
    /// Monotonic counter incremented on every background domestic relay throughput maintenance
    /// batch so `preaccel_high_priority_healthy_streaks` enforces strict consecutive-batch bounds.
    pub preaccel_maint_batch_seq: AtomicU64,
    /// Consecutive bidirectional full-health (`>= 6.0 Mbps` both ways, non-debouncing) background
    /// benchmark streak per domestic pre-acceleration relay ID, bound to endpoint fingerprint,
    /// timestamp, and batch sequence to gate smooth P1 recovery return.
    pub preaccel_high_priority_healthy_streaks: Mutex<HashMap<String, PreAccelHealthyStreakEntry>>,
    /// Monotonic ownership sequence shared between manual user/CLI pin-clear requests and
    /// `preaccel_guard` automatic DIRECT/pin commitments so delayed clear signals from an earlier
    /// operation can NEVER erase newer automatic recovery ownership, while a newer manual selection
    /// always overrides older guard decisions.
    pub preaccel_guard_ownership_seq: AtomicU64,
    /// Monotonic high-water sequence of the latest explicit user/CLI `request_preaccel_guard_clear_pin()`
    /// call (allocated INSIDE `preaccel_guard_clear_pin_requested.lock()` so sequence assignment and
    /// slot publication can never reorder). All guard ownership commit & deferred handoff gates
    /// compare against this atomic floor using the guard's own single-threaded `ownership_seq`
    /// baseline — never a shared counter that a concurrent manual choice could pre-elevate.
    pub preaccel_guard_last_manual_clear_seq: AtomicU64,
    /// Monotonic counter incremented INSIDE `routing.write()` on every `begin_routing_transition()`
    /// so drain fences atomically detect even a complete `begin_routing_transition() -> RoutingUpdate::Unchanged`
    /// cycle occurring strictly between two point-in-time checks.
    pub routing_transition_seq: AtomicU64,
    /// One-shot signal telling `preaccel_guard` to clear its in-memory single-relay emergency pin
    /// and E2E blackhole map after an explicit user/CLI domestic relay selection, carrying BOTH
    /// `(req_ownership_seq, req_core_session_id)` captured at request time.
    pub preaccel_guard_clear_pin_requested: Mutex<Option<(u64, u64)>>,
    /// Active grace records after zero-disruption smooth returns (`P2 -> P1`) scoped by
    /// `core_session_id` so concurrent/chained smooth returns never overwrite an earlier active
    /// grace record and `preaccel_guard`'s `Hold` ticks preserve healthy draining streams.
    pub preaccel_smooth_return_grace: Mutex<Vec<PreAccelSmoothReturnGrace>>,
    pub preaccel_smooth_return_grace_next_id: AtomicU64,
    pub preaccel_smooth_return_grace_max_session_id: AtomicU64,
    /// Per-`(exit_entry_host:port | "*", relay_id@7-col-fp)` exponential-backoff return inhibition
    /// table populated when cross-cloud A/B E2E confirms a relay blackholes a specific physical
    /// entry target while another relay succeeds, OR when sustained single-hop high latency on a
    /// domestic relay itself triggers global (`"*"`) return inhibition. Prevents
    /// `RestoreAutoFallback` (after 10m TTL or 120s cooldown) and smooth return from repeatedly
    /// bouncing back onto a flaky/rate-limiting relay, while immediately allowing return once the
    /// inhibition expires, the active route switches away (for per-exit entries), the relay is
    /// edited/deleted, or the user/CLI manually selects a relay.
    pub preaccel_exit_relay_inhibit:
        Mutex<HashMap<(String, String), PreAccelExitRelayInhibitEntry>>,
    /// Ordered happens-before barrier between `preaccel_guard` Hold zombie-close chunks (read lock,
    /// covering at most 8 loopback DELETEs) and smooth-return grace publication (brief write lock
    /// acquired and released strictly BEFORE dispatching L2 reload, never held across L2 `.await`),
    /// guaranteeing no late Hold DELETE from an earlier chunk can land after smooth return activates.
    pub preaccel_hold_drain_barrier: tokio::sync::RwLock<()>,
    /// Short-TTL cross-module soft-hold recorded when a multi-relay throughput batch measured
    /// `>= 2` comparable two-hop relays with ZERO bidirectional `>= 3.0 Mbps` results: prevents
    /// `preaccel_guard` Subcase 3c from bypassing `ctrl.rs`'s blind-switch guard onto an unprobed
    /// stale-healthy backup while the active relay remains non-collapsed (`>= 1.0 Mbps` both ways).
    pub relay_batch_soft_hold: Mutex<RelayBatchSoftHoldSlot>,
    pub relay_batch_soft_hold_seq: AtomicU64,
    /// Coalesced flag signaling `pool_maintenance` to accelerate a real domestic relay speed
    /// re-probe (e.g. when every enabled relay is currently flagged throughput-degraded or an
    /// E2E blackhole failover left no non-degraded relays, breaking the 30-minute deadlock).
    pub fast_relay_recovery_requested: AtomicBool,
    /// Pending expedited domestic-relay suspect-E2E verification request (with TTL & optional
    /// route hint) preserved across transient high-throughput or 180s rate-limit deferrals until
    /// actually executed or expired.
    pub preaccel_suspect_e2e_pending: Mutex<Option<PendingPreAccelSuspectE2e>>,
    /// Single-mutex linearized `(epoch, pending_epoch)` state for domestic relay health rechecks,
    /// ensuring manual selection epoch bumps, dequeues, and in-flight re-queues never drop newer
    /// signals or re-inject stale pre-selection rechecks.
    pub preaccel_health_recheck: Mutex<PreAccelHealthRecheckState>,
    /// Pending expedited active-relay throughput audit request raised either right after
    /// `preaccel_guard` / `cross_cloud` fails over onto a backup relay (catching green-204
    /// throughput-collapsed backups within ~90–120s instead of 30 minutes) or when `account_guard`
    /// observes widespread channel-level L1 timeouts over domestic pre-acceleration.
    pub active_relay_audit_request: Mutex<Option<ActiveRelayAuditRequest>>,
    /// Monotonic sequence counter for `active_relay_audit_request` (prevents TOCTOU clear races).
    pub active_relay_audit_seq: AtomicU64,
    /// Pending active-node L1 TLS-stall blackhole alerts (`group_id -> active_node_id`) raised by
    /// `account_guard` for consumption by the multi-group `watchdog`.
    pub l1_stall_alerts: Mutex<HashMap<String, String>>,
    /// Separate bounded fast-verify queue raised on strict round-1 L0+L1+standby corroboration:
    /// wakes `watchdog` to run a live dual-204 check on the active node WITHOUT inheriting the
    /// legacy `l1_stall_alerts` override that can switch even when dual-204 is `FullHealthy`.
    pub l1_verify_only_alerts: Mutex<HashMap<String, L1VerifyOnlyAlert>>,
    /// Bounded non-blocking channel (capacity 32) for hot-path expedited single-subscription
    /// traffic metadata checks (never blocks watchdog/account-guard paths).
    pub expedited_sub_traffic_tx: tokio::sync::mpsc::Sender<ExpeditedSubTrafficHint>,
    pub expedited_sub_traffic_rx: Mutex<Option<tokio::sync::mpsc::Receiver<ExpeditedSubTrafficHint>>>,
    /// Event-driven wakeup signal allowing `telemetry_loop` and `account_guard` to alert `watchdog` immediately.
    pub watchdog_wake_notify: Arc<tokio::sync::Notify>,
    /// Coalesced flag signaling `watchdog` that subscription availability or chain-ref state changed
    /// so its next wake executes Step 0 proactive avoidance even without a dial storm.
    pub watchdog_sub_reconcile_pending: AtomicBool,
    /// Atomic re-entrancy guard preventing overlapping background `:443` entry-IP geo refreshes.
    pub entry_geo_refreshing: Arc<AtomicBool>,
    /// Coalesced follow-up flag so concurrent subscription refreshes never drop newly added `:443` nodes.
    pub entry_geo_pending: Arc<AtomicBool>,
    pub entry_geo_pending_force: Arc<AtomicBool>,
    /// Process-wide mutex ensuring at most one `IsolatedProbeCore` runs at any moment across
    /// batch speed tests, pre-accel benchmarks, runtime account guard, and pre-switch verification.
    pub isolated_probe_lock: Arc<tokio::sync::Mutex<()>>,
    /// Runtime AI account-protection guard coordination primitives and live status snapshot.
    pub account_guard_running: Arc<AtomicBool>,
    pub account_guard_manual_pending: Arc<AtomicBool>,
    pub account_guard_wake_notify: Arc<tokio::sync::Notify>,
    pub account_guard_cancel_tx: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    /// Separate cancellation slot for low-priority background `pool_maintenance` L2 probes so
    /// higher-priority `account_guard`, `watchdog` pre-switch verification, and manual probes can
    /// preempt it immediately without colliding with `account_guard_cancel_tx`.
    pub pool_maintenance_cancel_tx: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    pub account_guard_round_tx: tokio::sync::watch::Sender<u64>,
    pub account_guard_manual_waiters:
        Mutex<Vec<tokio::sync::oneshot::Sender<Result<AccountGuardStatusDto, String>>>>,
    pub account_guard_status: RwLock<AccountGuardStatusDto>,
    /// Shared `watchdog-state.json` snapshot & anti-ping-pong switch-out cooldowns coordinated
    /// across both `watchdog` and `account_guard` to prevent concurrent file clobbering.
    pub watchdog_snapshot: Mutex<Option<WatchdogStateSnapshot>>,
    pub recently_switched_out_until: RwLock<HashMap<(String, String), Instant>>,
    /// Group-scoped in-memory 10-minute soft avoidance for nodes recently departed due to
    /// failover faults/storms (never persisted to SQLite; never hard-blocks escape when all
    /// candidates are avoided; cleared immediately on user manual selection).
    pub recent_failover_departures_until: RwLock<HashMap<(String, String), Instant>>,
    /// Group+node-scoped recent 1st-strike silent-drop observation anchored to the exact
    /// `TopologyVersion` on which it was observed, allowing `account_guard` to corroborate a
    /// subsequent single-node channel-level L1 timeout without waiting 3 full backoff rounds.
    pub recent_silent_drop_first_strikes:
        RwLock<HashMap<(String, String), (TopologyVersion, Instant)>>,
    /// Session-locked domestic IM TUN bypass `/24` CIDRs active for the current running core.
    /// Updated on core start/restart, explicit user refresh, or L3-permitted config reload so
    /// background cache updates never accidentally escalate routine L2 hot reloads to L3.
    pub active_im_bypass_cidrs: RwLock<Vec<String>>,
    /// In-memory L2 throughput degradation hints published by background pool maintenance for
    /// primary active nodes whose upload degraded below healthy comfort levels yet stayed above
    /// the severe `< 2.5 Mbps` hard threshold. Used strictly as read-only corroboration for
    /// chronic-degradation watchdog evaluation (zero direct switch authority).
    pub active_l2_degradation_hints: RwLock<HashMap<String, ActiveL2DegradationHint>>,
    /// Per-group monotonic fence bumped ONLY when `account_guard` externally reconciles a live
    /// kernel selector change into SQLite. Consumed by `watchdog`'s silent-drop sampler to drop
    /// stale pre-reconciliation baselines/tickets strictly for THAT group without suppressing
    /// unrelated groups globally.
    pub group_external_reconcile_generations: RwLock<HashMap<String, u64>>,
    /// Scoped manual close tickets (`close_connection` / `close_group_connections`) used by
    /// `SilentDropDetector` to discount ONLY explicitly targeted connections or groups without
    /// triggering a 30-second global grace window that would blind primary-group silent drops.
    pub targeted_manual_close_tickets: Mutex<Vec<TargetedManualCloseTicket>>,
    pub targeted_manual_close_next_id: AtomicU64,
}

/// Read-only in-memory L2 throughput degradation hint for an active exit node.
#[derive(Debug, Clone, Copy)]
pub struct ActiveL2DegradationHint {
    pub up_mbps: Option<f64>,
    pub down_mbps: Option<f64>,
    pub measured_at: Instant,
}


/// Bounded per-relay consecutive bidirectional full-health streak metadata for smooth higher-
/// priority domestic relay return.
#[derive(Debug, Clone)]
pub struct PreAccelHealthyStreakEntry {
    pub streak: u32,
    pub last_updated_at: Instant,
    pub last_batch_seq: u64,
    pub endpoint_fingerprint: String,
    pub skipped_ref_fault_batches: u8,
}

/// Active grace window recorded after a zero-disruption smooth return or graceful mild-degradation
/// failover (`departed -> new`) so `preaccel_guard` `Hold` ticks preserve live streams still
/// draining on `departed_relay_name`.
#[derive(Debug, Clone)]
pub struct PreAccelSmoothReturnGrace {
    pub id: u64,
    pub core_session_id: u64,
    pub departed_relay_name: String,
    pub new_relay_name: String,
    pub started_at: Instant,
    pub grace_duration: Duration,
    /// Absolute expiry deadline (`started_at + grace_duration`) kept explicit so overlapping
    /// reservations never silently extend an earlier confirmed 30-minute window's absolute deadline.
    pub expires_at: Instant,
    /// True when this grace window protects a moderately degraded relay departed via graceful
    /// failover (bounded 5 min window; sustained `>= 120ms` or extreme `>= 500ms` latency also
    /// breaks through immediately in addition to timeout / blackhole / `< 1.0 Mbps` collapse).
    pub is_soft_degraded_failover: bool,
    /// `false` while pre-reserved ahead of an in-flight route switch (`L2 reload` / `PUT`);
    /// transitions to `true` once the departure is confirmed on the live controller.
    /// Asynchronous `Hold` ticks observing the pre-switch active route MUST NOT retire
    /// `is_confirmed == false` reservations before the switch finishes.
    pub is_confirmed: bool,
}

/// Per-`(exit_entry_host:port | "*", relay_id@7-col-fp)` return inhibition backoff entry.
#[derive(Debug, Clone, Copy)]
pub struct PreAccelExitRelayInhibitEntry {
    pub strikes: u32,
    pub last_hit_at: Instant,
    pub inhibit_until: Instant,
}

/// Wildcard exit-entry key representing global (exit-independent) domestic relay return inhibition
/// triggered by sustained single-hop high latency on the domestic relay itself.
pub const PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY: &str = "*";
/// Sliding window for escalating repeated return inhibitions on the same `(entry_key, relay)` pair (3h).
pub const PREACCEL_EXIT_RELAY_INHIBIT_WINDOW: Duration = Duration::from_secs(3 * 3600);
/// 1st return inhibition duration (20 min).
pub const PREACCEL_EXIT_RELAY_INHIBIT_STEP1: Duration = Duration::from_secs(20 * 60);
/// 2nd return inhibition duration within 3h (60 min).
pub const PREACCEL_EXIT_RELAY_INHIBIT_STEP2: Duration = Duration::from_secs(60 * 60);
/// 3rd+ return inhibition duration within 3h (180 min cap).
pub const PREACCEL_EXIT_RELAY_INHIBIT_STEP3: Duration = Duration::from_secs(180 * 60);
/// Maximum number of `(entry_key, relay_dial_key)` entries retained in memory.
pub const PREACCEL_EXIT_RELAY_INHIBIT_MAX_ENTRIES: usize = 256;

/// Bounded round-1 fast-verify hint raised by `account_guard` when L0 explicitly failed on the
/// channel, all required L1 services hit strict channel timeouts, and an independent same-batch
/// standby passed clean. Unlike legacy `l1_stall_alerts`, this ONLY wakes watchdog to dual-probe
/// the active node and recovers strictly if live dual-204 is still `TotalFailure`.
#[derive(Debug, Clone)]
pub struct L1VerifyOnlyAlert {
    pub group_id: String,
    pub active_node_id: String,
    pub routing_version: TopologyVersion,
    pub local_network_epoch: u64,
    pub observed_at: Instant,
    pub expires_at: Instant,
}

/// Non-blocking hint telling the dedicated concurrency-1 background worker to check a single
/// subscription's official traffic metadata via conservative `HEAD`.
#[derive(Debug, Clone)]
pub struct ExpeditedSubTrafficHint {
    pub sub_id: String,
    pub observed_at: Instant,
}

/// Canonicalize a physical upstream proxy node's dial target (`host:port`, with IPv6 bracketed
/// and trailing FQDN dots stripped) used as the exit-side key for per-exit cross-cloud relay return
/// inhibition.
pub fn preaccel_exit_entry_host_key(node: &catcloud_core::models::ProxyNode) -> Option<String> {
    let host = catcloud_core::preaccel::normalize_relay_host_key(&node.server);
    if host.is_empty() || node.port == 0 {
        return None;
    }
    if host.contains(':') {
        Some(format!("[{host}]:{}", node.port))
    } else {
        Some(format!("{host}:{}", node.port))
    }
}

/// Resolve the verified primary multi-group ID from explicit `cfg.active_group_id` ONLY:
/// - Returns `None` when `cfg.route_mode != RouteTargetMode::Group`, or when `cfg.active_group_id`
///   is absent, deleted, belongs to a `chain_only` group, or is missing from a populated live
///   `topology.group_names`.
/// - Explicitly preserves an `independent_routing == true` group when the user intentionally
///   pinned it as `cfg.active_group_id`.
/// - NEVER fabricates a primary group from arbitrary DB enumeration order (`groups.first()`),
///   preventing chain-only pools or auxiliary independent listener groups from hijacking primary
///   route authority when `active_group_id` is stale or unset.
pub fn resolve_verified_primary_group_id(
    cfg: &AppConfig,
    groups: &[MultiGroup],
    nodes: &[catcloud_core::models::ProxyNode],
    topology: Option<&catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology>,
) -> Option<String> {
    if cfg.route_mode != catcloud_core::models::RouteTargetMode::Group {
        return None;
    }
    let active_gid = cfg
        .active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let group = groups.iter().find(|g| g.id.trim() == active_gid)?;
    let stored_chain_only =
        catcloud_core::storage::Storage::chain_only_group_ids(groups, nodes, Some(cfg));
    let is_chain_only = !group.independent_routing
        && (topology.is_some_and(|t| t.chain_only_group_ids.contains(group.id.trim()))
            || stored_chain_only.contains(group.id.trim()));
    if is_chain_only {
        return None;
    }
    if let Some(topo) = topology
        && !topo.group_names.is_empty()
        && !topo.group_names.contains_key(group.id.trim())
    {
        return None;
    }
    Some(group.id.clone())
}

/// Short in-flight TTL for a pre-reserved targeted manual close ticket covering the controller
/// `.await` race window; automatically revoked if the close fails or closes zero connections.
pub const TARGETED_MANUAL_CLOSE_INFLIGHT_TTL: Duration = Duration::from_secs(10);
/// Post-confirmation TTL for a targeted manual close ticket so `SilentDropDetector` discounts
/// only the explicitly closed connection ID or group proxy name across the next sampling cycle.
pub const TARGETED_MANUAL_CLOSE_CONFIRMED_TTL: Duration = Duration::from_secs(30);
/// Hard cap on retained targeted manual close tickets to bound memory under bursts.
pub const TARGETED_MANUAL_CLOSE_MAX_TICKETS: usize = 256;

/// Target scope of a single manual connection or per-group connection close request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetedManualCloseScope {
    ConnectionId(String),
    Group {
        group_id: Option<String>,
        proxy_names: Vec<String>,
    },
}

/// Time-bounded ticket tracking an in-flight or confirmed targeted manual connection close.
#[derive(Debug, Clone)]
pub struct TargetedManualCloseTicket {
    pub id: u64,
    pub scope: TargetedManualCloseScope,
    pub created_at: Instant,
    pub expires_at: Instant,
    pub confirmed: bool,
}

/// Active snapshot of targeted manual close scopes consumed by `SilentDropDetector`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActiveTargetedManualCloses {
    pub connection_ids: HashSet<String>,
    pub group_ids: HashSet<String>,
    pub group_proxy_names: HashSet<String>,
}

impl ActiveTargetedManualCloses {
    pub fn is_empty(&self) -> bool {
        self.connection_ids.is_empty()
            && self.group_ids.is_empty()
            && self.group_proxy_names.is_empty()
    }

    pub fn matches_group(&self, group_id: &str, group_proxy_name: &str) -> bool {
        self.group_ids.contains(group_id) || self.group_proxy_names.contains(group_proxy_name)
    }
}

/// RAII guard for a pre-reserved targeted manual close ticket: revokes the ticket automatically
/// on drop unless [`Self::confirm`] is explicitly called after the controller confirms closure.
pub struct TargetedManualCloseGuard<'a> {
    state: &'a AppState,
    ticket_id: u64,
    confirmed: bool,
}

impl<'a> TargetedManualCloseGuard<'a> {
    pub fn confirm(self) {
        self.confirm_at(Instant::now());
    }

    pub fn confirm_at(mut self, now: Instant) {
        self.confirmed = true;
        self.state.confirm_targeted_manual_close_at(self.ticket_id, now);
    }

    pub fn cancel(mut self) {
        self.confirmed = true;
        self.state.cancel_targeted_manual_close(self.ticket_id);
    }
}

impl Drop for TargetedManualCloseGuard<'_> {
    fn drop(&mut self) {
        if !self.confirmed {
            self.state.cancel_targeted_manual_close(self.ticket_id);
        }
    }
}

/// Return `true` when `group` is a compiled pure chain-front selector pool serving at least one
/// downstream dependent node (shared definition with `watchdog::route_guard::pure_front`).
pub fn is_pure_front_group(
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    group: &MultiGroup,
) -> bool {
    let gid = group.id.trim();
    topology.chain_only_group_ids.contains(gid)
        && topology.select_group_ids.contains(gid)
        && topology
            .chain_group_dependents
            .get(gid)
            .is_some_and(|ids| !ids.is_empty())
}

/// Canonical predicate deciding whether `group` may consume or wake the shared global domestic
/// pre-acceleration fast-check path (shared between `watchdog::runner` and `AppState` log
/// observation):
/// - Verified primary group (`is_primary`) is always eligible;
/// - Pure chain-front selector pools (`is_pure_front_group`) are always eligible;
/// - Non-primary `independent_routing` groups are eligible ONLY when they support active failover
///   (`StickyBest` / `ConditionalPool` with `>= 2` enabled/compiled members).
/// Single-node or non-failover independent groups return `false`.
pub fn is_group_eligible_for_global_preaccel_fast_check(
    group: &MultiGroup,
    is_primary: bool,
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    enabled_member_count: usize,
) -> bool {
    if is_primary || is_pure_front_group(topology, group) {
        return true;
    }
    if !group.independent_routing {
        return false;
    }
    matches!(
        group.mode,
        catcloud_core::models::MultiGroupMode::StickyBest
            | catcloud_core::models::MultiGroupMode::ConditionalPool
    ) && enabled_member_count >= 2
}

/// Partitioned physical `GlobalPreAccel` entry `host:port` keys separating the verified primary
/// route from eligible non-primary `independent_routing` groups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartitionedPreAccelEntryHostKeys {
    /// Physical `GlobalPreAccel` entry `host:port` keys actively traversed by the primary route
    /// (Single active node or verified primary multi-group, including an independent group
    /// explicitly pinned as `cfg.active_group_id`).
    pub primary_entry_keys: HashSet<String>,
    /// Physical `GlobalPreAccel` entry `host:port` keys actively traversed by eligible non-primary
    /// `independent_routing` groups (rule-bearing or `>= 2` enabled members). Keys shared with
    /// the primary route also appear in `primary_entry_keys`.
    pub independent_entry_keys: HashSet<String>,
}

/// Three-way classification of active domestic relay return inhibitions separating confirmed
/// relay-wide (`"*"`) inhibitions, primary-route per-exit inhibitions, and independent-only
/// per-exit inhibitions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartitionedPreAccelRelayInhibitions {
    /// Relay dial keys under confirmed relay-wide (`"*"`) inhibition.
    pub relay_wide: HashSet<String>,
    /// Relay dial keys inhibited for at least one physical entry traversed by the primary route
    /// (including entries physically shared between primary and independent groups).
    pub primary_per_exit: HashSet<String>,
    /// Relay dial keys inhibited ONLY for non-primary independent-group physical entries (neither
    /// `relay_wide` nor hitting any primary physical entry).
    pub independent_only_per_exit: HashSet<String>,
}

impl PartitionedPreAccelRelayInhibitions {
    /// Effective relay dial keys that constrain primary-route automatic return / backup ranking:
    /// strictly `relay_wide ∪ primary_per_exit`, never `independent_only_per_exit`.
    pub fn effective_for_primary_return(&self) -> HashSet<String> {
        self.relay_wide
            .union(&self.primary_per_exit)
            .cloned()
            .collect()
    }
}

/// Resolve physical `GlobalPreAccel` entry `host:port` keys partitioned strictly between the
/// verified primary route and eligible non-primary `independent_routing` groups (following
/// explicit `ChainNode` and `ChainGroup` bindings down to the bottom physical entry node).
pub fn resolve_partitioned_preaccel_entry_host_keys<'a>(
    cfg: &'a AppConfig,
    nodes: &'a [catcloud_core::models::ProxyNode],
    groups: &'a [catcloud_core::models::MultiGroup],
    topology: &'a catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
) -> PartitionedPreAccelEntryHostKeys {
    use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;
    use catcloud_core::models::{MAX_EXPLICIT_CHAIN_DIALER_HOPS, RouteTargetMode};

    let mut result = PartitionedPreAccelEntryHostKeys::default();
    if topology.bindings.is_empty() {
        return result;
    }
    let node_by_id: HashMap<&'a str, &'a catcloud_core::models::ProxyNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let group_by_id: HashMap<&'a str, &'a catcloud_core::models::MultiGroup> =
        groups.iter().map(|g| (g.id.as_str(), g)).collect();

    let effective_group_members = |group: &'a catcloud_core::models::MultiGroup| -> Vec<&'a str> {
        let Some(members) = topology.group_members.get(&group.id) else {
            return Vec::new();
        };
        if members.is_empty() {
            return Vec::new();
        }
        if topology.select_group_ids.contains(&group.id) {
            group
                .active_node_id
                .as_deref()
                .and_then(|aid| members.iter().find(|m| m.as_str() == aid))
                .or_else(|| members.first())
                .map(|m| vec![m.as_str()])
                .unwrap_or_default()
        } else {
            // Non-select (e.g. LB/url-test) groups can route traffic across any compiled member:
            // include all compiled members on the read side so return inhibition stays protective.
            members.iter().map(String::as_str).collect()
        }
    };

    let collect_entry_keys = |mut frontier: Vec<(&'a str, usize)>| -> HashSet<String> {
        let mut out = HashSet::new();
        let mut visited: HashSet<&'a str> = HashSet::new();
        while let Some((nid, depth)) = frontier.pop() {
            if !visited.insert(nid) || depth > MAX_EXPLICIT_CHAIN_DIALER_HOPS {
                continue;
            }
            let Some(node) = node_by_id.get(nid).copied() else {
                continue;
            };
            if !node.enabled {
                continue;
            }
            match topology.bindings.get(nid) {
                Some(CompiledDialerBinding::GlobalPreAccel) => {
                    if let Some(key) = preaccel_exit_entry_host_key(node) {
                        out.insert(key);
                    }
                }
                Some(CompiledDialerBinding::ChainNode { node_id, .. }) => {
                    frontier.push((node_id.as_str(), depth + 1));
                }
                Some(CompiledDialerBinding::ChainGroup {
                    group_id,
                    is_select_group,
                    ..
                }) => {
                    if let Some(members) = topology.group_members.get(group_id) {
                        if *is_select_group {
                            let chosen = group_by_id
                                .get(group_id.as_str())
                                .and_then(|g| g.active_node_id.as_deref())
                                .filter(|aid| members.iter().any(|m| m == aid))
                                .or_else(|| members.first().map(String::as_str));
                            if let Some(mid) = chosen {
                                frontier.push((mid, depth + 1));
                            }
                        } else {
                            for mid in members {
                                frontier.push((mid.as_str(), depth + 1));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        out
    };

    let verified_primary_gid = resolve_verified_primary_group_id(cfg, groups, nodes, Some(topology));
    let active_group = verified_primary_gid
        .as_deref()
        .and_then(|gid| group_by_id.get(gid).copied());

    let mut primary_frontier: Vec<(&str, usize)> = Vec::new();
    match cfg.route_mode {
        RouteTargetMode::Single => {
            if let Some(pid) = cfg
                .active_single_node_id
                .as_deref()
                .filter(|id| topology.node_names.contains_key(*id))
            {
                primary_frontier.push((pid, 0));
            }
        }
        RouteTargetMode::Group => {
            if let Some(g) = active_group {
                for mid in effective_group_members(g) {
                    primary_frontier.push((mid, 0));
                }
            }
        }
    }
    result.primary_entry_keys = collect_entry_keys(primary_frontier);

    let mut indep_frontier: Vec<(&str, usize)> = Vec::new();
    for g in groups {
        let is_primary = verified_primary_gid.as_deref() == Some(g.id.as_str());
        if g.independent_routing && !is_primary && topology.group_names.contains_key(&g.id) {
            let has_match_rules = g.match_rules.iter().any(|r| !r.trim().is_empty());
            let enabled_member_count = topology
                .group_members
                .get(&g.id)
                .map(|mids| {
                    mids.iter()
                        .filter(|mid| node_by_id.get(mid.as_str()).is_some_and(|n| n.enabled))
                        .count()
                })
                .unwrap_or(0);
            if !has_match_rules && enabled_member_count < 2 {
                continue;
            }
            for mid in effective_group_members(g) {
                indep_frontier.push((mid, 0));
            }
        }
    }
    result.independent_entry_keys = collect_entry_keys(indep_frontier);
    result
}

/// Resolve physical `GlobalPreAccel` entry `host:port` keys actively traversed by the verified
/// primary route ONLY (excluding non-primary independent groups unless they share a physical entry).
pub fn resolve_primary_preaccel_entry_host_keys(
    cfg: &AppConfig,
    nodes: &[catcloud_core::models::ProxyNode],
    groups: &[catcloud_core::models::MultiGroup],
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
) -> HashSet<String> {
    resolve_partitioned_preaccel_entry_host_keys(cfg, nodes, groups, topology).primary_entry_keys
}

/// Resolve the combined set of currently active physical `GlobalPreAccel` entry `host:port` keys
/// across the primary active route and eligible rule-bearing or multi-member `independent_routing`
/// multi-groups (excluding rule-less single-node auxiliary independent groups).
/// Note: primary-route return inhibition MUST use [`resolve_partitioned_preaccel_entry_host_keys`]
/// so independent-only per-exit inhibitions never block primary-route relay return.
pub fn resolve_active_preaccel_entry_host_keys(
    cfg: &AppConfig,
    nodes: &[catcloud_core::models::ProxyNode],
    groups: &[catcloud_core::models::MultiGroup],
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
) -> HashSet<String> {
    let partitioned = resolve_partitioned_preaccel_entry_host_keys(cfg, nodes, groups, topology);
    partitioned
        .primary_entry_keys
        .union(&partitioned.independent_entry_keys)
        .cloned()
        .collect()
}

/// Linearized `(epoch, pending_epoch)` coordinator for domestic relay health rechecks.
#[derive(Debug, Clone, Default)]
pub struct PreAccelHealthRecheckState {
    pub epoch: u64,
    pub pending_epoch: Option<u64>,
}

/// TTL-bounded pending expedited domestic-relay E2E verification request with retry backoff,
/// originating group/entry identity, primary-route priority, and routing topology generation.
#[derive(Debug, Clone)]
pub struct PendingPreAccelSuspectE2e {
    pub requested_at: Instant,
    pub not_before: Instant,
    pub route_hint: Option<String>,
    pub group_id: Option<String>,
    pub entry_host_key: Option<String>,
    pub is_primary: bool,
    /// True when triggered by correlated timeouts across >= 2 independent overseas exits
    /// (e.g. account_guard widespread backup + primary timeouts), qualifying for the dedicated
    /// 12s urgent multi-exit E2E fast-path instead of waiting on the 90s single-source throttle.
    pub urgent_multi_exit: bool,
    pub routing_version: TopologyVersion,
}

/// Maximum validity window for consecutive full-health relay streaks (90 minutes).
pub const PREACCEL_HEALTHY_STREAK_MAX_AGE: Duration = Duration::from_secs(5400);
/// Maximum number of consecutive reference-node-exempt batches a healthy streak may bridge.
pub const PREACCEL_HEALTHY_STREAK_MAX_REF_FAULT_SKIPS: u8 = 2;
/// Grace window preserving existing streams on a smoothly departed healthy lower-priority relay (30 min).
pub const PREACCEL_SMOOTH_RETURN_GRACE_DURATION: Duration = Duration::from_secs(1800);
/// Bounded grace window preserving live streams on a mildly throughput-degraded (non-collapsed,
/// low-latency) relay during graceful failover (5 min).
pub const PREACCEL_SOFT_FAILOVER_GRACE_DURATION: Duration = Duration::from_secs(300);
/// Soft capacity threshold for active smooth-return / graceful-failover grace records before
/// strictly-dominated same-key deduplication kicks in (never evicting unrelated live windows).
pub const PREACCEL_SMOOTH_RETURN_GRACE_MAX_ENTRIES: usize = 32;
/// Hard anti-OOM ceiling for concurrent active grace records.
pub const PREACCEL_SMOOTH_RETURN_GRACE_HARD_CAP: usize = 256;
/// Maximum TTL for a queued suspect-E2E domestic relay verification request (4 minutes, comfortably
/// spanning the 180s independent suspect-E2E throttle plus watchdog scheduling cadence).
pub const PREACCEL_SUSPECT_E2E_PENDING_TTL: Duration = Duration::from_secs(240);

/// Build a secret-free deterministic dial fingerprint covering endpoint + auth/TLS/IPv6 fields for
/// a domestic pre-accel relay (single source of truth shared with `catcloud-core` conditional SQL).
pub fn preaccel_relay_endpoint_fingerprint(relay: &catcloud_core::models::PreAccelRelay) -> String {
    catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(relay).fingerprint()
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CachedRealtimeMetrics {
    pub up_bps: u64,
    pub down_bps: u64,
    pub up_total_bytes: u64,
    pub down_total_bytes: u64,
    pub core_mem_bytes: u64,
    pub app_connections: usize,
    pub tunnel_connections: usize,
    pub direct_connections: usize,
    pub proxied_connections: usize,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSummaryCounts {
    pub app_connections: usize,
    pub tunnel_connections: usize,
    pub direct_connections: usize,
    pub proxied_connections: usize,
}


/// Split Mihomo `/connections` snapshot into real application connections vs internal
/// pre-acceleration `Inner` tunnels, and classify application connections into direct vs proxied
/// (excluding `REJECT` / `REJECT-DROP` blocked connections from proxied counts).
pub fn summarize_connections(
    conns: &[catcloud_core::core_adapter::ActiveConnection],
) -> ConnectionSummaryCounts {
    let mut out = ConnectionSummaryCounts::default();
    for conn in conns {
        if conn.conn_type.eq_ignore_ascii_case("Inner") {
            out.tunnel_connections += 1;
            continue;
        }
        out.app_connections += 1;
        let is_reject = conn.chains.iter().any(|c| {
            c.eq_ignore_ascii_case("REJECT") || c.eq_ignore_ascii_case("REJECT-DROP")
        }) || conn.rule.eq_ignore_ascii_case("REJECT")
            || conn.rule.eq_ignore_ascii_case("REJECT-DROP");
        if is_reject {
            continue;
        }
        let is_direct = conn
            .chains
            .iter()
            .any(|c| c.eq_ignore_ascii_case("DIRECT"))
            || conn.rule.eq_ignore_ascii_case("DIRECT");
        if is_direct {
            out.direct_connections += 1;
        } else {
            out.proxied_connections += 1;
        }
    }
    out
}


/// Auto-mark `onboarding_completed = true` for existing users upgrading from prior versions
/// whose SQLite store already holds any nodes, subscriptions, domestic relays, or multi-groups.
pub(in crate::commands) fn reconcile_legacy_onboarding_completed(cfg: &mut AppConfig, storage: &Storage) -> bool {
    if cfg.personalization.onboarding_completed {
        return false;
    }
    let has_existing_assets = storage.list_node_ids().is_ok_and(|v| !v.is_empty())
        || storage.list_subscriptions().is_ok_and(|v| !v.is_empty())
        || storage.list_preaccel_relays(false).is_ok_and(|v| !v.is_empty())
        || storage.list_multi_groups().is_ok_and(|v| !v.is_empty());
    if has_existing_assets {
        cfg.personalization.onboarding_completed = true;
        return true;
    }
    false
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountGuardTargetStatusDto {
    pub target_kind: String,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub node_id: Option<String>,
    pub node_name: Option<String>,
    pub state: String,
    pub exit_country: Option<String>,
    pub ip_risk_level: Option<String>,
    #[serde(default)]
    pub checked_services: Vec<String>,
    #[serde(default)]
    pub failed_services: Vec<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    pub checked_at: Option<String>,
    pub last_switched_from: Option<String>,
    pub last_switched_to: Option<String>,
    #[serde(default)]
    pub closed_connections: usize,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountGuardEventDto {
    pub timestamp: String,
    pub kind: String,
    pub target_label: String,
    pub from_node_name: Option<String>,
    pub to_node_name: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub closed_connections: usize,
    pub summary: String,
}


/// Authoritative L1 cleanliness freshness window (hours) shared between backend clean-node
/// selection (`is_l1_green_stale_24h`) and frontend stale-record UI badges (`l1_stale_hours`).
pub const ACCOUNT_GUARD_L1_STALE_HOURS: u32 = 24;

fn default_account_guard_l1_stale_hours() -> u32 {
    ACCOUNT_GUARD_L1_STALE_HOURS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountGuardStatusDto {
    pub enabled: bool,
    pub running: bool,
    pub state: String,
    pub active_node_id: Option<String>,
    pub active_node_name: Option<String>,
    pub exit_country: Option<String>,
    pub ip_risk_level: Option<String>,
    #[serde(default)]
    pub checked_services: Vec<String>,
    #[serde(default)]
    pub failed_services: Vec<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    pub last_checked_at: Option<String>,
    pub next_check_at: Option<String>,
    pub last_action_summary: Option<String>,
    pub last_switched_from: Option<String>,
    pub last_switched_to: Option<String>,
    #[serde(default)]
    pub closed_connections: usize,
    #[serde(default = "default_account_guard_l1_stale_hours")]
    pub l1_stale_hours: u32,
    #[serde(default)]
    pub targets: Vec<AccountGuardTargetStatusDto>,
    #[serde(default)]
    pub recent_events: Vec<AccountGuardEventDto>,
}


impl AccountGuardStatusDto {
    pub fn initial_for_config(cfg: &catcloud_core::models::AccountGuardConfig) -> Self {
        Self {
            enabled: cfg.enabled,
            running: false,
            state: if cfg.enabled {
                "idle".to_string()
            } else {
                "disabled".to_string()
            },
            active_node_id: None,
            active_node_name: None,
            exit_country: None,
            ip_risk_level: None,
            checked_services: cfg.protected_services.clone(),
            failed_services: Vec::new(),
            reasons: Vec::new(),
            last_checked_at: None,
            next_check_at: None,
            last_action_summary: None,
            last_switched_from: None,
            last_switched_to: None,
            closed_connections: 0,
            l1_stale_hours: ACCOUNT_GUARD_L1_STALE_HOURS,
            targets: Vec::new(),
            recent_events: Vec::new(),
        }
    }
}


impl AppState {
    pub fn new(
        paths: AppPaths,
        mut cfg: AppConfig,
        storage: Storage,
        job_guard: Arc<JobGuard>,
    ) -> Self {
        cfg.preaccel.reconcile_unified_enabled();
        cfg.account_guard.normalize();
        cfg.subscription.normalize();
        config::normalize_tun_route_exclude_addresses_in_place(&mut cfg.tun.route_exclude_addresses);
        if reconcile_legacy_onboarding_completed(&mut cfg, &storage) {
            if let Ok(_cfg_lock) = catcloud_core::process_guard::acquire_config_write_lock(
                &paths.root_data_dir,
                Duration::from_secs(3),
            ) {
                if paths.config_path.is_file() {
                    if let Ok(mut disk_cfg) = config::load_or_default(&paths) {
                        if !disk_cfg.personalization.onboarding_completed {
                            disk_cfg.personalization.onboarding_completed = true;
                            let _ = config::save(&paths, &disk_cfg);
                        }
                        cfg.preaccel = disk_cfg.preaccel;
                    }
                } else {
                    let _ = config::save(&paths, &cfg);
                }
            }
        }
        let adapter = Arc::new(
            MihomoAdapter::new(Arc::clone(&job_guard))
                .expect("failed to initialize MihomoAdapter"),
        );
        let global_preaccel = Arc::new(GlobalPreAccelManager::new(
            paths.clone(),
            Arc::clone(&job_guard),
        ));
        let live_capture = Arc::new(LiveCaptureManager::new());
        let lan_sync = Arc::new(LanSyncManager::new());
        let hot_reload = Arc::new(HotReloadCoordinator::new(paths.clone(), Arc::clone(&adapter)));
        let telemetry = Arc::new(CoreTelemetryStore::default());
        let app_logger = Arc::new(RotatingAppLogger::new(paths.logs_dir.clone()));
        let initial_log_level = cfg.log_level.clone();
        let initial_guard_status = AccountGuardStatusDto::initial_for_config(&cfg.account_guard);
        let (account_guard_round_tx, _account_guard_round_rx) = tokio::sync::watch::channel(0u64);
        let (expedited_sub_traffic_tx, expedited_sub_traffic_rx) =
            tokio::sync::mpsc::channel(32);
        let initial_watchdog_snapshot = read_watchdog_state_snapshot(&paths.root_data_dir);
        let initial_selection_origins = initial_watchdog_snapshot
            .as_ref()
            .map(|s| s.group_selection_origins.clone())
            .unwrap_or_default();
        let started_now = Instant::now();
        let preaccel_health_publish_epoch = Arc::new(AtomicU64::new(1));
        Self {
            paths,
            config: RwLock::new(Arc::new(cfg)),
            storage: Arc::new(Mutex::new(storage)),
            job_guard,
            global_preaccel,
            live_capture,
            lan_sync,
            refreshing_sub_ids: Mutex::new(HashSet::new()),
            refreshing_traffic_sub_ids: Mutex::new(HashSet::new()),
            sub_traffic_wake_notify: Arc::new(tokio::sync::Notify::new()),
            sub_traffic_backoff: Mutex::new(HashMap::new()),
            pending_manual_node_refresh_urls: Mutex::new(HashMap::new()),
            capsule_drag: Mutex::new(None),
            node_health_pool: Arc::new(RwLock::new(NodeHealthPool::new())),
            windivert_installing: Arc::new(AtomicBool::new(false)),
            adapter,
            hot_reload,
            telemetry,
            stream_session: Mutex::new(None),
            campus_tracker: Mutex::new(CampusBypassTracker::new()),
            resource_dir: RwLock::new(None),
            cached_runtime: RwLock::new(CoreRuntimeStatus::default()),
            cached_metrics: RwLock::new(CachedRealtimeMetrics::default()),
            probe_running: Arc::new(AtomicBool::new(false)),
            probe_cancel_tx: Arc::new(Mutex::new(None)),
            switching_active: Arc::new(AtomicBool::new(false)),
            switching_depth: Arc::new(AtomicUsize::new(0)),
            switching_state_lock: Arc::new(Mutex::new(())),
            core_session_gen: Arc::new(AtomicU64::new(0)),
            routing: RwLock::new(RoutingPublication::default()),
            config_generation: Arc::new(AtomicU64::new(0)),
            last_heap_reclaim_at: Mutex::new(None),
            group_backoff_until: RwLock::new(HashMap::new()),
            last_hotkey_bindings: Mutex::new(None),
            adapter_cooldown: Arc::new(AdapterCooldownGuard::new()),
            shutting_down: Arc::new(AtomicBool::new(false)),
            desired_core_running: Arc::new(AtomicBool::new(false)),
            config_transition_lock: Arc::new(tokio::sync::Mutex::new(())),
            core_lifecycle_lock: Arc::new(tokio::sync::Mutex::new(())),
            update_staging_lock: Arc::new(tokio::sync::Mutex::new(())),
            update_download_lock: Arc::new(tokio::sync::Mutex::new(())),
            update_download_cancel: Mutex::new(None),
            dismissed_update_prompt_version: RwLock::new(None),
            update_apply_in_progress: AtomicBool::new(false),
            exit_cleanup_done: AtomicBool::new(false),
            handoff_exit_active: AtomicBool::new(false),
            system_proxy_lock: Arc::new(std::sync::Mutex::new(())),
            node_proxy_name_map: RwLock::new(HashMap::new()),
            compiled_group_ids: RwLock::new(None),
            last_effective_tun_mtu: RwLock::new(None),
            last_log_level: RwLock::new(initial_log_level),
            app_logger,
            last_app_error: RwLock::new(None),
            tun_fallback_reason: RwLock::new(None),
            third_party_tun_conflict: RwLock::new(None),
            group_last_auto_switch_at: RwLock::new(HashMap::new()),
            group_last_auto_switch_into: RwLock::new(HashMap::new()),
            group_selection_origins: RwLock::new(initial_selection_origins),
            group_selection_origins_rev: AtomicU64::new(0),
            group_selection_origins_persisted_rev: AtomicU64::new(0),
            started_at: started_now,
            app_started_at: started_now,
            power_off_takeover_memory: Mutex::new(None),
            pending_nav: Mutex::new(None),
            dns_tls_log_cache: Mutex::new(None),
            tun_service_snapshot_cache: Mutex::new(None),
            tun_service_op_in_progress: AtomicBool::new(false),
            session_storm_tracker: Mutex::new(crate::watchdog::SessionStormTracker::new()),
            chain_runtime: crate::watchdog::ChainRuntime::with_health_epoch(Arc::clone(
                &preaccel_health_publish_epoch,
            )),
            relay_low_down_streaks: Mutex::new(HashMap::new()),
            relay_low_down_streak_gen: AtomicU64::new(0),
            preaccel_health_publish_epoch,
            relay_health_row_versions: Mutex::new(HashMap::new()),
            preaccel_auto_switch_cooldown_at: Mutex::new(None),
            preaccel_active_relay_is_auto_failover: AtomicBool::new(false),
            preaccel_maint_batch_seq: AtomicU64::new(0),
            preaccel_high_priority_healthy_streaks: Mutex::new(HashMap::new()),
            preaccel_guard_ownership_seq: AtomicU64::new(0),
            preaccel_guard_last_manual_clear_seq: AtomicU64::new(0),
            routing_transition_seq: AtomicU64::new(0),
            preaccel_guard_clear_pin_requested: Mutex::new(None),
            preaccel_smooth_return_grace: Mutex::new(Vec::new()),
            preaccel_smooth_return_grace_next_id: AtomicU64::new(1),
            preaccel_smooth_return_grace_max_session_id: AtomicU64::new(0),
            preaccel_exit_relay_inhibit: Mutex::new(HashMap::new()),
            preaccel_hold_drain_barrier: tokio::sync::RwLock::new(()),
            relay_batch_soft_hold: Mutex::new(RelayBatchSoftHoldSlot::default()),
            relay_batch_soft_hold_seq: AtomicU64::new(0),
            fast_relay_recovery_requested: AtomicBool::new(false),
            preaccel_suspect_e2e_pending: Mutex::new(None),
            preaccel_health_recheck: Mutex::new(PreAccelHealthRecheckState::default()),
            active_relay_audit_request: Mutex::new(None),
            active_relay_audit_seq: AtomicU64::new(0),
            l1_stall_alerts: Mutex::new(HashMap::new()),
            l1_verify_only_alerts: Mutex::new(HashMap::new()),
            expedited_sub_traffic_tx,
            expedited_sub_traffic_rx: Mutex::new(Some(expedited_sub_traffic_rx)),
            watchdog_wake_notify: Arc::new(tokio::sync::Notify::new()),
            watchdog_sub_reconcile_pending: AtomicBool::new(false),
            entry_geo_refreshing: Arc::new(AtomicBool::new(false)),
            entry_geo_pending: Arc::new(AtomicBool::new(false)),
            entry_geo_pending_force: Arc::new(AtomicBool::new(false)),
            isolated_probe_lock: Arc::new(tokio::sync::Mutex::new(())),
            account_guard_running: Arc::new(AtomicBool::new(false)),
            account_guard_manual_pending: Arc::new(AtomicBool::new(false)),
            account_guard_wake_notify: Arc::new(tokio::sync::Notify::new()),
            account_guard_cancel_tx: Mutex::new(None),
            pool_maintenance_cancel_tx: Mutex::new(None),
            account_guard_round_tx,
            account_guard_manual_waiters: Mutex::new(Vec::new()),
            account_guard_status: RwLock::new(initial_guard_status),
            watchdog_snapshot: Mutex::new(initial_watchdog_snapshot),
            recently_switched_out_until: RwLock::new(HashMap::new()),
            recent_failover_departures_until: RwLock::new(HashMap::new()),
            recent_silent_drop_first_strikes: RwLock::new(HashMap::new()),
            active_im_bypass_cidrs: RwLock::new(Vec::new()),
            active_l2_degradation_hints: RwLock::new(HashMap::new()),
            group_external_reconcile_generations: RwLock::new(HashMap::new()),
            targeted_manual_close_tickets: Mutex::new(Vec::new()),
            targeted_manual_close_next_id: AtomicU64::new(1),
        }
    }

    pub fn snapshot_active_im_bypass_cidrs(&self) -> Vec<String> {
        self.active_im_bypass_cidrs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Persist a non-preaccel config update under the short cross-process `config_write.lock`,
    /// merging the latest on-disk `preaccel` section before saving AND publishing the new `Arc`
    /// into `self.config` BEFORE releasing the lock so disk commit order and in-process `Arc`
    /// publication order can never invert across concurrent callers.
    pub fn persist_non_preaccel_config(
        &self,
        cfg: &AppConfig,
    ) -> catcloud_core::error::CatResult<Arc<AppConfig>> {
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &self.paths.root_data_dir,
            Duration::from_secs(3),
        )?;
        let mut merged = cfg.clone();
        if self.paths.config_path.is_file() {
            let disk_cfg = config::load_or_default(&self.paths)?;
            merged.preaccel = disk_cfg.preaccel;
        }
        config::save(&self.paths, &merged)?;
        let arc = Arc::new(merged);
        if let Ok(mut guard) = self.config.write() {
            *guard = Arc::clone(&arc);
        }
        Ok(arc)
    }

    /// Acquire the short cross-process `config_write.lock`, perform a full-config replacement
    /// (preserving monotonic `preaccel.write_revision`), AND publish the new `Arc` into
    /// `self.config` BEFORE releasing the lock.
    pub fn persist_full_replacing_config(
        &self,
        cfg: &AppConfig,
    ) -> catcloud_core::error::CatResult<Arc<AppConfig>> {
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &self.paths.root_data_dir,
            Duration::from_secs(3),
        )?;
        let mut next = cfg.clone();
        config::save_full_replacing_preaccel_inner(&self.paths, &mut next)?;
        let arc = Arc::new(next);
        if let Ok(mut guard) = self.config.write() {
            *guard = Arc::clone(&arc);
        }
        Ok(arc)
    }

    pub fn set_active_im_bypass_cidrs(&self, cidrs: Vec<String>) {
        let mut guard = self
            .active_im_bypass_cidrs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = cidrs;
    }

    /// Signal the multi-group watchdog to immediately run its Step 0 subscription / broken-chain
    /// avoidance pass (without relying on dial-storm alerts, so `should_skip_tick_after_wake`
    /// never swallows the wakeup).
    pub fn request_watchdog_subscription_reconcile(&self) {
        self.watchdog_sub_reconcile_pending
            .store(true, Ordering::Release);
        self.watchdog_wake_notify.notify_one();
    }

    /// Abort any in-flight low-priority background `pool_maintenance` L2 probe immediately so
    /// high-priority account-guard, watchdog pre-switch verification, or manual probes never wait.
    /// Returns `true` if an active `pool_maintenance` cancellation channel was signaled.
    pub fn cancel_in_flight_pool_maintenance(&self) -> bool {
        if let Ok(guard) = self.pool_maintenance_cancel_tx.lock() {
            if let Some(tx) = guard.as_ref() {
                return tx.send(true).is_ok();
            }
        }
        false
    }

    /// Abort any in-flight runtime account-guard (and low-priority pool maintenance) isolated probe
    /// core immediately so manual batch probes, core stops, or mode switches never contend for or
    /// double-spawn `IsolatedProbeCore`.
    pub fn cancel_in_flight_account_guard(&self) {
        self.cancel_in_flight_pool_maintenance();
        if let Ok(guard) = self.account_guard_cancel_tx.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.send(true);
            }
        }
    }

    pub fn wake_account_guard(&self) {
        self.account_guard_wake_notify.notify_one();
    }

    pub fn wake_sub_traffic_refresh(&self) {
        self.sub_traffic_wake_notify.notify_one();
    }

    pub fn is_sub_traffic_backed_off(&self, sub_id: &str, url: &str) -> bool {
        let sid = sub_id.trim();
        let trimmed_url = url.trim();
        if sid.is_empty() || trimmed_url.is_empty() {
            return false;
        }
        let key = (sid.to_string(), trimmed_url.to_string());
        let now = Instant::now();
        let mut guard = self
            .sub_traffic_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match guard.get(&key).copied() {
            Some(entry) if now < entry.until => true,
            Some(_) => {
                guard.remove(&key);
                false
            }
            None => false,
        }
    }

    pub fn record_sub_traffic_backoff(
        &self,
        sub_id: &str,
        url: &str,
        duration: Duration,
        direct_only_transient: bool,
    ) {
        let sid = sub_id.trim();
        let trimmed_url = url.trim();
        if sid.is_empty() || trimmed_url.is_empty() || duration.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .sub_traffic_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| now < entry.until);
        let new_until = now + duration;
        guard
            .entry((sid.to_string(), trimmed_url.to_string()))
            .and_modify(|existing| {
                if new_until > existing.until {
                    existing.until = new_until;
                }
                // Never downgrade a non-direct-only backoff (e.g. 403/429/12h) into a
                // direct-only transient that proxy startup could prematurely clear.
                existing.direct_only_transient &= direct_only_transient;
            })
            .or_insert(SubTrafficBackoffEntry {
                until: new_until,
                direct_only_transient,
            });
    }

    pub fn clear_sub_traffic_backoff_for_sub(&self, sub_id: &str) {
        let sid = sub_id.trim();
        if sid.is_empty() {
            return;
        }
        let mut guard = self
            .sub_traffic_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|(id, _), _| id != sid);
    }

    /// Clear direct-only transient traffic-sync backoffs ONLY for `sub_id` (preserving 403/401/12h
    /// non-direct backoffs) after a cross-subscription failover lands on a healthy sibling sub.
    pub fn clear_direct_only_sub_traffic_backoff_for_sub(&self, sub_id: &str) {
        let sid = sub_id.trim();
        if sid.is_empty() {
            return;
        }
        let mut guard = self
            .sub_traffic_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|(id, _), entry| !(id == sid && entry.direct_only_transient));
    }

    /// Clear all direct-only transient traffic-sync backoffs after the proxy core becomes active
    /// and wake the background sync loop so proxy-required feeds can retry promptly.
    pub fn clear_direct_only_sub_traffic_backoffs(&self) {
        {
            let mut guard = self
                .sub_traffic_backoff
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, entry| !entry.direct_only_transient);
        }
        self.wake_sub_traffic_refresh();
    }

    pub fn mark_pending_manual_node_refresh(&self, sub_id: &str, url: &str) {
        let sid = sub_id.trim();
        let norm_url = url.trim();
        if sid.is_empty() || norm_url.is_empty() {
            return;
        }
        let mut guard = self
            .pending_manual_node_refresh_urls
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert(sid.to_string(), norm_url.to_string());
    }

    pub fn clear_pending_manual_node_refresh(&self, sub_id: &str) {
        let sid = sub_id.trim();
        if sid.is_empty() {
            return;
        }
        let mut guard = self
            .pending_manual_node_refresh_urls
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(sid);
    }

    pub fn is_pending_manual_node_refresh(&self, sub_id: &str, url: &str) -> bool {
        let sid = sub_id.trim();
        let norm_url = url.trim();
        if sid.is_empty() || norm_url.is_empty() {
            return false;
        }
        let guard = self
            .pending_manual_node_refresh_urls
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.get(sid).is_some_and(|pending| pending == norm_url)
    }

    pub fn register_account_guard_manual_waiter(
        &self,
    ) -> tokio::sync::oneshot::Receiver<Result<AccountGuardStatusDto, String>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if let Ok(mut guard) = self.account_guard_manual_waiters.lock() {
            guard.push(tx);
        }
        rx
    }

    pub fn resolve_account_guard_manual_waiters(
        &self,
        result: Result<AccountGuardStatusDto, String>,
    ) {
        let waiters: Vec<_> = self
            .account_guard_manual_waiters
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        for tx in waiters {
            let _ = tx.send(result.clone());
        }
    }

    pub fn snapshot_account_guard_status(&self) -> AccountGuardStatusDto {
        self.account_guard_status
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| {
                let cfg = self.snapshot_config();
                AccountGuardStatusDto::initial_for_config(&cfg.account_guard)
            })
    }

    pub fn set_account_guard_status(&self, status: AccountGuardStatusDto) {
        if let Ok(mut guard) = self.account_guard_status.write() {
            *guard = status;
        }
    }

    pub fn record_recently_switched_out(&self, group_id: &str, node_id: &str, ttl: Duration) {
        let gid = group_id.trim();
        let nid = node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.recently_switched_out_until.write() {
            guard.insert((gid.to_string(), nid.to_string()), Instant::now() + ttl);
        }
    }

    pub fn active_recently_switched_out_for_group(
        &self,
        group_id: &str,
        now: Instant,
    ) -> HashSet<String> {
        let gid = group_id.trim();
        self.recently_switched_out_until
            .read()
            .ok()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|((g, _), until)| g == gid && now < **until)
                    .map(|((_, nid), _)| nid.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn retain_recently_switched_out(&self, now: Instant, valid_group_ids: &HashSet<String>) {
        if let Ok(mut guard) = self.recently_switched_out_until.write() {
            guard.retain(|(gid, _), until| now < *until && valid_group_ids.contains(gid));
        }
    }

    pub fn record_recent_failover_departure(&self, group_id: &str, node_id: &str, ttl: Duration) {
        let gid = group_id.trim();
        let nid = node_id.trim();
        if gid.is_empty() || nid.is_empty() || ttl.is_zero() {
            return;
        }
        if let Ok(mut guard) = self.recent_failover_departures_until.write() {
            guard.insert((gid.to_string(), nid.to_string()), Instant::now() + ttl);
        }
    }

    pub fn active_recent_failover_departures_for_group(
        &self,
        group_id: &str,
        now: Instant,
    ) -> HashSet<String> {
        let gid = group_id.trim();
        self.recent_failover_departures_until
            .read()
            .ok()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|((g, _), until)| g == gid && now < **until)
                    .map(|((_, nid), _)| nid.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn clear_recent_failover_departure_for_node(&self, group_id: &str, node_id: &str) {
        let gid = group_id.trim();
        let nid = node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.recent_failover_departures_until.write() {
            guard.remove(&(gid.to_string(), nid.to_string()));
        }
    }

    pub fn retain_recent_failover_departures(
        &self,
        now: Instant,
        valid_group_ids: &HashSet<String>,
    ) {
        if let Ok(mut guard) = self.recent_failover_departures_until.write() {
            guard.retain(|(gid, _), until| now < *until && valid_group_ids.contains(gid));
        }
    }

    pub fn record_silent_drop_first_strike(
        &self,
        group_id: &str,
        node_id: &str,
        routing_version: TopologyVersion,
        observed_at: Instant,
    ) {
        let gid = group_id.trim();
        let nid = node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.recent_silent_drop_first_strikes.write() {
            guard.retain(|_, (_, ts)| {
                observed_at.saturating_duration_since(*ts) <= Duration::from_secs(900)
            });
            guard.insert((gid.to_string(), nid.to_string()), (routing_version, observed_at));
        }
    }

    pub fn has_recent_silent_drop_first_strike(
        &self,
        group_id: &str,
        node_id: &str,
        expected_version: TopologyVersion,
        probe_started_at: Instant,
        max_age: Duration,
    ) -> bool {
        let gid = group_id.trim();
        let nid = node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return false;
        }
        self.recent_silent_drop_first_strikes
            .read()
            .ok()
            .is_some_and(|guard| {
                guard
                    .get(&(gid.to_string(), nid.to_string()))
                    .is_some_and(|&(ver, ts)| {
                        ver == expected_version
                            && ts <= probe_started_at
                            && probe_started_at.saturating_duration_since(ts) <= max_age
                    })
            })
    }

    pub fn clear_silent_drop_first_strike(&self, group_id: &str, node_id: &str) {
        let gid = group_id.trim();
        let nid = node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.recent_silent_drop_first_strikes.write() {
            guard.remove(&(gid.to_string(), nid.to_string()));
        }
    }

    pub fn clear_all_silent_drop_first_strikes(&self) {
        if let Ok(mut guard) = self.recent_silent_drop_first_strikes.write() {
            guard.clear();
        }
    }

    /// Atomically append a decision event to the shared `watchdog-state.json` snapshot under
    /// `self.watchdog_snapshot` mutex so `watchdog` and `account_guard` never clobber each other.
    /// Pass `Some(...)` from `watchdog` to replace the current backoff/cooldown tables (including
    /// clearing expired entries with `Some(Vec::new())`), or `None` from `account_guard` to keep
    /// existing watchdog tables untouched.
    pub fn record_watchdog_decision_event(
        &self,
        event: WatchdogDecisionEvent,
        active_backoffs: Option<Vec<WatchdogGroupBackoffEntry>>,
        cooldown_nodes: Option<Vec<WatchdogCooldownNodeEntry>>,
    ) -> Result<(), String> {
        let mut slot = self
            .watchdog_snapshot
            .lock()
            .map_err(|e| format!("lock watchdog_snapshot failed: {e}"))?;
        let snap = slot.get_or_insert_with(|| {
            read_watchdog_state_snapshot(&self.paths.root_data_dir).unwrap_or_default()
        });
        let now_utc = Utc::now();
        let prev_updated_at = chrono::DateTime::parse_from_rfc3339(snap.updated_at.trim())
            .ok()
            .map(|dt| dt.with_timezone(&Utc));
        let elapsed_since_prev_sec = prev_updated_at
            .map(|prev| now_utc.signed_duration_since(prev).num_seconds().max(0) as u64)
            .unwrap_or(0);
        if let Some(backoffs) = active_backoffs {
            snap.active_backoffs = backoffs;
        } else if !snap.active_backoffs.is_empty() {
            snap.active_backoffs.retain(|entry| {
                entry
                    .backoff_until
                    .as_deref()
                    .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw.trim()).ok())
                    .map(|dt| dt.with_timezone(&Utc) > now_utc)
                    .unwrap_or(false)
            });
        }
        if let Some(cooldowns) = cooldown_nodes {
            snap.cooldown_nodes = cooldowns;
        } else if !snap.cooldown_nodes.is_empty() && elapsed_since_prev_sec > 0 {
            // Decay preserved cooldown durations before advancing `snap.updated_at` so non-watchdog
            // event writers (e.g. `account_guard`) never revive expired cooldown timers.
            const STATELESS_STAGE_MAX_AGE_SECS: u64 = 2 * 3600;
            snap.cooldown_nodes.retain_mut(|entry| {
                if entry.cooldown_remaining_sec > 0 {
                    entry.cooldown_remaining_sec =
                        entry.cooldown_remaining_sec.saturating_sub(elapsed_since_prev_sec);
                    entry.cooldown_remaining_sec > 0
                } else {
                    let stage = entry.stage.trim().to_ascii_lowercase();
                    matches!(
                        stage.as_str(),
                        "degraded" | "probation" | "recovery_pending"
                    ) && elapsed_since_prev_sec <= STATELESS_STAGE_MAX_AGE_SECS
                }
            });
        }
        snap.updated_at = now_utc.to_rfc3339();
        snap.push_event(event);
        write_watchdog_state_snapshot(&self.paths.root_data_dir, snap).map_err(|e| e.to_string())
    }

    /// Resolve the active `ProxyNode` attributed to a Mihomo log `group_name` when scoping early
    /// suspect-E2E wakeups (BUG-07a):
    /// Match a Mihomo log group token against `groups` with strict global precedence:
    /// 1. Full-table exact match against compiled `topology.group_names` first;
    /// 2. Full-table UNIQUE exact match against raw `g.name.trim()` (ambiguous duplicate raw names
    ///    return `None` instead of guessing the first row);
    /// 3. Full-table exact match against `g.id.trim()`.
    pub(in crate::commands) fn resolve_storm_log_named_group<'a>(
        trimmed_group: &str,
        groups: &'a [MultiGroup],
        topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    ) -> Option<&'a MultiGroup> {
        if trimmed_group.is_empty() {
            return None;
        }
        // Pass 1: full-table exact compiled topology name match.
        if let Some(g) = groups.iter().find(|g| {
            topology
                .group_names
                .get(g.id.trim())
                .is_some_and(|cn| cn.trim() == trimmed_group)
        }) {
            return Some(g);
        }
        // Pass 2: full-table unique raw group name match.
        let mut raw_matches = groups.iter().filter(|g| g.name.trim() == trimmed_group);
        if let Some(first) = raw_matches.next() {
            return if raw_matches.next().is_none() {
                Some(first)
            } else {
                None
            };
        }
        // Pass 3: exact group ID match.
        groups.iter().find(|g| g.id.trim() == trimmed_group)
    }

    /// Resolve a Mihomo dial-error group name to its active node, originating group identity,
    /// primary-route status, and global pre-acceleration fast-check eligibility:
    /// 1. Match named multi-groups by full-table compiled name first, then unique raw name, then ID.
    /// 2. Once a named group matches (`Some(g)`), return `None` for `CircuitOpen` or otherwise
    ///    `resolve_valid_group_active_node(g, nodes)` — NEVER falling back to the primary single
    ///    node even when the matched group has no valid active node.
    /// 3. In `RouteTargetMode::Single`, map to `cfg.active_single_node_id` ONLY when no named
    ///    group matched AND `group_name == SINGLE_NODE_GROUP_NAME || is_primary_alias`.
    /// 4. In `RouteTargetMode::Group`, `is_primary_alias` resolves STRICTLY via
    ///    [`resolve_verified_primary_group_id`] — NEVER falling back to DB enumeration order.
    pub(in crate::commands) fn resolve_storm_log_target<'a>(
        group_name: &str,
        cfg: &AppConfig,
        nodes: &'a [catcloud_core::models::ProxyNode],
        groups: &[MultiGroup],
        topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    ) -> Option<(
        &'a catcloud_core::models::ProxyNode,
        Option<String>,
        bool,
        bool,
    )> {
        let trimmed_group = group_name.trim();
        if trimmed_group.is_empty() {
            return None;
        }
        let matched_group = Self::resolve_storm_log_named_group(trimmed_group, groups, topology);
        let is_primary_alias = trimmed_group == "🚀 节点选择"
            || trimmed_group.eq_ignore_ascii_case("PROXY")
            || trimmed_group.eq_ignore_ascii_case("GLOBAL");
        if let Some(g) = matched_group {
            if g.state == catcloud_core::models::MultiGroupState::CircuitOpen {
                return None;
            }
            let active = crate::commands::resolve_valid_group_active_node(g, nodes)?;
            let primary_gid = resolve_verified_primary_group_id(cfg, groups, nodes, Some(topology));
            let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
            let enabled_member_count = if is_pure_front_group(topology, g) {
                topology
                    .group_members
                    .get(&g.id)
                    .map_or(0, Vec::len)
            } else {
                crate::commands::count_enabled_group_members(g, nodes)
            };
            let eligible = is_group_eligible_for_global_preaccel_fast_check(
                g,
                is_primary,
                topology,
                enabled_member_count,
            );
            Some((active, Some(g.id.clone()), is_primary, eligible))
        } else if cfg.route_mode == catcloud_core::models::RouteTargetMode::Single {
            (trimmed_group == catcloud_core::core_adapter::SINGLE_NODE_GROUP_NAME
                || is_primary_alias)
                .then(|| {
                    cfg.active_single_node_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|id| !id.is_empty())
                        .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled))
                        .map(|n| (n, None, true, true))
                })
                .flatten()
        } else if is_primary_alias {
            let verified_primary_gid =
                resolve_verified_primary_group_id(cfg, groups, nodes, Some(topology))?;
            let g = groups.iter().find(|g| g.id == verified_primary_gid)?;
            if g.state == catcloud_core::models::MultiGroupState::CircuitOpen {
                return None;
            }
            let active = crate::commands::resolve_valid_group_active_node(g, nodes)?;
            Some((active, Some(g.id.clone()), true, true))
        } else {
            None
        }
    }

    /// Thin compatibility wrapper returning only the resolved active node from
    /// [`Self::resolve_storm_log_target`].
    #[cfg(test)]
    pub(in crate::commands) fn resolve_storm_log_active_node<'a>(
        group_name: &str,
        cfg: &AppConfig,
        nodes: &'a [catcloud_core::models::ProxyNode],
        groups: &[MultiGroup],
        topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    ) -> Option<&'a catcloud_core::models::ProxyNode> {
        Self::resolve_storm_log_target(group_name, cfg, nodes, groups, topology).map(|t| t.0)
    }

    /// Feed a live Mihomo log line into the session-storm & relay-dial tracker and wake the
    /// multi-group watchdog immediately when a proxy group hits a sustained dial-failure burst
    /// OR a configured enabled domestic pre-acceleration relay emits a direct dial timeout/error.
    pub fn observe_mihomo_log_for_storm(&self, level: &str, payload: &str) {
        let planned_closes = self.routing.read().is_ok_and(|routing| routing.planned_closes);
        let (should_wake, early_suspect_group, observed_epoch) = self
            .session_storm_tracker
            .lock()
            .ok()
            .map(|mut tracker| {
                let now = Instant::now();
                if planned_closes {
                    tracker.suppress_planned_closes(now);
                }
                let (storm, relay, early_group, chronic_drip) =
                    tracker.observe_log_with_all_signals(level, payload, now);
                (
                    storm.is_some() || relay.is_some() || chronic_drip.is_some(),
                    early_group,
                    tracker.local_network_epoch(),
                )
            })
            .unwrap_or((false, None, 0));
        if should_wake {
            if self.local_network_epoch() == observed_epoch && !self.has_local_network_suppression()
            {
                self.watchdog_wake_notify.notify_one();
            }
        } else if let Some(group_name) = early_suspect_group {
            // Strictly scope early suspect-E2E wakeups to eligible business/primary/pure-front
            // groups whose active route actually traverses the global domestic pre-acceleration
            // domain (`GlobalPreAccel`), keeping direct, affinity-preaccel, and non-failover
            // single-node independent groups completely isolated.
            let cfg = self.snapshot_config();
            if cfg.preaccel.enabled
                && cfg.preaccel.auto_failover
                && cfg.proxy_mode != catcloud_core::models::ProxyMode::Direct
                && !self.chain_runtime.last_known_degraded_direct()
            {
                let (routing_version, topology) = self.routing_snapshot();
                let db_snapshot = self.storage.try_lock().ok().map(|db| {
                    (
                        db.list_nodes().unwrap_or_default(),
                        db.list_multi_groups().unwrap_or_default(),
                    )
                });
                if let Some((nodes, groups)) = db_snapshot {
                    let node_by_id: HashMap<&str, &catcloud_core::models::ProxyNode> =
                        nodes.iter().map(|n| (n.id.as_str(), n)).collect();
                    let target = Self::resolve_storm_log_target(
                        &group_name,
                        &cfg,
                        &nodes,
                        &groups,
                        &topology,
                    );
                    if let Some((active, group_id, is_primary, eligible)) = target
                        && eligible
                        && crate::watchdog::node_uses_global_domestic_preaccel(
                            active,
                            &node_by_id,
                            &topology,
                            &groups,
                        )
                        && self.local_network_epoch() == observed_epoch
                        && !self.has_local_network_suppression()
                    {
                        let entry_host_key = preaccel_exit_entry_host_key(active);
                        self.request_preaccel_suspect_e2e_check_with_context(
                            Some(group_name),
                            group_id,
                            entry_host_key,
                            is_primary,
                            routing_version,
                        );
                    }
                }
            }
        }
    }

    /// Synchronize the set of enabled domestic pre-acceleration relay `host:port` endpoints tracked
    /// by the real-time Mihomo log observer.
    pub fn sync_known_relay_endpoints(&self, endpoints: HashSet<String>) {
        if let Ok(mut tracker) = self.session_storm_tracker.lock() {
            tracker.set_known_relay_endpoints(endpoints);
        }
    }

    /// Drain unexpired per-endpoint domestic relay dial-failure alerts along with the monotonic
    /// `local_network_epoch` captured under the same lock, so consumers drop stale signals if a
    /// local interface transition or `DIRECT` outage occurs after draining.
    pub fn drain_relay_dial_alerts_with_epoch(
        &self,
    ) -> (HashMap<String, crate::watchdog::RelayDialAlert>, u64) {
        self.session_storm_tracker
            .lock()
            .map(|mut tracker| {
                let now = Instant::now();
                let alerts = tracker.drain_pending_relay_dial_alerts(now);
                (alerts, tracker.local_network_epoch())
            })
            .unwrap_or_default()
    }

    /// Drain unexpired per-endpoint domestic relay dial-failure alerts for preaccel guard consumption.
    pub fn drain_relay_dial_alerts(&self) -> HashMap<String, crate::watchdog::RelayDialAlert> {
        self.drain_relay_dial_alerts_with_epoch().0
    }

    /// Drain unexpired per-group session-storm alerts along with the monotonic `local_network_epoch`
    /// captured under the same lock, preventing post-drain local interface switches from blaming
    /// healthy overseas exits.
    pub fn drain_session_storm_alerts_with_epoch(
        &self,
    ) -> (HashMap<String, crate::watchdog::SessionStormAlert>, u64) {
        self.session_storm_tracker
            .lock()
            .map(|mut tracker| {
                let now = Instant::now();
                let alerts = tracker.drain_pending_alerts(now);
                (alerts, tracker.local_network_epoch())
            })
            .unwrap_or_default()
    }

    /// Drain unexpired per-group session-storm alerts for consumption by the watchdog loop.
    pub fn drain_session_storm_alerts(
        &self,
    ) -> HashMap<String, crate::watchdog::SessionStormAlert> {
        self.drain_session_storm_alerts_with_epoch().0
    }

    /// Drain unexpired per-group 10-minute chronic slow-drip alerts along with the monotonic
    /// `local_network_epoch` captured under the same lock.
    pub fn drain_chronic_drip_alerts_with_epoch(
        &self,
    ) -> (HashMap<String, crate::watchdog::ChronicDialDripAlert>, u64) {
        self.session_storm_tracker
            .lock()
            .map(|mut tracker| {
                let now = Instant::now();
                let alerts = tracker.drain_pending_chronic_drip_alerts(now);
                (alerts, tracker.local_network_epoch())
            })
            .unwrap_or_default()
    }

    /// Clear buffered 10-minute chronic slow-drip records and pending alerts for `group_name`
    /// (e.g. when upstream attribution guard holds and clears strikes on a confirmed upstream fault).
    pub fn clear_chronic_drip_for_group(&self, group_name: &str) {
        let group_name = group_name.trim();
        if group_name.is_empty() {
            return;
        }
        if let Ok(mut tracker) = self.session_storm_tracker.lock() {
            tracker.clear_chronic_drip_for_group(group_name);
        }
    }

    /// Clear residual session-storm logs and enter a short post-switch grace window for
    /// `group_name` so force-closing a departing node's stale connections never blames the new
    /// node for a phantom storm 2 seconds later.
    pub fn reset_session_storm_for_group(&self, group_name: &str) {
        let group_name = group_name.trim();
        if group_name.is_empty() {
            return;
        }
        if let Ok(mut tracker) = self.session_storm_tracker.lock() {
            tracker.reset_group_after_switch(group_name, Instant::now());
        }
        self.chain_runtime.mark_group_reset(group_name);
    }

    pub(crate) fn suppress_planned_closes(&self) {
        if let Ok(mut tracker) = self.session_storm_tracker.lock() {
            tracker.suppress_planned_closes(Instant::now());
        }
    }

    /// Pre-reserve a short-lived targeted manual close ticket for a specific connection ID or
    /// proxy group before awaiting the core adapter, avoiding a 30-second global grace window.
    pub(crate) fn begin_targeted_manual_close_at(
        &self,
        scope: TargetedManualCloseScope,
        now: Instant,
    ) -> u64 {
        let id = self
            .targeted_manual_close_next_id
            .fetch_add(1, Ordering::SeqCst);
        let mut guard = self
            .targeted_manual_close_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|t| now < t.expires_at);
        if guard.len() >= TARGETED_MANUAL_CLOSE_MAX_TICKETS {
            guard.remove(0);
        }
        guard.push(TargetedManualCloseTicket {
            id,
            scope,
            created_at: now,
            expires_at: now + TARGETED_MANUAL_CLOSE_INFLIGHT_TTL,
            confirmed: false,
        });
        id
    }

    /// Pre-reserve a targeted manual close ticket backed by an RAII guard that automatically
    /// cancels the ticket if dropped before [`TargetedManualCloseGuard::confirm`] is called.
    pub(crate) fn guard_targeted_manual_close(
        &self,
        scope: TargetedManualCloseScope,
    ) -> TargetedManualCloseGuard<'_> {
        self.guard_targeted_manual_close_at(scope, Instant::now())
    }

    pub(crate) fn guard_targeted_manual_close_at(
        &self,
        scope: TargetedManualCloseScope,
        now: Instant,
    ) -> TargetedManualCloseGuard<'_> {
        let ticket_id = self.begin_targeted_manual_close_at(scope, now);
        TargetedManualCloseGuard {
            state: self,
            ticket_id,
            confirmed: false,
        }
    }

    /// Promote an in-flight targeted manual close ticket to confirmed with its bounded post-close
    /// deduction window so `SilentDropDetector` discounts only that connection or group.
    pub(crate) fn confirm_targeted_manual_close_at(&self, ticket_id: u64, now: Instant) {
        let mut guard = self
            .targeted_manual_close_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|t| t.id == ticket_id || now < t.expires_at);
        if let Some(ticket) = guard.iter_mut().find(|t| t.id == ticket_id) {
            ticket.confirmed = true;
            ticket.expires_at = now + TARGETED_MANUAL_CLOSE_CONFIRMED_TTL;
        }
    }

    /// Revoke an unconfirmed/failed/zero-close targeted manual close ticket immediately.
    pub(crate) fn cancel_targeted_manual_close(&self, ticket_id: u64) {
        let mut guard = self
            .targeted_manual_close_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|t| t.id != ticket_id);
    }

    /// Snapshot all unexpired targeted manual close connection IDs and group scopes at `now`.
    pub(crate) fn snapshot_active_targeted_manual_closes(
        &self,
        now: Instant,
    ) -> ActiveTargetedManualCloses {
        let mut guard = self
            .targeted_manual_close_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|t| now < t.expires_at);
        let mut active = ActiveTargetedManualCloses::default();
        for ticket in guard.iter() {
            match &ticket.scope {
                TargetedManualCloseScope::ConnectionId(cid) => {
                    let trimmed = cid.trim();
                    if !trimmed.is_empty() {
                        active.connection_ids.insert(trimmed.to_string());
                    }
                }
                TargetedManualCloseScope::Group {
                    group_id,
                    proxy_names,
                } => {
                    if let Some(gid) = group_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        active.group_ids.insert(gid.to_string());
                    }
                    for name in proxy_names {
                        let trimmed = name.trim();
                        if !trimmed.is_empty() {
                            active.group_proxy_names.insert(trimmed.to_string());
                        }
                    }
                }
            }
        }
        active
    }

    /// Clear buffered storm logs across all proxy groups and enter a short global grace window
    /// after domestic pre-acceleration relay failover / faulty-relay zombie drain so relay
    /// teardown errors are never falsely blamed on innocent overseas exit nodes.
    pub fn reset_all_session_storms_after_relay_failover(&self) {
        if let Ok(mut tracker) = self.session_storm_tracker.lock() {
            tracker.reset_all_groups_after_relay_failover(Instant::now());
        }
    }

    /// Return `true` while the global post-relay-failover storm grace window is still active
    /// (covering concurrent control-plane drains triggered from `commands/preaccel/ctrl.rs`).
    pub fn is_in_relay_failover_storm_grace(&self) -> bool {
        self.session_storm_tracker
            .lock()
            .ok()
            .is_some_and(|tracker| tracker.is_in_relay_failover_grace(Instant::now()))
    }

    /// Return `true` while an intentional planned connection drain is active or occurred within
    /// `window`, preventing silent-drop detection from blaming planned route/relay teardown.
    pub fn is_in_planned_close_window(&self, window: Duration) -> bool {
        if self.routing.read().is_ok_and(|routing| routing.planned_closes) {
            return true;
        }
        self.session_storm_tracker
            .lock()
            .ok()
            .is_some_and(|tracker| tracker.is_in_planned_close_window(Instant::now(), window))
    }

    /// Monotonic epoch bumped on trusted local TUN interface transitions or `DIRECT` outage
    /// threshold crossings.
    pub fn local_network_epoch(&self) -> u64 {
        self.session_storm_tracker
            .lock()
            .ok()
            .map(|tracker| tracker.local_network_epoch())
            .unwrap_or(0)
    }

    /// Return `true` while the 15-second TUN default-interface transition grace window is active.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_in_local_interface_grace(&self) -> bool {
        self.session_storm_tracker
            .lock()
            .ok()
            .is_some_and(|tracker| tracker.is_in_local_interface_grace(Instant::now()))
    }

    /// Return `true` when either a local TUN interface transition grace window OR the `DIRECT`
    /// local-outage threshold is active (suppressing proxy/relay blame).
    pub fn has_local_network_suppression(&self) -> bool {
        self.session_storm_tracker
            .lock()
            .ok()
            .is_some_and(|mut tracker| tracker.local_transition_or_direct_outage(Instant::now()))
    }

    /// Return `true` when recent local `DIRECT` network failures indicate a host/ISP outage.
    pub fn has_recent_direct_outage(&self) -> bool {
        self.session_storm_tracker
            .lock()
            .ok()
            .is_some_and(|mut tracker| tracker.has_recent_direct_outage(Instant::now()))
    }

    /// Read-only count of sub-storm proxy-group transport error drips within `window` (never alters
    /// storm thresholds or triggers alerts; used solely as corroboration for chronic degradation).
    pub fn recent_substorm_error_count(&self, group_name: &str, window: Duration) -> usize {
        self.session_storm_tracker
            .lock()
            .ok()
            .map(|tracker| tracker.recent_substorm_error_count(group_name, window, Instant::now()))
            .unwrap_or(0)
    }

    /// Record a read-only L2 throughput degradation hint for `node_id` (bounded to 64 entries).
    pub fn record_active_l2_degradation_hint(
        &self,
        node_id: &str,
        up_mbps: Option<f64>,
        down_mbps: Option<f64>,
    ) {
        let key = node_id.trim();
        if key.is_empty() {
            return;
        }
        let now = Instant::now();
        let max_age = Duration::from_secs(35 * 60);
        if let Ok(mut guard) = self.active_l2_degradation_hints.write() {
            guard.retain(|_, v| now.saturating_duration_since(v.measured_at) <= max_age);
            if guard.len() >= 64 && !guard.contains_key(key) {
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.measured_at)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest);
                }
            }
            guard.insert(
                key.to_string(),
                ActiveL2DegradationHint {
                    up_mbps,
                    down_mbps,
                    measured_at: now,
                },
            );
        }
    }

    /// Clear any cached L2 throughput degradation hint for `node_id`.
    pub fn clear_active_l2_degradation_hint(&self, node_id: &str) {
        let key = node_id.trim();
        if key.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.active_l2_degradation_hints.write() {
            guard.remove(key);
        }
    }

    /// Read a fresh L2 throughput degradation hint for `node_id` within `max_age`.
    pub fn active_l2_degradation_hint(
        &self,
        node_id: &str,
        max_age: Duration,
    ) -> Option<ActiveL2DegradationHint> {
        let key = node_id.trim();
        if key.is_empty() {
            return None;
        }
        let now = Instant::now();
        self.active_l2_degradation_hints
            .read()
            .ok()
            .and_then(|guard| guard.get(key).copied())
            .filter(|hint| now.saturating_duration_since(hint.measured_at) <= max_age)
    }

    /// Record the monotonic timestamp of an automatic domestic pre-accel switch or smooth return.
    pub fn record_preaccel_auto_switch_at(&self) {
        let mut guard = self
            .preaccel_auto_switch_cooldown_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(Instant::now());
    }

    /// Return `true` when at least `cooldown` has elapsed since the last automatic domestic
    /// pre-acceleration switch (or none has been recorded yet).
    pub fn is_preaccel_auto_switch_cooldown_elapsed(&self, cooldown: Duration) -> bool {
        let guard = self
            .preaccel_auto_switch_cooldown_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.is_none_or(|ts| ts.elapsed() >= cooldown)
    }

    /// Record whether `cfg.preaccel.active_relay_id` was placed there by automatic failover
    /// (`true`) vs explicit user/CLI selection or cold start (`false`).
    pub fn set_preaccel_active_relay_is_auto_failover(&self, is_auto: bool) {
        self.preaccel_active_relay_is_auto_failover
            .store(is_auto, Ordering::SeqCst);
    }

    /// Return `true` only when the current configured domestic relay is the result of an
    /// automatic failover away from a higher-priority relay.
    pub fn is_preaccel_active_relay_auto_failover(&self) -> bool {
        self.preaccel_active_relay_is_auto_failover
            .load(Ordering::SeqCst)
    }

    /// Read the current monotonic guard ownership sequence without advancing it.
    pub fn current_preaccel_guard_ownership_seq(&self) -> u64 {
        self.preaccel_guard_ownership_seq.load(Ordering::SeqCst)
    }

    /// Allocate the next monotonic guard ownership sequence (`>= 1`).
    pub fn next_preaccel_guard_ownership_seq(&self) -> u64 {
        self.preaccel_guard_ownership_seq
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    /// Return the monotonic ownership sequence of the latest explicit user/CLI pin-clear request.
    pub fn last_manual_clear_pin_seq(&self) -> u64 {
        self.preaccel_guard_last_manual_clear_seq
            .load(Ordering::SeqCst)
    }

    /// Return `true` when an explicit user/CLI pin-clear request (either still pending in the slot
    /// OR already published) carries an ownership sequence strictly newer than `min_seq`.
    pub fn has_pending_preaccel_guard_clear_pin_after(&self, min_seq: u64) -> bool {
        if self.last_manual_clear_pin_seq() > min_seq {
            return true;
        }
        self.preaccel_guard_clear_pin_requested
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|(req_seq, _)| req_seq > min_seq)
    }

    /// Signal `preaccel_guard` to clear its in-memory single-relay emergency pin and E2E
    /// blackhole set on its next tick (e.g. after explicit user/CLI relay selection), and clear
    /// automatic cross-cloud exit-relay return inhibitions so explicit selections take effect immediately.
    /// Allocates the monotonic ownership sequence INSIDE `preaccel_guard_clear_pin_requested.lock()`
    /// alongside `preaccel_guard_last_manual_clear_seq` so sequence assignment and slot insertion
    /// are strictly linearized against concurrent guard commit gates.
    pub fn request_preaccel_guard_clear_pin(&self) {
        self.clear_all_preaccel_exit_relay_inhibits();
        let req_session_id = self.last_known_core_session_id();
        let mut slot = self
            .preaccel_guard_clear_pin_requested
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let req_seq = self.next_preaccel_guard_ownership_seq();
        self.preaccel_guard_last_manual_clear_seq
            .fetch_max(req_seq, Ordering::SeqCst);
        self.chain_runtime.advance_manual_clear_seq(req_seq);
        *slot = Some(slot.map_or((req_seq, req_session_id), |(prev_seq, prev_sid)| {
            (prev_seq.max(req_seq), prev_sid.max(req_session_id))
        }));
    }

    /// Record a confirmed cross-cloud E2E failure for `(exit_entry_key, relay_dial_key)` with
    /// exponential backoff (`20m -> 60m -> 180m` within a 3h sliding window). Returns
    /// `(strikes_in_window, inhibit_duration)`.
    pub fn record_preaccel_exit_relay_inhibit(
        &self,
        exit_entry_key: &str,
        relay_dial_key: &str,
        now: Instant,
    ) -> (u32, Duration) {
        let mut guard = self
            .preaccel_exit_relay_inhibit
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| {
            now < entry.inhibit_until
                || now.saturating_duration_since(entry.last_hit_at)
                    <= PREACCEL_EXIT_RELAY_INHIBIT_WINDOW
        });
        let key = (exit_entry_key.to_string(), relay_dial_key.to_string());
        let next_strikes = guard
            .get(&key)
            .filter(|prev| {
                now.saturating_duration_since(prev.last_hit_at)
                    <= PREACCEL_EXIT_RELAY_INHIBIT_WINDOW
            })
            .map_or(1, |prev| prev.strikes.saturating_add(1));
        let duration = match next_strikes {
            1 => PREACCEL_EXIT_RELAY_INHIBIT_STEP1,
            2 => PREACCEL_EXIT_RELAY_INHIBIT_STEP2,
            _ => PREACCEL_EXIT_RELAY_INHIBIT_STEP3,
        };
        if !guard.contains_key(&key) && guard.len() >= PREACCEL_EXIT_RELAY_INHIBIT_MAX_ENTRIES {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.last_hit_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            key,
            PreAccelExitRelayInhibitEntry {
                strikes: next_strikes,
                last_hit_at: now,
                inhibit_until: now + duration,
            },
        );
        (next_strikes, duration)
    }

    /// Snapshot active return inhibitions partitioned strictly into three disjoint buckets:
    /// - `relay_wide`: confirmed exit-independent (`"*"`) inhibitions;
    /// - `primary_per_exit`: per-exit inhibitions hitting any physical entry traversed by the
    ///   primary route (including entries physically shared with independent groups);
    /// - `independent_only_per_exit`: per-exit inhibitions hitting ONLY non-primary independent
    ///   groups (excluded from `effective_for_primary_return()`).
    pub fn snapshot_partitioned_inhibited_relay_dial_keys(
        &self,
        entries: &PartitionedPreAccelEntryHostKeys,
        now: Instant,
    ) -> PartitionedPreAccelRelayInhibitions {
        let mut guard = self
            .preaccel_exit_relay_inhibit
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| {
            now < entry.inhibit_until
                || now.saturating_duration_since(entry.last_hit_at)
                    <= PREACCEL_EXIT_RELAY_INHIBIT_WINDOW
        });
        let mut out = PartitionedPreAccelRelayInhibitions::default();
        for ((entry_key, relay_dial_key), entry) in guard.iter() {
            if now >= entry.inhibit_until {
                continue;
            }
            if entry_key.as_str() == PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY {
                out.relay_wide.insert(relay_dial_key.clone());
            } else if entries.primary_entry_keys.contains(entry_key) {
                out.primary_per_exit.insert(relay_dial_key.clone());
            } else if entries.independent_entry_keys.contains(entry_key) {
                out.independent_only_per_exit.insert(relay_dial_key.clone());
            }
        }
        out.independent_only_per_exit
            .retain(|dk| !out.relay_wide.contains(dk) && !out.primary_per_exit.contains(dk));
        out
    }

    /// Snapshot all `relay_dial_key` values currently under return inhibition for any physical exit
    /// entry in `entry_keys`, as well as any relay-wide global inhibition keyed by
    /// [`PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY`] (including when `entry_keys` is empty).
    pub fn snapshot_inhibited_relay_dial_keys_for_entries(
        &self,
        entry_keys: &HashSet<String>,
        now: Instant,
    ) -> HashSet<String> {
        let mut guard = self
            .preaccel_exit_relay_inhibit
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| {
            now < entry.inhibit_until
                || now.saturating_duration_since(entry.last_hit_at)
                    <= PREACCEL_EXIT_RELAY_INHIBIT_WINDOW
        });
        guard
            .iter()
            .filter(|((entry_key, _), entry)| {
                now < entry.inhibit_until
                    && (entry_key.as_str() == PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY
                        || entry_keys.contains(entry_key))
            })
            .map(|((_, relay_dial_key), _)| relay_dial_key.clone())
            .collect()
    }

    /// Return `true` if any active (unexpired) per-exit or global (`"*"`) return inhibition exists.
    pub fn has_any_active_preaccel_exit_relay_inhibit(&self, now: Instant) -> bool {
        let mut guard = self
            .preaccel_exit_relay_inhibit
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| {
            now < entry.inhibit_until
                || now.saturating_duration_since(entry.last_hit_at)
                    <= PREACCEL_EXIT_RELAY_INHIBIT_WINDOW
        });
        guard.values().any(|entry| now < entry.inhibit_until)
    }

    /// Return `true` if any active (unexpired) exit-specific (non-global) return inhibition exists.
    pub fn has_any_active_per_exit_preaccel_relay_inhibit(&self, now: Instant) -> bool {
        let mut guard = self
            .preaccel_exit_relay_inhibit
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| {
            now < entry.inhibit_until
                || now.saturating_duration_since(entry.last_hit_at)
                    <= PREACCEL_EXIT_RELAY_INHIBIT_WINDOW
        });
        guard.iter().any(|((entry_key, _), entry)| {
            now < entry.inhibit_until
                && entry_key.as_str() != PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY
        })
    }

    /// Clear all automatic cross-cloud exit-relay return inhibitions (e.g. explicit user/CLI selection).
    pub fn clear_all_preaccel_exit_relay_inhibits(&self) {
        let mut guard = self
            .preaccel_exit_relay_inhibit
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    /// Clear all cross-cloud exit-relay return inhibitions associated with `relay_id` (e.g. after
    /// the user successfully edits or deletes that relay).
    pub fn clear_preaccel_exit_relay_inhibit_for_relay_id(&self, relay_id: &str) {
        let prefix = format!("{relay_id}@");
        let mut guard = self
            .preaccel_exit_relay_inhibit
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|(_, relay_dial_key), _| !relay_dial_key.starts_with(&prefix));
    }

    /// Consume the one-shot `preaccel_guard` pin/blackhole clear request, returning
    /// `Some((req_ownership_seq, req_session_id))`.
    pub fn take_preaccel_guard_clear_pin(&self) -> Option<(u64, u64)> {
        self.preaccel_guard_clear_pin_requested
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// Advance the process-wide monotonic domestic relay health publication epoch so any in-flight
    /// selection commit or controller dispatch holding an older health snapshot detects staleness.
    pub fn bump_preaccel_health_publish_epoch(&self) -> u64 {
        self.preaccel_health_publish_epoch
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    /// Read the current monotonic domestic relay health publication epoch.
    pub fn preaccel_health_publish_epoch(&self) -> u64 {
        self.preaccel_health_publish_epoch.load(Ordering::SeqCst)
    }

    /// Snapshot per-relay in-process monotonic metric versions `(throughput_ver, rtt_ver)`.
    pub fn snapshot_relay_health_row_version(&self, relay_id: &str) -> (u64, u64) {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return (0, 0);
        }
        let guard = self
            .relay_health_row_versions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.get(rid).copied().unwrap_or((0, 0))
    }

    /// Advance per-relay monotonic in-process metric versions (`throughput_ver` and/or `rtt_ver`)
    /// AND the process-wide `preaccel_health_publish_epoch` on every committed DB health write.
    pub fn bump_relay_health_row_version(
        &self,
        relay_id: &str,
        touched_throughput: bool,
        touched_rtt: bool,
    ) {
        let rid = relay_id.trim();
        if !rid.is_empty() && (touched_throughput || touched_rtt) {
            let mut guard = self
                .relay_health_row_versions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let entry = guard.entry(rid.to_string()).or_insert((0, 0));
            if touched_throughput {
                entry.0 = entry.0.saturating_add(1);
            }
            if touched_rtt {
                entry.1 = entry.1.saturating_add(1);
            }
        }
        self.bump_preaccel_health_publish_epoch();
    }

    /// Advance the monotonic `core_session_id` high-water floor for smooth-return/soft-failover
    /// graces immediately upon every real core session transition (even when the grace table is
    /// empty) so late writes from superseded sessions are always rejected.
    pub fn advance_preaccel_smooth_return_grace_session_floor(&self, core_session_id: u64) {
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let floor = self
            .preaccel_smooth_return_grace_max_session_id
            .fetch_max(core_session_id, Ordering::SeqCst)
            .max(core_session_id);
        guard.retain(|g| g.core_session_id >= floor && now <= g.expires_at);
    }

    fn record_preaccel_grace_internal(
        &self,
        core_session_id: u64,
        departed_relay_name: String,
        new_relay_name: String,
        grace_duration: Duration,
        is_soft_degraded_failover: bool,
        is_confirmed: bool,
    ) -> Option<u64> {
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        // Monotonic session high-water mark (atomic `fetch_max` inside table lock so the floor can
        // NEVER regress even under concurrent callers!): reject late writes from an older session
        // EVEN WHEN the active grace table is currently empty!
        let max_seen = self
            .preaccel_smooth_return_grace_max_session_id
            .load(Ordering::SeqCst);
        if core_session_id < max_seen {
            return None;
        }
        let floor = self
            .preaccel_smooth_return_grace_max_session_id
            .fetch_max(core_session_id, Ordering::SeqCst)
            .max(core_session_id);
        if core_session_id < floor {
            return None;
        }
        // Only prune expired entries (`now > expires_at`) and strictly superseded older-session records.
        guard.retain(|g| g.core_session_id >= floor && now <= g.expires_at);
        let new_expires_at = now + grace_duration;
        // When at or above soft capacity, ONLY deduplicate a strictly dominated confirmed duplicate
        // for the same `(session, departed_relay_name)` whose absolute deadline `g.expires_at` is
        // <= `new_expires_at` and whose protection class is not stronger — NEVER evict unrelated
        // active relays, NEVER replace a confirmed longer window with an unconfirmed reservation,
        // and NEVER silently extend an older 30m window's absolute expiry deadline!
        if guard.len() >= PREACCEL_SMOOTH_RETURN_GRACE_MAX_ENTRIES && is_confirmed {
            if let Some(dup_idx) = guard.iter().position(|g| {
                g.core_session_id == core_session_id
                    && g.departed_relay_name == departed_relay_name
                    && g.is_confirmed
                    && (!is_soft_degraded_failover || g.is_soft_degraded_failover)
                    && g.expires_at <= new_expires_at
            }) {
                guard.remove(dup_idx);
            }
        }
        if guard.len() >= PREACCEL_SMOOTH_RETURN_GRACE_HARD_CAP {
            // Hard anti-OOM ceiling: refuse to evict unrelated live windows; return `None` so
            // callers explicitly defer or compensate instead of pretending protection exists!
            return None;
        }
        let id = self
            .preaccel_smooth_return_grace_next_id
            .fetch_add(1, Ordering::SeqCst)
            .max(1);
        guard.push(PreAccelSmoothReturnGrace {
            id,
            core_session_id,
            departed_relay_name,
            new_relay_name,
            started_at: now,
            grace_duration,
            expires_at: new_expires_at,
            is_soft_degraded_failover,
            is_confirmed,
        });
        Some(id)
    }

    /// Record a confirmed 30-minute smooth-return grace window scoped to `core_session_id`.
    /// Returns `None` if rejected by the monotonic session watermark or hard anti-OOM cap.
    pub fn record_preaccel_smooth_return_grace(
        &self,
        core_session_id: u64,
        departed_relay_name: String,
        new_relay_name: String,
    ) -> Option<u64> {
        self.record_preaccel_grace_internal(
            core_session_id,
            departed_relay_name,
            new_relay_name,
            PREACCEL_SMOOTH_RETURN_GRACE_DURATION,
            false,
            true,
        )
    }

    /// Pre-reserve a 30-minute smooth-return grace window (`is_confirmed = false`) before
    /// dispatching an L2 reload so concurrent `Hold` ticks neither sever streams nor prematurely
    /// retire the reservation while the pre-switch carrier is still active.
    pub fn reserve_preaccel_smooth_return_grace(
        &self,
        core_session_id: u64,
        departed_relay_name: String,
        new_relay_name: String,
    ) -> Option<u64> {
        self.record_preaccel_grace_internal(
            core_session_id,
            departed_relay_name,
            new_relay_name,
            PREACCEL_SMOOTH_RETURN_GRACE_DURATION,
            false,
            false,
        )
    }

    /// Record a confirmed bounded 5-minute graceful-failover grace window scoped to
    /// `core_session_id` for a mildly throughput-degraded (non-collapsed, low-latency) relay.
    pub fn record_preaccel_soft_failover_grace(
        &self,
        core_session_id: u64,
        departed_relay_name: String,
        new_relay_name: String,
    ) -> Option<u64> {
        self.record_preaccel_grace_internal(
            core_session_id,
            departed_relay_name,
            new_relay_name,
            PREACCEL_SOFT_FAILOVER_GRACE_DURATION,
            true,
            true,
        )
    }

    /// Pre-reserve a bounded 5-minute soft-failover grace window (`is_confirmed = false`) before
    /// dispatching an L2 reload or selector PUT. Must be promoted via
    /// [`confirm_preaccel_smooth_return_grace`] once the departure is confirmed, or revoked via
    /// [`remove_preaccel_smooth_return_grace`] if the switch definitively did not depart.
    pub fn reserve_preaccel_soft_failover_grace(
        &self,
        core_session_id: u64,
        departed_relay_name: String,
        new_relay_name: String,
    ) -> Option<u64> {
        self.record_preaccel_grace_internal(
            core_session_id,
            departed_relay_name,
            new_relay_name,
            PREACCEL_SOFT_FAILOVER_GRACE_DURATION,
            true,
            false,
        )
    }

    /// Promote an owned reserved grace entry (`id`) to `is_confirmed = true`, setting its own
    /// confirmation start & absolute expiry (`now + entry.grace_duration`) and optionally updating
    /// `new_relay_name`, while leaving any earlier confirmed longer window's absolute deadline
    /// untouched in the table.
    /// - Rejects (and prunes) entries that have ALREADY EXPIRED (`now > entry.expires_at`) or
    ///   belong to a superseded `core_session_id` (`< max_seen`) — NEVER revives expired graces!
    /// - Idempotent on an already-confirmed non-expired entry: returns `true` WITHOUT extending
    ///   its existing `started_at` / `expires_at` deadline.
    pub fn confirm_preaccel_smooth_return_grace(
        &self,
        grace_id: u64,
        actual_new_relay_name: Option<&str>,
    ) -> bool {
        if grace_id == 0 {
            return false;
        }
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let max_seen = self
            .preaccel_smooth_return_grace_max_session_id
            .load(Ordering::SeqCst);
        let Some(pos) = guard.iter().position(|g| g.id == grace_id) else {
            return false;
        };
        if guard[pos].core_session_id < max_seen || now > guard[pos].expires_at {
            guard.remove(pos);
            return false;
        }
        let entry = &mut guard[pos];
        if !entry.is_confirmed {
            entry.started_at = now;
            entry.expires_at = now + entry.grace_duration;
            entry.is_confirmed = true;
        }
        if let Some(new_name) = actual_new_relay_name.map(str::trim).filter(|s| !s.is_empty()) {
            entry.new_relay_name = new_name.to_string();
        }
        true
    }

    /// Refresh the start timestamp (and optionally updated actual landing relay name) of an owned
    /// smooth-return / graceful-failover grace record upon confirmed landing.
    pub fn refresh_preaccel_smooth_return_grace_with_new_relay(
        &self,
        grace_id: u64,
        actual_new_relay_name: Option<&str>,
    ) {
        let _ = self.confirm_preaccel_smooth_return_grace(grace_id, actual_new_relay_name);
    }

    /// Refresh the start timestamp of an owned smooth-return grace record upon confirmed landing.
    pub fn refresh_preaccel_smooth_return_grace(&self, grace_id: u64) {
        let _ = self.confirm_preaccel_smooth_return_grace(grace_id, None);
    }

    /// Remove ONLY the grace record created by a failed smooth-return attempt, keeping all other
    /// still-valid grace windows intact.
    pub fn remove_preaccel_smooth_return_grace(&self, grace_id: u64) {
        if grace_id == 0 {
            return;
        }
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|g| g.id != grace_id);
    }

    /// Remove active grace records for `core_session_id` whose `departed_relay_name` matches any
    /// name in `relay_names`, preserving unrelated relays and records from other sessions.
    pub fn remove_preaccel_smooth_return_graces_for_relays_in_session(
        &self,
        core_session_id: u64,
        relay_names: &[String],
    ) {
        let targets: HashSet<&str> = relay_names
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if targets.is_empty() {
            return;
        }
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|g| {
            !(g.core_session_id == core_session_id
                && targets.contains(g.departed_relay_name.as_str()))
        });
    }

    /// Remove ONLY **confirmed** (`is_confirmed == true`) grace records for `core_session_id`
    /// matching `relay_names` whose `started_at < observed_at`, strictly preserving both in-flight
    /// pre-switch reservations (`is_confirmed == false`) AND newer confirmed graces created after
    /// the caller's carrier observation (`started_at >= observed_at`).
    pub fn remove_confirmed_preaccel_graces_for_relays_in_session_before(
        &self,
        core_session_id: u64,
        relay_names: &[String],
        observed_at: Instant,
    ) {
        let targets: HashSet<&str> = relay_names
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if targets.is_empty() {
            return;
        }
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|g| {
            !(g.core_session_id == core_session_id
                && g.is_confirmed
                && g.started_at < observed_at
                && targets.contains(g.departed_relay_name.as_str()))
        });
    }

    /// Remove ONLY **confirmed** (`is_confirmed == true`) grace records for `core_session_id`
    /// matching `relay_names`, strictly preserving in-flight pre-switch reservations
    /// (`is_confirmed == false`).
    pub fn remove_confirmed_preaccel_graces_for_relays_in_session(
        &self,
        core_session_id: u64,
        relay_names: &[String],
    ) {
        let targets: HashSet<&str> = relay_names
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if targets.is_empty() {
            return;
        }
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|g| {
            !(g.core_session_id == core_session_id
                && g.is_confirmed
                && targets.contains(g.departed_relay_name.as_str()))
        });
    }

    /// Return `true` when `relay_name` has either an in-flight unconfirmed reservation OR a grace
    /// window created at or after `not_before`, so narrow stale-peer cleanup NEVER bypasses a
    /// concurrent smooth switch or failover reservation.
    pub fn has_concurrent_or_unconfirmed_grace_for_relay(
        &self,
        core_session_id: u64,
        relay_name: &str,
        not_before: Instant,
        now: Instant,
    ) -> bool {
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|g| now <= g.expires_at);
        guard.iter().any(|g| {
            g.core_session_id == core_session_id
                && g.departed_relay_name == relay_name
                && (!g.is_confirmed || g.started_at >= not_before)
        })
    }

    /// Clear all active smooth-return grace windows (e.g. on manual relay change or full pool reset).
    pub fn clear_preaccel_smooth_return_grace(&self) {
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    /// Snapshot all active grace windows matching `core_session_id` within TTL (read-only across
    /// sessions: only prunes truly expired entries and NEVER deletes records of another session).
    pub fn snapshot_active_preaccel_smooth_return_graces(
        &self,
        core_session_id: u64,
        now: Instant,
    ) -> Vec<PreAccelSmoothReturnGrace> {
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|g| now <= g.expires_at);
        guard
            .iter()
            .filter(|g| g.core_session_id == core_session_id)
            .cloned()
            .collect()
    }

    /// Return `true` when `relay_name` is currently protected by any active grace window for
    /// `core_session_id` (only prunes truly expired entries, never destroying other sessions).
    pub fn is_relay_protected_by_smooth_return_grace(
        &self,
        core_session_id: u64,
        relay_name: &str,
        now: Instant,
    ) -> bool {
        let mut guard = self
            .preaccel_smooth_return_grace
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|g| now <= g.expires_at);
        guard
            .iter()
            .any(|g| g.core_session_id == core_session_id && g.departed_relay_name == relay_name)
    }

    /// Allocate the next monotonic batch sequence number for background domestic relay checks.
    pub fn next_preaccel_maint_batch_seq(&self) -> u64 {
        self.preaccel_maint_batch_seq
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    /// Record a committed full-blood healthy observation for `relay_id` bound to
    /// `endpoint_fingerprint`, `batch_seq`, and `now`. Enforces 90-minute freshness, consecutive
    /// batch adjacency (allowing at most `PREACCEL_HEALTHY_STREAK_MAX_REF_FAULT_SKIPS` reference-
    /// fault exempt batches in between), and matching endpoint fingerprint.
    pub fn record_preaccel_high_priority_healthy_pass(
        &self,
        relay_id: &str,
        endpoint_fingerprint: &str,
        batch_seq: u64,
        now: Instant,
    ) -> u32 {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return 0;
        }
        let mut guard = self
            .preaccel_high_priority_healthy_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let next_streak = match guard.get(rid) {
            Some(prev)
                if prev.endpoint_fingerprint == endpoint_fingerprint
                    && now.saturating_duration_since(prev.last_updated_at)
                        <= PREACCEL_HEALTHY_STREAK_MAX_AGE
                    && batch_seq > prev.last_batch_seq
                    && batch_seq
                        <= prev
                            .last_batch_seq
                            .saturating_add(1)
                            .saturating_add(u64::from(prev.skipped_ref_fault_batches)) =>
            {
                prev.streak.saturating_add(1)
            }
            _ => 1,
        };
        guard.insert(
            rid.to_string(),
            PreAccelHealthyStreakEntry {
                streak: next_streak,
                last_updated_at: now,
                last_batch_seq: batch_seq,
                endpoint_fingerprint: endpoint_fingerprint.to_string(),
                skipped_ref_fault_batches: 0,
            },
        );
        next_streak
    }

    /// Record a reference-node-exempt batch (`UpdateDirectRttOnly`) for `relay_id`: preserves an
    /// active streak across at most `PREACCEL_HEALTHY_STREAK_MAX_REF_FAULT_SKIPS` batches within
    /// `PREACCEL_HEALTHY_STREAK_MAX_AGE`, clearing it once the cap or age window is exceeded.
    pub fn record_preaccel_high_priority_ref_fault_skip(
        &self,
        relay_id: &str,
        endpoint_fingerprint: &str,
        now: Instant,
    ) {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return;
        }
        let mut guard = self
            .preaccel_high_priority_healthy_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let keep = if let Some(entry) = guard.get_mut(rid) {
            if entry.endpoint_fingerprint == endpoint_fingerprint
                && now.saturating_duration_since(entry.last_updated_at)
                    <= PREACCEL_HEALTHY_STREAK_MAX_AGE
                && entry.skipped_ref_fault_batches < PREACCEL_HEALTHY_STREAK_MAX_REF_FAULT_SKIPS
            {
                entry.skipped_ref_fault_batches = entry.skipped_ref_fault_batches.saturating_add(1);
                true
            } else {
                false
            }
        } else {
            false
        };
        if !keep {
            guard.remove(rid);
        }
    }

    /// Increment and return the consecutive bidirectional healthy streak for `relay_id`
    /// (convenience helper advancing an internal sequence for single-relay tests).
    #[allow(dead_code)]
    pub fn increment_preaccel_high_priority_healthy_streak(&self, relay_id: &str) -> u32 {
        let seq = self.next_preaccel_maint_batch_seq();
        self.record_preaccel_high_priority_healthy_pass(relay_id, "", seq, Instant::now())
    }

    /// Reset the consecutive bidirectional healthy streak for `relay_id`.
    pub fn reset_preaccel_high_priority_healthy_streak(&self, relay_id: &str) {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return;
        }
        let mut guard = self
            .preaccel_high_priority_healthy_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(rid);
    }

    /// Reset the consecutive bidirectional healthy streak for `relay_id` ONLY when its recorded
    /// endpoint fingerprint still matches `expected_fp` (or is legacy-unscoped), so a stale batch
    /// rejected on endpoint mismatch never wipes a newer healthy streak for an edited endpoint.
    pub fn reset_preaccel_high_priority_healthy_streak_if_endpoint_matches(
        &self,
        relay_id: &str,
        expected_fp: &str,
    ) {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return;
        }
        let mut guard = self
            .preaccel_high_priority_healthy_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let matches = guard.get(rid).is_some_and(|e| {
            e.endpoint_fingerprint.is_empty() || e.endpoint_fingerprint == expected_fp
        });
        if matches {
            guard.remove(rid);
        }
    }

    /// Snapshot per-relay consecutive bidirectional healthy streaks validated against current
    /// relay endpoint fingerprints and `PREACCEL_HEALTHY_STREAK_MAX_AGE`.
    pub fn snapshot_preaccel_high_priority_healthy_streaks_for_relays(
        &self,
        relays: &[catcloud_core::models::PreAccelRelay],
        now: Instant,
    ) -> HashMap<String, u32> {
        let guard = self
            .preaccel_high_priority_healthy_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let fp_by_id: HashMap<&str, String> = relays
            .iter()
            .map(|r| (r.id.as_str(), preaccel_relay_endpoint_fingerprint(r)))
            .collect();
        guard
            .iter()
            .filter_map(|(id, entry)| {
                let fresh = now.saturating_duration_since(entry.last_updated_at)
                    <= PREACCEL_HEALTHY_STREAK_MAX_AGE;
                let fp_ok = fp_by_id
                    .get(id.as_str())
                    .is_some_and(|fp| entry.endpoint_fingerprint.is_empty() || entry.endpoint_fingerprint == *fp);
                (fresh && fp_ok).then(|| (id.clone(), entry.streak))
            })
            .collect()
    }

    /// Returns `true` when BOTH distinct domestic relays passed the exact same background
    /// bidirectional throughput check batch (`last_batch_seq > 0`, equal `last_batch_seq`, zero
    /// reference-fault skips) within `max_age` of `now`, with matching endpoint fingerprints and
    /// live persisted bidirectional throughput `>= min_mbps` in both directions.
    pub fn has_recent_same_batch_full_health_pair(
        &self,
        relay_a: &catcloud_core::models::PreAccelRelay,
        relay_b: &catcloud_core::models::PreAccelRelay,
        max_age: Duration,
        min_mbps: f64,
        now: Instant,
    ) -> bool {
        if relay_a.id == relay_b.id {
            return false;
        }
        let speed_ok = |r: &catcloud_core::models::PreAccelRelay| {
            r.last_up_mbps.is_some_and(|v| v.is_finite() && v >= min_mbps)
                && r.last_down_mbps
                    .is_some_and(|v| v.is_finite() && v >= min_mbps)
        };
        if !speed_ok(relay_a) || !speed_ok(relay_b) {
            return false;
        }
        let fp_a = preaccel_relay_endpoint_fingerprint(relay_a);
        let fp_b = preaccel_relay_endpoint_fingerprint(relay_b);
        let guard = self
            .preaccel_high_priority_healthy_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (Some(ea), Some(eb)) = (guard.get(&relay_a.id), guard.get(&relay_b.id)) else {
            return false;
        };
        ea.last_batch_seq > 0
            && ea.last_batch_seq == eb.last_batch_seq
            && ea.skipped_ref_fault_batches == 0
            && eb.skipped_ref_fault_batches == 0
            && now.saturating_duration_since(ea.last_updated_at) <= max_age
            && now.saturating_duration_since(eb.last_updated_at) <= max_age
            && (ea.endpoint_fingerprint.is_empty() || ea.endpoint_fingerprint == fp_a)
            && (eb.endpoint_fingerprint.is_empty() || eb.endpoint_fingerprint == fp_b)
    }

    /// Snapshot fresh per-relay consecutive bidirectional healthy streaks.
    #[allow(dead_code)]
    pub fn snapshot_preaccel_high_priority_healthy_streaks(&self) -> HashMap<String, u32> {
        let now = Instant::now();
        let guard = self
            .preaccel_high_priority_healthy_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .filter_map(|(id, entry)| {
                (now.saturating_duration_since(entry.last_updated_at)
                    <= PREACCEL_HEALTHY_STREAK_MAX_AGE)
                    .then(|| (id.clone(), entry.streak))
            })
            .collect()
    }

    fn effective_streak_view(
        entry: Option<&RelayModerateDipStreakEntry>,
        now: Instant,
    ) -> (
        u32,
        &str,
        u64,
        u64,
        RelayModerateDipStreakDirection,
        Option<Duration>,
    ) {
        let Some(e) = entry else {
            return (0, "", 0, 0, RelayModerateDipStreakDirection::Any, None);
        };
        let elapsed = now.saturating_duration_since(e.updated_at);
        if e.streak == 0 || elapsed > RELAY_MODERATE_DIP_STREAK_TTL {
            return (
                0,
                "",
                0,
                e.generation,
                RelayModerateDipStreakDirection::Any,
                None,
            );
        }
        (
            e.streak,
            e.endpoint_fp.as_str(),
            e.batch_seq,
            e.generation,
            e.direction,
            Some(elapsed),
        )
    }

    /// Evaluate a previously captured raw [`RelayModerateDipStreakEntry`] snapshot at a shared
    /// `now` instant, returning `(streak, endpoint_fp, batch_seq, generation, direction, elapsed)`
    /// using the exact same 20-minute TTL rule enforced by
    /// [`Self::try_commit_relay_streak_transaction_with_dir`].
    pub fn effective_relay_low_down_streak_from_raw(
        entry: Option<&RelayModerateDipStreakEntry>,
        now: Instant,
    ) -> (
        u32,
        String,
        u64,
        u64,
        RelayModerateDipStreakDirection,
        Option<Duration>,
    ) {
        let (s, fp, seq, generation, dir, elapsed) = Self::effective_streak_view(entry, now);
        (s, fp.to_string(), seq, generation, dir, elapsed)
    }

    /// Snapshot the raw stored [`RelayModerateDipStreakEntry`] for `relay_id` without mutating
    /// shared state or prematurely truncating TTL before a shared planning/commit timestamp `now`.
    pub fn peek_relay_low_down_streak_raw(
        &self,
        relay_id: &str,
    ) -> Option<RelayModerateDipStreakEntry> {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return None;
        }
        let guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.get(rid).cloned()
    }

    /// Read `(streak, endpoint_fp, batch_seq, generation, direction)` for `relay_id` at `now`
    /// without mutating state. Entries older than [`RELAY_MODERATE_DIP_STREAK_TTL`] (20 minutes)
    /// automatically report effective `streak = 0` while preserving their monotonic tombstone `generation`.
    pub fn peek_relay_low_down_streak_entry_at(
        &self,
        relay_id: &str,
        now: Instant,
    ) -> (u32, String, u64, u64, RelayModerateDipStreakDirection) {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return (0, String::new(), 0, 0, RelayModerateDipStreakDirection::Any);
        }
        let guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (s, fp, seq, generation, dir, _) = Self::effective_streak_view(guard.get(rid), now);
        (s, fp.to_string(), seq, generation, dir)
    }

    /// Read `(streak, endpoint_fp, batch_seq, generation)` for `relay_id` without mutating state.
    pub fn peek_relay_low_down_streak_entry(&self, relay_id: &str) -> (u32, String, u64, u64) {
        let (s, fp, seq, generation, _) =
            self.peek_relay_low_down_streak_entry_at(relay_id, Instant::now());
        (s, fp, seq, generation)
    }

    /// Read the current consecutive moderate one-way low-speed streak for `relay_id` without
    /// mutating shared state.
    pub fn peek_relay_low_down_streak(&self, relay_id: &str) -> u32 {
        self.peek_relay_low_down_streak_entry(relay_id).0
    }

    fn next_relay_low_down_streak_gen(&self) -> u64 {
        self.relay_low_down_streak_gen
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    /// Atomically verify `(expected_prev, expected_fp, expected_batch_seq, expected_gen)` under
    /// `relay_low_down_streaks.lock()` BEFORE executing `db_op` (called while holding
    /// `storage.lock()`, maintaining the strict `storage -> relay_low_down_streaks` lock order),
    /// then commit `next_streak` with a monotonic tombstone generation AND bump
    /// `preaccel_health_publish_epoch` on `Ok(true)`.
    ///
    /// If the streak was concurrently reset (e.g. lightweight same-endpoint save) or advanced by
    /// another batch, returns `Ok(RelayStreakTxOutcome::StreakConflict)` WITHOUT executing `db_op`!
    #[allow(clippy::too_many_arguments)]
    pub fn try_commit_relay_streak_transaction<F, E>(
        &self,
        relay_id: &str,
        expected_prev: u32,
        expected_fp: &str,
        expected_batch_seq: u64,
        expected_gen: u64,
        next_streak: u32,
        new_fp: &str,
        new_batch_seq: u64,
        db_op: F,
    ) -> Result<RelayStreakTxOutcome, E>
    where
        F: FnOnce() -> Result<bool, E>,
    {
        self.try_commit_relay_streak_transaction_with_dir(
            relay_id,
            expected_prev,
            expected_fp,
            expected_batch_seq,
            expected_gen,
            RelayModerateDipStreakDirection::Any,
            next_streak,
            new_fp,
            new_batch_seq,
            RelayModerateDipStreakDirection::Any,
            Instant::now(),
            db_op,
        )
    }

    /// Direction- and TTL-aware variant of [`Self::try_commit_relay_streak_transaction`].
    #[allow(clippy::too_many_arguments)]
    pub fn try_commit_relay_streak_transaction_with_dir<F, E>(
        &self,
        relay_id: &str,
        expected_prev: u32,
        expected_fp: &str,
        expected_batch_seq: u64,
        expected_gen: u64,
        expected_dir: RelayModerateDipStreakDirection,
        next_streak: u32,
        new_fp: &str,
        new_batch_seq: u64,
        next_dir: RelayModerateDipStreakDirection,
        now: Instant,
        db_op: F,
    ) -> Result<RelayStreakTxOutcome, E>
    where
        F: FnOnce() -> Result<bool, E>,
    {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return Ok(RelayStreakTxOutcome::EndpointRejected);
        }
        let mut guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (cur_streak, cur_fp, cur_seq, cur_gen, cur_dir, _) =
            Self::effective_streak_view(guard.get(rid), now);
        if cur_streak != expected_prev
            || cur_fp != expected_fp
            || cur_seq != expected_batch_seq
            || cur_gen != expected_gen
            || cur_dir != expected_dir
        {
            return Ok(RelayStreakTxOutcome::StreakConflict);
        }
        if !db_op()? {
            return Ok(RelayStreakTxOutcome::EndpointRejected);
        }
        let next_gen = self.next_relay_low_down_streak_gen();
        guard.insert(
            rid.to_string(),
            RelayModerateDipStreakEntry {
                streak: next_streak,
                endpoint_fp: if next_streak == 0 {
                    String::new()
                } else {
                    new_fp.to_string()
                },
                batch_seq: if next_streak == 0 { 0 } else { new_batch_seq },
                generation: next_gen,
                updated_at: now,
                direction: if next_streak == 0 {
                    RelayModerateDipStreakDirection::Any
                } else {
                    next_dir
                },
            },
        );
        self.bump_preaccel_health_publish_epoch();
        Ok(RelayStreakTxOutcome::Committed)
    }

    /// Conditionally commit `next_streak` (bound to `new_fp`, `new_batch_seq`, and a fresh
    /// monotonic tombstone `generation`) ONLY when the stored entry still matches
    /// `(expected_prev, expected_fp, expected_batch_seq, expected_gen)`.
    #[allow(clippy::too_many_arguments)]
    pub fn set_relay_low_down_streak_if_expected_with_meta(
        &self,
        relay_id: &str,
        expected_prev: u32,
        expected_fp: &str,
        expected_batch_seq: u64,
        expected_gen: u64,
        next_streak: u32,
        new_fp: &str,
        new_batch_seq: u64,
    ) -> bool {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return false;
        }
        let now = Instant::now();
        let mut guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (cur_streak, cur_fp, cur_seq, cur_gen, _, _) =
            Self::effective_streak_view(guard.get(rid), now);
        if cur_streak != expected_prev
            || cur_fp != expected_fp
            || cur_seq != expected_batch_seq
            || cur_gen != expected_gen
        {
            return false;
        }
        let next_gen = self.next_relay_low_down_streak_gen();
        guard.insert(
            rid.to_string(),
            RelayModerateDipStreakEntry {
                streak: next_streak,
                endpoint_fp: if next_streak == 0 {
                    String::new()
                } else {
                    new_fp.to_string()
                },
                batch_seq: if next_streak == 0 { 0 } else { new_batch_seq },
                generation: next_gen,
                updated_at: now,
                direction: RelayModerateDipStreakDirection::Any,
            },
        );
        self.bump_preaccel_health_publish_epoch();
        true
    }

    /// Conditionally commit `next_streak` for `relay_id` ONLY if the current stored value still
    /// equals `expected_prev`.
    #[allow(dead_code)]
    pub fn set_relay_low_down_streak_if_expected(
        &self,
        relay_id: &str,
        expected_prev: u32,
        next_streak: u32,
    ) {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur = Self::effective_streak_view(guard.get(rid), now).0;
        if cur != expected_prev {
            return;
        }
        let next_gen = self.next_relay_low_down_streak_gen();
        let entry = guard.entry(rid.to_string()).or_insert_with(|| {
            RelayModerateDipStreakEntry {
                streak: 0,
                endpoint_fp: String::new(),
                batch_seq: 0,
                generation: 0,
                updated_at: now,
                direction: RelayModerateDipStreakDirection::Any,
            }
        });
        entry.streak = next_streak;
        if next_streak == 0 {
            entry.endpoint_fp.clear();
            entry.batch_seq = 0;
            entry.direction = RelayModerateDipStreakDirection::Any;
        }
        entry.generation = next_gen;
        entry.updated_at = now;
        self.bump_preaccel_health_publish_epoch();
    }

    /// Increment and return the consecutive moderate one-way low-speed streak (either download-only
    /// or upload-only `1.0 <= weak < 3.0 && strong >= 3.0`) for `relay_id`.
    #[allow(dead_code)]
    pub fn increment_relay_low_down_streak(&self, relay_id: &str) -> u32 {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return 0;
        }
        let now = Instant::now();
        let mut guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let next_gen = self.next_relay_low_down_streak_gen();
        let effective_prev = Self::effective_streak_view(guard.get(rid), now).0;
        let entry = guard.entry(rid.to_string()).or_insert_with(|| {
            RelayModerateDipStreakEntry {
                streak: 0,
                endpoint_fp: String::new(),
                batch_seq: 0,
                generation: 0,
                updated_at: now,
                direction: RelayModerateDipStreakDirection::Any,
            }
        });
        entry.streak = effective_prev.saturating_add(1);
        entry.generation = next_gen;
        entry.updated_at = now;
        self.bump_preaccel_health_publish_epoch();
        entry.streak
    }

    /// Reset the consecutive moderate one-way low-speed streak for `relay_id`, writing a monotonic
    /// tombstone generation so an in-flight batch that sampled `(0, "", 0, g0)` before a save/reset
    /// can NEVER mistake the reset slot for an unchanged pre-save state.
    pub fn reset_relay_low_down_streak(&self, relay_id: &str) {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let next_gen = self.next_relay_low_down_streak_gen();
        guard.insert(
            rid.to_string(),
            RelayModerateDipStreakEntry {
                streak: 0,
                endpoint_fp: String::new(),
                batch_seq: 0,
                generation: next_gen,
                updated_at: now,
                direction: RelayModerateDipStreakDirection::Any,
            },
        );
        self.bump_preaccel_health_publish_epoch();
    }

    /// Reset the moderate one-way low-speed streak for `relay_id` ONLY when its recorded endpoint
    /// fingerprint matches `expected_fp` (or is legacy-unscoped), writing a monotonic tombstone
    /// generation while leaving newer edited-endpoint streaks untouched.
    pub fn reset_relay_low_down_streak_if_endpoint_matches(
        &self,
        relay_id: &str,
        expected_fp: &str,
    ) {
        let rid = relay_id.trim();
        if rid.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let matches = guard
            .get(rid)
            .is_some_and(|e| e.streak > 0 && (e.endpoint_fp.is_empty() || e.endpoint_fp == expected_fp));
        if matches {
            let next_gen = self.next_relay_low_down_streak_gen();
            guard.insert(
                rid.to_string(),
                RelayModerateDipStreakEntry {
                    streak: 0,
                    endpoint_fp: String::new(),
                    batch_seq: 0,
                    generation: next_gen,
                    updated_at: now,
                    direction: RelayModerateDipStreakDirection::Any,
                },
            );
            self.bump_preaccel_health_publish_epoch();
        }
    }

    /// Clear all per-relay moderate download-only low-speed streaks (advancing tombstones).
    #[allow(dead_code)]
    pub fn clear_all_relay_low_down_streaks(&self) {
        let now = Instant::now();
        let mut guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for entry in guard.values_mut() {
            if entry.streak > 0 {
                entry.streak = 0;
                entry.endpoint_fp.clear();
                entry.batch_seq = 0;
                entry.direction = RelayModerateDipStreakDirection::Any;
                entry.updated_at = now;
                entry.generation = self.next_relay_low_down_streak_gen();
            }
        }
        self.bump_preaccel_health_publish_epoch();
    }

    /// Snapshot relay IDs currently held under fresh first-round moderate one-way low-speed
    /// debounce (`streak > 0` within [`RELAY_MODERATE_DIP_STREAK_TTL`]), so failover selectors
    /// never promote a debounced backup using its stale pre-dip DB baseline to preempt an actively
    /// running relay, while automatically expiring stale >20m entries.
    pub fn snapshot_active_low_down_debounce_relay_ids(&self) -> HashSet<String> {
        let now = Instant::now();
        let guard = self
            .relay_low_down_streaks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .filter_map(|(id, entry)| {
                (entry.streak > 0
                    && now.saturating_duration_since(entry.updated_at)
                        <= RELAY_MODERATE_DIP_STREAK_TTL)
                    .then(|| id.clone())
            })
            .collect()
    }

    fn next_relay_batch_soft_hold_version(&self) -> u64 {
        self.relay_batch_soft_hold_seq
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1)
    }

    /// Return the current monotonic CAS version token of the batch soft-hold slot (including empty
    /// slots so concurrent clears/updates are observable even when starting from `None`).
    pub fn relay_batch_soft_hold_version(&self) -> u64 {
        self.relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .version
    }

    /// Conditionally snapshot any existing batch soft-hold AND publish a provisional
    /// fingerprint-bound hold ONLY when the slot's version still matches `expected_version`
    /// (taken BEFORE network probing began), preventing a stale batch from transiently reviving
    /// members cleared or evicted during probing!
    pub fn swap_provisional_relay_batch_soft_hold_if_version(
        &self,
        expected_version: u64,
        moderate_non_collapsed_relays: HashMap<String, String>,
    ) -> Option<(Option<RelayBatchSoftHoldState>, u64)> {
        let mut guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.version != expected_version {
            return None;
        }
        let prev = guard.state.clone();
        if moderate_non_collapsed_relays.is_empty() {
            return Some((prev, guard.version));
        }
        let version = self.next_relay_batch_soft_hold_version();
        record_relay_batch_soft_hold_into(
            &mut guard.state,
            moderate_non_collapsed_relays,
            version,
            Instant::now(),
        );
        guard.version = version;
        Some((prev, version))
    }

    /// Atomically snapshot any existing batch soft-hold AND publish a provisional fingerprint-bound
    /// hold under a single lock acquisition, returning `(prev_snapshot, new_version)`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn swap_provisional_relay_batch_soft_hold(
        &self,
        moderate_non_collapsed_relays: HashMap<String, String>,
    ) -> (Option<RelayBatchSoftHoldState>, u64) {
        let mut guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev = guard.state.clone();
        if moderate_non_collapsed_relays.is_empty() {
            return (prev, guard.version);
        }
        let version = self.next_relay_batch_soft_hold_version();
        record_relay_batch_soft_hold_into(
            &mut guard.state,
            moderate_non_collapsed_relays,
            version,
            Instant::now(),
        );
        guard.version = version;
        (prev, version)
    }

    /// Conditionally publish a final fingerprint-bound batch soft-hold ONLY when the slot's
    /// monotonic version still equals `expected_version`, preventing a slower maintenance batch from
    /// resurrecting members concurrently evicted or cleared by watchdog/bench!
    pub fn commit_relay_batch_soft_hold_if_version(
        &self,
        expected_version: u64,
        moderate_non_collapsed_relays: HashMap<String, String>,
    ) -> bool {
        let mut guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.version != expected_version {
            return false;
        }
        let version = self.next_relay_batch_soft_hold_version();
        record_relay_batch_soft_hold_into(
            &mut guard.state,
            moderate_non_collapsed_relays,
            version,
            Instant::now(),
        );
        guard.version = version;
        true
    }

    /// Conditionally clear the active batch soft-hold ONLY when the slot's monotonic version still
    /// equals `expected_version`.
    pub fn clear_relay_batch_soft_hold_if_version(&self, expected_version: u64) -> bool {
        let mut guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.version != expected_version {
            return false;
        }
        let version = self.next_relay_batch_soft_hold_version();
        clear_relay_batch_soft_hold_into(&mut guard.state);
        guard.version = version;
        true
    }

    /// Record a short-TTL cross-module soft-hold bound to per-relay endpoint fingerprints.
    pub fn record_relay_batch_soft_hold_with_fps(
        &self,
        moderate_non_collapsed_relays: HashMap<String, String>,
    ) -> u64 {
        let mut guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let version = self.next_relay_batch_soft_hold_version();
        record_relay_batch_soft_hold_into(
            &mut guard.state,
            moderate_non_collapsed_relays,
            version,
            Instant::now(),
        );
        guard.version = version;
        version
    }

    /// Record a short-TTL cross-module soft-hold for non-collapsed relays (unscoped fingerprint
    /// convenience wrapper used by manual benchmarks and tests).
    pub fn record_relay_batch_soft_hold(
        &self,
        moderate_non_collapsed_relay_ids: HashSet<String>,
    ) -> u64 {
        let map = moderate_non_collapsed_relay_ids
            .into_iter()
            .map(|id| (id, String::new()))
            .collect();
        self.record_relay_batch_soft_hold_with_fps(map)
    }

    /// Clear any active batch soft-hold (e.g. once a fresh bidirectionally healthy relay is proved).
    pub fn clear_relay_batch_soft_hold(&self) {
        let mut guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let version = self.next_relay_batch_soft_hold_version();
        clear_relay_batch_soft_hold_into(&mut guard.state);
        guard.version = version;
    }

    /// Evict a single relay from the active batch soft-hold (e.g. after hard `0.0/0.0` failure or
    /// live blackhole), advancing `version` whenever an entry is removed OR whenever an active
    /// provisional/live hold is present (preventing an in-flight batch rollback from resurrecting a
    /// freshly evicted out-of-batch member from `prev_soft_hold`!).
    pub fn remove_relay_from_batch_soft_hold(&self, relay_id: &str) {
        let mut guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let had_active = guard.state.is_some();
        let removed = remove_relay_from_batch_soft_hold_into(&mut guard.state, relay_id, None);
        if removed || had_active {
            let next_ver = self.next_relay_batch_soft_hold_version();
            if let Some(state) = guard.state.as_mut() {
                state.version = next_ver;
            }
            guard.version = next_ver;
        }
    }

    /// Evict a single relay from the active batch soft-hold ONLY when its recorded endpoint
    /// fingerprint matches `expected_fp` (or is legacy-unscoped), advancing `version` on removal
    /// or when an active hold exists so concurrent rollbacks cannot resurrect evicted members.
    pub fn remove_relay_from_batch_soft_hold_if_endpoint_matches(
        &self,
        relay_id: &str,
        expected_fp: &str,
    ) {
        let mut guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let had_active = guard.state.is_some();
        let removed =
            remove_relay_from_batch_soft_hold_into(&mut guard.state, relay_id, Some(expected_fp));
        if removed || had_active {
            let next_ver = self.next_relay_batch_soft_hold_version();
            if let Some(state) = guard.state.as_mut() {
                state.version = next_ver;
            }
            guard.version = next_ver;
        }
    }

    /// Snapshot the full active batch soft-hold state.
    #[allow(dead_code)]
    pub fn snapshot_relay_batch_soft_hold_state(&self) -> Option<RelayBatchSoftHoldState> {
        let guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.state.clone()
    }

    /// Conditionally restore a previously snapshotted batch soft-hold state ONLY when the current
    /// slot still holds `expected_version` (our untouched provisional publication), preventing a
    /// stale batch rollback from clobbering a concurrent writer OR resurrecting a member evicted by
    /// the watchdog during our batch!
    pub fn restore_relay_batch_soft_hold_state_if_version(
        &self,
        expected_version: u64,
        prev: Option<RelayBatchSoftHoldState>,
        max_age: Duration,
    ) -> bool {
        let now = Instant::now();
        let mut guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.version != expected_version {
            return false;
        }
        let next_ver = self.next_relay_batch_soft_hold_version();
        guard.state = prev
            .filter(|s| {
                now.saturating_duration_since(s.recorded_at) <= max_age
                    && !s.moderate_non_collapsed_relays.is_empty()
            })
            .map(|mut s| {
                s.version = next_ver;
                s
            });
        guard.version = next_ver;
        true
    }

    /// Snapshot relay IDs protected by a fresh (`<= max_age`) batch soft-hold.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn snapshot_relay_batch_soft_hold_ids(&self, max_age: Duration) -> HashSet<String> {
        let guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        snapshot_relay_batch_soft_hold_ids_from(&guard.state, max_age, Instant::now())
    }

    /// Snapshot relay IDs protected by a fresh (`<= max_age`) batch soft-hold whose stored endpoint
    /// fingerprint still matches the live `relays` slice (or is legacy-unscoped), ensuring edited
    /// relay endpoints never inherit stale soft-hold protection from an older generation!
    pub fn snapshot_relay_batch_soft_hold_ids_for_relays(
        &self,
        relays: &[catcloud_core::models::PreAccelRelay],
        max_age: Duration,
    ) -> HashSet<String> {
        let guard = self
            .relay_batch_soft_hold
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let Some(state) = guard.state.as_ref() else {
            return HashSet::new();
        };
        if now.saturating_duration_since(state.recorded_at) > max_age {
            return HashSet::new();
        }
        let live_fps: HashMap<&str, String> = relays
            .iter()
            .filter(|r| r.enabled)
            .map(|r| (r.id.as_str(), preaccel_relay_endpoint_fingerprint(r)))
            .collect();
        state
            .moderate_non_collapsed_relays
            .iter()
            .filter(|(rid, stored_fp)| {
                live_fps
                    .get(rid.as_str())
                    .is_some_and(|live_fp| stored_fp.is_empty() || stored_fp.as_str() == live_fp.as_str())
            })
            .map(|(rid, _)| rid.clone())
            .collect()
    }

    /// Signal `pool_maintenance` to run an expedited real domestic relay speed recovery check
    /// (subject to cooldown/backoff) so an all-degraded relay pool does not wait 30 minutes.
    pub fn request_fast_relay_recovery(&self) {
        self.fast_relay_recovery_requested
            .store(true, Ordering::SeqCst);
    }

    /// Peek whether an expedited relay speed recovery check has been requested.
    pub fn has_fast_relay_recovery_requested(&self) -> bool {
        self.fast_relay_recovery_requested.load(Ordering::SeqCst)
    }

    /// Consume the coalesced fast relay recovery request flag.
    pub fn take_fast_relay_recovery_requested(&self) -> bool {
        self.fast_relay_recovery_requested
            .swap(false, Ordering::SeqCst)
    }

    /// Signal `preaccel_guard` to perform a rate-limited expedited cross-cloud E2E verification
    /// when `account_guard` or `silent_drop` detects widespread channel-level timeouts over
    /// domestic pre-acceleration.
    pub fn request_preaccel_suspect_e2e_check(&self) {
        self.request_preaccel_suspect_e2e_check_for_route(None);
    }

    /// Signal `preaccel_guard` on the urgent multi-exit E2E fast-path when >= 2 independent
    /// overseas exits simultaneously suffer channel-level timeouts through domestic pre-accel,
    /// bypassing the 90s single-source throttle (bounded by the 12s urgent anti-storm floor).
    pub fn request_urgent_multi_exit_preaccel_e2e_check(&self, route_hint: Option<String>) {
        let routing_version = self.routing_snapshot().0;
        self.request_preaccel_suspect_e2e_check_with_urgency(
            route_hint,
            None,
            None,
            true,
            true,
            routing_version,
        );
    }

    /// Signal `preaccel_guard` with an optional affected route hint (stored with a 240s TTL so
    /// transient high-throughput or rate-limit deferrals do not silently drop the request).
    pub fn request_preaccel_suspect_e2e_check_for_route(&self, route_hint: Option<String>) {
        let routing_version = self.routing_snapshot().0;
        self.request_preaccel_suspect_e2e_check_with_context(
            route_hint,
            None,
            None,
            true,
            routing_version,
        );
    }

    /// Enqueue an expedited suspect-E2E check carrying group/entry identity, primary-route
    /// priority, and routing topology generation. A non-primary independent group hint NEVER
    /// overwrites an unexpired, same-generation pending primary-route hint.
    pub fn request_preaccel_suspect_e2e_check_with_context(
        &self,
        route_hint: Option<String>,
        group_id: Option<String>,
        entry_host_key: Option<String>,
        is_primary: bool,
        routing_version: TopologyVersion,
    ) {
        self.request_preaccel_suspect_e2e_check_with_urgency(
            route_hint,
            group_id,
            entry_host_key,
            is_primary,
            false,
            routing_version,
        );
    }

    fn request_preaccel_suspect_e2e_check_with_urgency(
        &self,
        route_hint: Option<String>,
        group_id: Option<String>,
        entry_host_key: Option<String>,
        is_primary: bool,
        urgent_multi_exit: bool,
        routing_version: TopologyVersion,
    ) {
        let now = Instant::now();
        let should_notify = {
            let mut guard = self
                .preaccel_suspect_e2e_pending
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let preserve_existing_primary = guard.as_ref().is_some_and(|existing| {
                let unexpired = now.saturating_duration_since(existing.requested_at)
                    <= PREACCEL_SUSPECT_E2E_PENDING_TTL;
                let same_gen = existing.routing_version.core_session_id
                    == routing_version.core_session_id
                    && existing.routing_version.topology_gen == routing_version.topology_gen;
                unexpired
                    && same_gen
                    && ((existing.is_primary && !is_primary)
                        || (existing.urgent_multi_exit && !urgent_multi_exit))
            });
            if preserve_existing_primary {
                false
            } else {
                let preserved_urgent = guard.as_ref().is_some_and(|existing| {
                    now.saturating_duration_since(existing.requested_at)
                        <= PREACCEL_SUSPECT_E2E_PENDING_TTL
                        && existing.routing_version.core_session_id
                            == routing_version.core_session_id
                        && existing.routing_version.topology_gen == routing_version.topology_gen
                        && existing.urgent_multi_exit
                });
                *guard = Some(PendingPreAccelSuspectE2e {
                    requested_at: now,
                    not_before: now,
                    route_hint,
                    group_id,
                    entry_host_key,
                    is_primary,
                    urgent_multi_exit: urgent_multi_exit || preserved_urgent,
                    routing_version,
                });
                true
            }
        };
        if should_notify {
            self.watchdog_wake_notify.notify_one();
        }
    }

    /// Re-arm a pending suspect-E2E verification request silently with a short backoff.
    pub fn requeue_preaccel_suspect_e2e_silent(&self) {
        let now = Instant::now();
        let routing_version = self.routing_snapshot().0;
        self.requeue_preaccel_suspect_e2e_entry_with_backoff(
            PendingPreAccelSuspectE2e {
                requested_at: now,
                not_before: now,
                route_hint: None,
                group_id: None,
                entry_host_key: None,
                is_primary: true,
                urgent_multi_exit: false,
                routing_version,
            },
            Duration::from_secs(10),
        );
    }

    pub fn requeue_preaccel_suspect_e2e_entry_silent(&self, entry: PendingPreAccelSuspectE2e) {
        self.requeue_preaccel_suspect_e2e_entry_with_backoff(entry, Duration::from_secs(10));
    }

    pub fn requeue_preaccel_suspect_e2e_entry_with_backoff(
        &self,
        mut entry: PendingPreAccelSuspectE2e,
        backoff: Duration,
    ) {
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        if entry.requested_at.elapsed() > PREACCEL_SUSPECT_E2E_PENDING_TTL {
            return;
        }
        entry.not_before = Instant::now() + backoff;
        let mut guard = self
            .preaccel_suspect_e2e_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match guard.as_mut() {
            None => {
                *guard = Some(entry);
            }
            Some(existing) => {
                // Never let a lower-priority ordinary suspect entry overwrite or drop a re-queued
                // urgent multi-exit ticket: merge urgency, earliest requested_at, and earliest
                // eligible not_before when matching the active session.
                let same_session = existing.routing_version.core_session_id
                    == entry.routing_version.core_session_id
                    || existing.routing_version.core_session_id == 0
                    || entry.routing_version.core_session_id == 0;
                if same_session && entry.urgent_multi_exit {
                    existing.urgent_multi_exit = true;
                    if entry.requested_at < existing.requested_at {
                        existing.requested_at = entry.requested_at;
                    }
                    if entry.not_before < existing.not_before {
                        existing.not_before = entry.not_before;
                    }
                }
            }
        }
    }

    /// Take a still-valid (within TTL and matching active core session) pending suspect-E2E
    /// request whose backoff has elapsed.
    pub fn take_preaccel_suspect_e2e_entry(&self) -> Option<PendingPreAccelSuspectE2e> {
        let now = Instant::now();
        let cur_session = self.routing_snapshot().0.core_session_id;
        let mut guard = self
            .preaccel_suspect_e2e_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref e) = *guard {
            let session_stale = e.routing_version.core_session_id != 0
                && cur_session != 0
                && e.routing_version.core_session_id != cur_session;
            if session_stale || e.requested_at.elapsed() > PREACCEL_SUSPECT_E2E_PENDING_TTL {
                *guard = None;
                return None;
            }
            if now < e.not_before {
                return None;
            }
        }
        guard.take()
    }

    /// Peek `(requested_at, not_before, urgent_multi_exit)` for a non-expired pending suspect-E2E
    /// request without consuming it.
    pub fn peek_preaccel_suspect_e2e_timing_with_urgency(&self) -> Option<(Instant, Instant, bool)> {
        let guard = self
            .preaccel_suspect_e2e_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|e| e.requested_at.elapsed() <= PREACCEL_SUSPECT_E2E_PENDING_TTL)
            .map(|e| (e.requested_at, e.not_before, e.urgent_multi_exit))
    }

    /// Peek `(requested_at, not_before)` for a non-expired pending suspect-E2E request without
    /// consuming it, enabling bounded anti-starvation bypass when sustained local direct downloads
    /// suppress lightweight domestic relay checks past `PREACCEL_GUARD_SUSPECT_E2E_STARVATION_BYPASS`.
    pub fn peek_preaccel_suspect_e2e_timing(&self) -> Option<(Instant, Instant)> {
        self.peek_preaccel_suspect_e2e_timing_with_urgency()
            .map(|(requested_at, not_before, _)| (requested_at, not_before))
    }

    /// Peek the earliest `not_before` instant of a non-expired pending suspect-E2E request without
    /// consuming it (used by the watchdog loop to avoid busy-spinning on deferred requests).
    pub fn peek_preaccel_suspect_e2e_not_before(&self) -> Option<Instant> {
        self.peek_preaccel_suspect_e2e_timing()
            .map(|(_, not_before)| not_before)
    }

    /// Peek whether a non-expired suspect-E2E verification request is currently pending without
    /// consuming it.
    pub fn has_pending_preaccel_suspect_e2e(&self) -> bool {
        self.peek_preaccel_suspect_e2e_not_before().is_some()
    }

    /// Consume the coalesced expedited suspect-E2E verification request flag (returns `true` if a
    /// non-expired, backoff-eligible request was pending).
    pub fn take_preaccel_suspect_e2e_check(&self) -> bool {
        self.take_preaccel_suspect_e2e_entry().is_some()
    }

    /// Unconditionally discard any queued suspect-E2E request (including requests currently
    /// deferred by `not_before` backoff) on mode/core resets (`Direct`, `!has_live_controller`,
    /// `!rt.running`).
    pub fn clear_preaccel_suspect_e2e(&self) {
        let mut guard = self
            .preaccel_suspect_e2e_pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    /// Increment the manual domestic relay selection epoch and clear any pre-selection pending
    /// health recheck under the same lock so stale soft-degradation rechecks (even if already
    /// dequeued in-flight) can never be re-injected or clobber a newer epoch's signal.
    pub fn bump_preaccel_manual_selection_epoch(&self) -> u64 {
        let mut guard = self
            .preaccel_health_recheck
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.epoch = guard.epoch.wrapping_add(1);
        guard.pending_epoch = None;
        guard.epoch
    }

    pub fn current_preaccel_manual_selection_epoch(&self) -> u64 {
        let guard = self
            .preaccel_health_recheck
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.epoch
    }

    /// Signal `preaccel_guard` to re-evaluate domestic relay health immediately after background
    /// throughput measurements update persisted relay metrics.
    pub fn request_preaccel_health_recheck(&self) {
        {
            let mut guard = self
                .preaccel_health_recheck
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.pending_epoch = Some(guard.epoch);
        }
        self.watchdog_wake_notify.notify_one();
    }

    /// Re-arm `preaccel_health_recheck` silently ONLY when `captured_epoch` still equals the
    /// current manual selection epoch (atomically linearized under one mutex so a stale in-flight
    /// requeue can NEVER overwrite or drop a newer epoch's queued signal).
    pub fn requeue_preaccel_health_recheck_for_epoch_silent(&self, captured_epoch: u64) {
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let mut guard = self
            .preaccel_health_recheck
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.epoch == captured_epoch {
            guard.pending_epoch = Some(captured_epoch);
        }
    }

    /// Re-arm `preaccel_health_recheck` silently for the current epoch.
    pub fn requeue_preaccel_health_recheck_silent(&self) {
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let mut guard = self
            .preaccel_health_recheck
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.pending_epoch = Some(guard.epoch);
    }

    /// Consume the coalesced immediate domestic relay health recheck flag, returning `Some(epoch)`
    /// carrying the exact epoch that owned the dequeued signal (or `None` if no valid signal for
    /// the current epoch was pending).
    pub fn take_preaccel_health_recheck(&self) -> Option<u64> {
        let mut guard = self
            .preaccel_health_recheck
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let pending = guard.pending_epoch.take()?;
        (pending == guard.epoch).then_some(pending)
    }

    /// Queue or upgrade an expedited active domestic relay throughput audit request for
    /// `pool_maintenance`.
    /// - `from_backup_pin == true` waits a brief post-switch stabilization delay (~90s) before
    ///   measuring the newly pinned backup against high-priority control relays.
    /// - `from_backup_pin == false` (e.g. widespread `account_guard` L1 channel timeout) upgrades
    ///   any pending backup-pin wait so `pool_maintenance` can audit promptly once backoff allows,
    ///   while never resetting an already-urgent request's timestamp for the same relay.
    pub fn request_active_relay_throughput_audit(
        &self,
        relay_hint: Option<String>,
        from_backup_pin: bool,
    ) {
        let cleaned_hint = relay_hint
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let now = Instant::now();
        let next_seq = self
            .active_relay_audit_seq
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let mut guard = self
            .active_relay_audit_request
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        merge_active_relay_audit_request(&mut guard, next_seq, cleaned_hint, from_backup_pin, now);
    }

    /// Peek any pending expedited active-relay throughput audit request.
    pub fn peek_active_relay_throughput_audit(&self) -> Option<ActiveRelayAuditRequest> {
        self.active_relay_audit_request
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Clear the pending active-relay throughput audit request ONLY if its sequence number still
    /// matches `expected_seq`, preventing a finished benchmark from erasing a newer failover audit.
    pub fn clear_active_relay_throughput_audit_if_seq(&self, expected_seq: u64) {
        let mut guard = self
            .active_relay_audit_request
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_some_and(|req| req.seq == expected_seq) {
            *guard = None;
        }
    }

    /// Unconditionally clear any pending expedited active-relay throughput audit request
    /// (e.g. on Direct mode, core stop, or disabling pre-acceleration).
    pub fn clear_active_relay_throughput_audit(&self) {
        let mut guard = self
            .active_relay_audit_request
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    /// Queue an active-node L1 TLS-stall blackhole alert (`group_id -> active_node_id`) and wake
    /// the multi-group watchdog immediately.
    pub fn push_l1_stall_alert(&self, group_id: &str, active_node_id: &str) {
        let gid = group_id.trim();
        let nid = active_node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return;
        }
        {
            let mut guard = self
                .l1_stall_alerts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.insert(gid.to_string(), nid.to_string());
        }
        self.watchdog_wake_notify.notify_one();
    }

    /// Drain all queued L1 TLS-stall blackhole alerts for consumption by the multi-group watchdog.
    pub fn drain_l1_stall_alerts(&self) -> HashMap<String, String> {
        let mut guard = self
            .l1_stall_alerts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }

    /// Queue a bounded round-1 `L1VerifyOnlyAlert` unless this group already has a pending legacy
    /// `l1_stall_alerts` entry (legacy always takes precedence).
    pub fn push_l1_verify_only_alert(&self, alert: L1VerifyOnlyAlert) -> bool {
        let gid = alert.group_id.trim().to_string();
        let nid = alert.active_node_id.trim().to_string();
        if gid.is_empty() || nid.is_empty() || Instant::now() > alert.expires_at {
            return false;
        }
        {
            let legacy = self
                .l1_stall_alerts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if legacy.contains_key(&gid) {
                return false;
            }
        }
        {
            let mut guard = self
                .l1_verify_only_alerts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            guard.retain(|_, existing| now <= existing.expires_at);
            if guard.len() >= 64 && !guard.contains_key(&gid) {
                return false;
            }
            guard.insert(
                gid,
                L1VerifyOnlyAlert {
                    active_node_id: nid,
                    ..alert
                },
            );
        }
        self.watchdog_wake_notify.notify_one();
        true
    }

    /// Drain unexpired `L1VerifyOnlyAlert` items for watchdog consumption.
    pub fn drain_l1_verify_only_alerts(&self) -> HashMap<String, L1VerifyOnlyAlert> {
        let now = Instant::now();
        let mut guard = self
            .l1_verify_only_alerts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut drained = std::mem::take(&mut *guard);
        drained.retain(|_, alert| now <= alert.expires_at);
        drained
    }

    /// Non-blocking hot-path trigger for single-subscription traffic metadata verification.
    /// Drops immediately when shutting down, invalid/local-clone ID, or bounded channel is full.
    pub fn try_queue_expedited_sub_traffic_refresh(&self, sub_id: &str) -> bool {
        if self.shutting_down.load(Ordering::SeqCst) {
            return false;
        }
        let sid = sub_id.trim();
        if sid.is_empty() || crate::commands::is_local_chain_clones_sub(sid) {
            return false;
        }
        self.expedited_sub_traffic_tx
            .try_send(ExpeditedSubTrafficHint {
                sub_id: sid.to_string(),
                observed_at: Instant::now(),
            })
            .is_ok()
    }

    /// Claim the single background receiver for expedited single-subscription traffic refreshes.
    pub fn take_expedited_sub_traffic_rx(
        &self,
    ) -> Option<tokio::sync::mpsc::Receiver<ExpeditedSubTrafficHint>> {
        self.expedited_sub_traffic_rx
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }

    /// Signal any in-flight update package download to abort immediately.
    pub fn cancel_in_flight_update_download(&self) {
        if let Ok(guard) = self.update_download_cancel.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.send(true);
            }
        }
    }

    /// Persist a sanitized application-level event into `catcloud.log` and push it into
    /// `CoreTelemetryStore` (which automatically emits `catcloud://core-log` when the main window
    /// is visible via the log forwarder).
    pub fn log_app_event(&self, level: &str, category: &str, message: &str) {
        let lvl = app_log::normalize_log_level(level);
        let sanitized = app_log::sanitize_log_line(message)
            .replace(['\r', '\n'], " ")
            .trim()
            .to_string();
        if sanitized.is_empty() {
            return;
        }
        let cat = category.trim();
        let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        self.app_logger
            .append_formatted(&ts, lvl, cat, &sanitized);

        if lvl == "error" {
            let err_summary = if cat.is_empty() {
                sanitized.clone()
            } else {
                format!("[{cat}] {sanitized}")
            };
            if let Ok(mut guard) = self.last_app_error.write() {
                *guard = Some(err_summary);
            }
        }

        let payload = if cat.is_empty() {
            format!("{APP_EVENT_PREFIX}通用] {sanitized}")
        } else {
            format!("{APP_EVENT_PREFIX}{cat}] {sanitized}")
        };
        self.telemetry.push_log(CoreLogLine {
            level: lvl.to_string(),
            payload,
            timestamp: ts,
        });

        match lvl {
            "error" => tracing::error!(category = %cat, "{sanitized}"),
            "warning" => tracing::warn!(category = %cat, "{sanitized}"),
            "debug" => tracing::debug!(category = %cat, "{sanitized}"),
            _ => tracing::info!(category = %cat, "{sanitized}"),
        }
    }

    pub fn clear_app_error(&self) {
        if let Ok(mut guard) = self.last_app_error.write() {
            *guard = None;
        }
    }

    pub fn set_app_error(&self, err: impl Into<String>) {
        if let Ok(mut guard) = self.last_app_error.write() {
            *guard = Some(err.into());
        }
    }

    pub fn snapshot_global_preaccel(&self) -> GlobalPreAccelStatus {
        let custom_dir = self.snapshot_config().preaccel.windivert_dir.clone();
        self.global_preaccel
            .status_with_custom_dir(custom_dir.as_deref())
    }

    pub fn last_app_error_snapshot(&self) -> Option<String> {
        self.last_app_error
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn set_tun_fallback_reason(&self, reason: Option<String>) {
        let normalized = reason
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Ok(mut guard) = self.tun_fallback_reason.write() {
            *guard = normalized;
        }
    }

    pub fn tun_fallback_reason_snapshot(&self) -> Option<String> {
        self.tun_fallback_reason
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn set_third_party_tun_conflict(&self, conflict: Option<String>) {
        let normalized = conflict
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Ok(mut guard) = self.third_party_tun_conflict.write() {
            *guard = normalized;
        }
    }

    pub fn third_party_tun_conflict_snapshot(&self) -> Option<String> {
        self.third_party_tun_conflict
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn record_group_auto_switch(&self, group_id: &str) {
        let trimmed = group_id.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.group_last_auto_switch_at.write() {
            guard.insert(trimmed.to_string(), Instant::now());
        }
    }

    pub fn group_last_auto_switch_elapsed(&self, group_id: &str) -> Option<Duration> {
        let trimmed = group_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.group_last_auto_switch_at
            .read()
            .ok()
            .and_then(|guard| guard.get(trimmed).copied())
            .map(|ts| ts.elapsed())
    }

    pub fn record_group_auto_switch_into(&self, group_id: &str, node_id: &str) {
        let gid = group_id.trim();
        let nid = node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.group_last_auto_switch_into.write() {
            guard.insert(gid.to_string(), (nid.to_string(), Instant::now()));
        }
    }

    pub fn clear_group_auto_switch_into(&self, group_id: &str) {
        let gid = group_id.trim();
        if gid.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.group_last_auto_switch_into.write() {
            guard.remove(gid);
        }
    }

    pub fn group_last_auto_switch_into_elapsed(
        &self,
        group_id: &str,
        active_node_id: &str,
        now: Instant,
    ) -> Option<Duration> {
        let gid = group_id.trim();
        let nid = active_node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return None;
        }
        self.group_last_auto_switch_into
            .read()
            .ok()
            .and_then(|guard| guard.get(gid).cloned())
            .filter(|(recorded, _)| recorded == nid)
            .map(|(_, ts)| now.saturating_duration_since(ts))
    }

    /// Persist the authoritative `group_selection_origins` map into `watchdog-state.json` WITHOUT
    /// touching `updated_at` or `cooldown_nodes` so non-watchdog writes never revive expired
    /// cooldown timers. Always called strictly AFTER releasing `self.group_selection_origins` lock,
    /// using the monotonic `rev` assigned under the write lock to discard stale out-of-order writes.
    fn persist_group_selection_origins(
        &self,
        rev: u64,
        origins: HashMap<String, GroupSelectionOriginRecord>,
    ) {
        let Ok(mut slot) = self.watchdog_snapshot.lock() else {
            return;
        };
        if rev <= self
            .group_selection_origins_persisted_rev
            .load(Ordering::SeqCst)
        {
            return;
        }
        let snap = slot.get_or_insert_with(|| {
            read_watchdog_state_snapshot(&self.paths.root_data_dir).unwrap_or_default()
        });
        if snap.group_selection_origins != origins {
            snap.group_selection_origins = origins;
            let _ = write_watchdog_state_snapshot(&self.paths.root_data_dir, snap);
        }
        self.group_selection_origins_persisted_rev
            .store(rev, Ordering::SeqCst);
    }

    pub fn record_group_auto_failover_node(&self, group_id: &str, node_id: &str) {
        let gid = group_id.trim();
        let nid = node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return;
        }
        let next = GroupSelectionOriginRecord::AutoFailover(nid.to_string());
        let (rev, snapshot) = {
            let Ok(mut guard) = self.group_selection_origins.write() else {
                return;
            };
            if guard.get(gid) == Some(&next) {
                return;
            }
            guard.insert(gid.to_string(), next);
            let rev = self
                .group_selection_origins_rev
                .fetch_add(1, Ordering::SeqCst)
                .wrapping_add(1);
            (rev, guard.clone())
        };
        self.persist_group_selection_origins(rev, snapshot);
    }

    pub fn record_group_manual_selection(&self, group_id: &str, node_id: &str) {
        let gid = group_id.trim();
        let nid = node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return;
        }
        let next = GroupSelectionOriginRecord::Manual(nid.to_string());
        let (rev, snapshot) = {
            let Ok(mut guard) = self.group_selection_origins.write() else {
                return;
            };
            if guard.get(gid) == Some(&next) {
                return;
            }
            guard.insert(gid.to_string(), next);
            let rev = self
                .group_selection_origins_rev
                .fetch_add(1, Ordering::SeqCst)
                .wrapping_add(1);
            (rev, guard.clone())
        };
        self.persist_group_selection_origins(rev, snapshot);
    }

    /// Increment the per-group external reconciliation generation after a verified live-kernel
    /// selector mismatch has been persisted via CAS into SQLite.
    pub fn bump_group_external_reconcile_gen(&self, group_id: &str) -> u64 {
        let gid = group_id.trim();
        if gid.is_empty() {
            return 0;
        }
        let mut guard = self
            .group_external_reconcile_generations
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(gid.to_string()).or_insert(0);
        *entry = entry.wrapping_add(1).max(1);
        *entry
    }

    pub fn group_external_reconcile_gen(&self, group_id: &str) -> u64 {
        let gid = group_id.trim();
        if gid.is_empty() {
            return 0;
        }
        self.group_external_reconcile_generations
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(gid)
            .copied()
            .unwrap_or(0)
    }

    pub fn clear_group_selection_origin(&self, group_id: &str) {
        let gid = group_id.trim();
        if gid.is_empty() {
            return;
        }
        let (rev, snapshot) = {
            let Ok(mut guard) = self.group_selection_origins.write() else {
                return;
            };
            if guard.remove(gid).is_none() {
                return;
            }
            let rev = self
                .group_selection_origins_rev
                .fetch_add(1, Ordering::SeqCst)
                .wrapping_add(1);
            (rev, guard.clone())
        };
        self.persist_group_selection_origins(rev, snapshot);
    }

    /// Reconcile persisted selection origins after an external disk/CLI hot reload (must be called
    /// strictly AFTER releasing `storage.lock()`): any group whose persisted `active_node_id`
    /// differs from an existing `AutoFailover` node — or has no recorded origin — is marked
    /// `Manual` and persisted so external CLI overrides are never reverted by preaccel return.
    pub fn reconcile_group_selection_origins_after_external_reload(&self, groups: &[MultiGroup]) {
        let changed_snapshot = {
            let Ok(mut guard) = self.group_selection_origins.write() else {
                return;
            };
            let before = guard.clone();
            let valid_ids: HashSet<&str> = groups.iter().map(|g| g.id.as_str()).collect();
            guard.retain(|gid, _| valid_ids.contains(gid.as_str()));
            for g in groups {
                let Some(active_id) = g
                    .active_node_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    guard.remove(&g.id);
                    continue;
                };
                match guard.get(&g.id) {
                    Some(GroupSelectionOriginRecord::AutoFailover(nid)) if nid == active_id => {}
                    Some(GroupSelectionOriginRecord::Manual(nid)) if nid == active_id => {}
                    _ => {
                        guard.insert(
                            g.id.clone(),
                            GroupSelectionOriginRecord::Manual(active_id.to_string()),
                        );
                    }
                }
            }
            (*guard != before).then(|| {
                let rev = self
                    .group_selection_origins_rev
                    .fetch_add(1, Ordering::SeqCst)
                    .wrapping_add(1);
                (rev, guard.clone())
            })
        };
        if let Some((rev, snapshot)) = changed_snapshot {
            self.persist_group_selection_origins(rev, snapshot);
        }
    }

    /// O(1) lock-light fast-path check indicating whether ANY multi-group currently has an
    /// `AutoFailover` active-node provenance, avoiding unnecessary SQLite scans during steady state.
    pub fn has_any_auto_failover_group(&self) -> bool {
        self.group_selection_origins.read().ok().is_some_and(|guard| {
            guard
                .values()
                .any(|origin| matches!(origin, GroupSelectionOriginRecord::AutoFailover(_)))
        })
    }

    /// Return the currently recorded `AutoFailover` node ID for `group_id`, if any.
    pub fn group_auto_failover_node(&self, group_id: &str) -> Option<String> {
        let gid = group_id.trim();
        if gid.is_empty() {
            return None;
        }
        self.group_selection_origins.read().ok().and_then(|guard| {
            match guard.get(gid) {
                Some(GroupSelectionOriginRecord::AutoFailover(nid)) => Some(nid.clone()),
                _ => None,
            }
        })
    }

    /// Snapshot all `(group_id, node_id)` pairs currently in `AutoFailover` provenance.
    pub fn auto_failover_group_nodes(&self) -> HashMap<String, String> {
        self.group_selection_origins
            .read()
            .ok()
            .map(|guard| {
                guard
                    .iter()
                    .filter_map(|(gid, origin)| match origin {
                        GroupSelectionOriginRecord::AutoFailover(nid) => {
                            Some((gid.clone(), nid.clone()))
                        }
                        GroupSelectionOriginRecord::Manual(_) => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns `true` ONLY when `group_id`'s authoritative persisted provenance matches
    /// `AutoFailover(active_node_id)`. Fails closed (`false`) on `Manual`, `None`, or mismatched
    /// node IDs — never guessing from historical decision logs.
    pub fn is_group_active_auto_failover(&self, group_id: &str, active_node_id: &str) -> bool {
        let gid = group_id.trim();
        let nid = active_node_id.trim();
        if gid.is_empty() || nid.is_empty() {
            return false;
        }
        self.group_selection_origins.read().ok().is_some_and(|guard| {
            matches!(
                guard.get(gid),
                Some(GroupSelectionOriginRecord::AutoFailover(recorded)) if recorded == nid
            )
        })
    }

    pub fn core_session_generation(&self) -> u64 {
        self.core_session_gen.load(Ordering::SeqCst)
    }

    fn bump_core_session_generation(&self) -> u64 {
        self.core_session_gen
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1)
    }

    pub fn config_generation(&self) -> u64 {
        self.config_generation.load(Ordering::SeqCst)
    }

    pub fn bump_config_generation(&self) -> u64 {
        self.config_generation
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1)
    }

    pub fn is_switching_active(&self) -> bool {
        self.switching_depth.load(Ordering::SeqCst) > 0
            || self.switching_active.load(Ordering::SeqCst)
    }

    pub fn set_group_backoff_until(&self, group_id: &str, until: Option<Instant>) {
        let trimmed = group_id.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.group_backoff_until.write() {
            match until {
                Some(ts) => {
                    guard.insert(trimmed.to_string(), ts);
                }
                None => {
                    guard.remove(trimmed);
                }
            }
        }
    }

    pub fn is_group_in_backoff(&self, group_id: &str) -> bool {
        let trimmed = group_id.trim();
        if trimmed.is_empty() {
            return false;
        }
        let now = Instant::now();
        self.group_backoff_until
            .read()
            .ok()
            .and_then(|guard| guard.get(trimmed).copied())
            .is_some_and(|until| now < until)
    }

    pub fn clear_group_backoffs(&self) {
        if let Ok(mut guard) = self.group_backoff_until.write() {
            guard.clear();
        }
    }

    pub fn set_node_proxy_name_map(&self, map: HashMap<String, String>) {
        if let Ok(mut guard) = self.node_proxy_name_map.write() {
            *guard = map;
        }
    }

    pub fn lookup_compiled_proxy_name(&self, node_id: &str) -> Option<String> {
        let guard = self.node_proxy_name_map.read().ok()?;
        let mapped = guard.get(node_id)?;
        let trimmed = mapped.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    pub fn resolve_compiled_proxy_name(&self, node_id: &str, fallback_name: &str) -> String {
        self.lookup_compiled_proxy_name(node_id)
            .unwrap_or_else(|| fallback_name.to_string())
    }

    pub fn set_compiled_group_ids(&self, ids: Option<HashSet<String>>) {
        if let Ok(mut guard) = self.compiled_group_ids.write() {
            *guard = ids;
        }
    }

    pub fn snapshot_compiled_group_ids(&self) -> Option<HashSet<String>> {
        self.compiled_group_ids
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn set_last_effective_tun_mtu(&self, mtu: Option<u16>) {
        if let Ok(mut guard) = self.last_effective_tun_mtu.write() {
            *guard = mtu.filter(|&v| v > 0);
        }
    }

    pub fn snapshot_last_effective_tun_mtu(&self) -> Option<u16> {
        self.last_effective_tun_mtu
            .read()
            .ok()
            .and_then(|g| *g)
            .filter(|&v| v > 0)
    }

    /// Attach background telemetry streams (`/traffic`, `/memory`, `/logs`), returning `true`
    /// ONLY when `MihomoStreamClient` was constructed and the spawned handle was stored.
    pub fn attach_streams(
        &self,
        controller_host: &str,
        controller_port: u16,
        secret: &str,
        log_level: CoreLogLevel,
    ) -> bool {
        self.stop_streams();
        if let Ok(mut guard) = self.last_log_level.write() {
            *guard = log_level.clone();
        }
        if let Ok(stream_client) =
            MihomoStreamClient::new(controller_host, controller_port, secret)
        {
            let session = stream_client
                .spawn_background_streams(log_level, Arc::clone(&self.telemetry));
            if let Ok(mut guard) = self.stream_session.lock() {
                *guard = Some(session);
                return true;
            }
            session.stop();
        }
        false
    }

    pub fn set_resource_dir(&self, dir: Option<PathBuf>) {
        if let Ok(mut guard) = self.resource_dir.write() {
            *guard = dir;
        }
        self.hot_reload
            .set_extra_binary_candidates(self.extra_binary_candidates());
    }

    pub fn extra_binary_candidates(&self) -> Vec<PathBuf> {
        let bin_name = mihomo_binary_name();
        let mut out = Vec::new();
        if let Ok(guard) = self.resource_dir.read() {
            if let Some(ref res_dir) = *guard {
                out.push(res_dir.join("resources").join("bin").join(bin_name));
                out.push(res_dir.join("bin").join(bin_name));
                out.push(res_dir.join(bin_name));
            }
        }
        out
    }

    pub fn snapshot_config(&self) -> Arc<AppConfig> {
        self.config
            .read()
            .map(|g| Arc::clone(&*g))
            .unwrap_or_else(|_| Arc::new(AppConfig::default()))
    }

    pub fn clone_config(&self) -> AppConfig {
        (*self.snapshot_config()).clone()
    }

    /// Analyze DNS/TLS health from `catcloud.log` with `(modified_ms, file_len)` memoization
    /// so repeated runtime/tray queries skip disk reads whenever the log file has not changed.
    pub fn analyze_dns_tls_diagnostics_cached(&self, tail_bytes: usize) -> DnsTlsDiagnostics {
        let log_path = self.app_logger.active_log_path();
        if let Ok(meta) = std::fs::metadata(&log_path) {
            let file_len = meta.len();
            let modified_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis())
                .unwrap_or(0);
            if modified_ms > 0 {
                if let Ok(guard) = self.dns_tls_log_cache.lock() {
                    if let Some((cached_ms, cached_len, cached_tail, ref cached_diag)) = *guard {
                        if cached_ms == modified_ms
                            && cached_len == file_len
                            && cached_tail == tail_bytes
                        {
                            return cached_diag.clone();
                        }
                    }
                }
            }
            let diag = analyze_dns_tls_diagnostics_from_log_file(&log_path, tail_bytes);
            if modified_ms > 0 {
                if let Ok(mut guard) = self.dns_tls_log_cache.lock() {
                    *guard = Some((modified_ms, file_len, tail_bytes, diag.clone()));
                }
            }
            return diag;
        }
        if let Ok(mut guard) = self.dns_tls_log_cache.lock() {
            *guard = None;
        }
        analyze_dns_tls_diagnostics_from_log_file(&log_path, tail_bytes)
    }

    pub fn snapshot_runtime(&self) -> CoreRuntimeStatus {
        self.cached_runtime
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn update_cached_runtime(&self, status: CoreRuntimeStatus) {
        if let Ok(mut guard) = self.cached_runtime.write() {
            *guard = status;
        }
    }

    pub fn stop_streams(&self) {
        if let Ok(mut guard) = self.stream_session.lock() {
            if let Some(handle) = guard.take() {
                handle.stop();
            }
        }
    }

    pub fn has_attached_streams(&self) -> bool {
        self.stream_session
            .lock()
            .ok()
            .is_some_and(|guard| guard.is_some())
    }

    pub fn record_node_health_probe(
        &self,
        node_id: &str,
        health: RuntimeDualHealth,
        raw_latency_ms: Option<f64>,
    ) {
        if let Ok(mut pool) = self.node_health_pool.write() {
            pool.record_probe_result(node_id, health, raw_latency_ms, Instant::now());
        }
    }

    pub fn reset_node_health(&self, node_id: &str) {
        if let Ok(mut pool) = self.node_health_pool.write() {
            pool.reset_node(node_id);
        }
    }

    pub fn record_node_l1_stall_cooldown(&self, node_id: &str) {
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut pool) = self.node_health_pool.write() {
            pool.record_l1_stall_cooldown(trimmed, Instant::now());
        }
    }

    pub fn clear_node_l1_stall_cooldown(&self, node_id: &str) {
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut pool) = self.node_health_pool.write() {
            pool.clear_l1_stall_cooldown(trimmed);
        }
    }

    pub fn is_node_in_l1_stall_cooldown(&self, node_id: &str) -> bool {
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return false;
        }
        self.node_health_pool
            .read()
            .ok()
            .is_some_and(|pool| pool.is_in_l1_stall_cooldown(trimmed, Instant::now()))
    }

    /// Resolve the freshest latency for `node_id`: prefers live runtime probes in `node_health_pool`
    /// (while returning `None` whenever the node is inside active backoff/storm cooldown or its
    /// latest confirmed runtime check failed), falling back to SQLite `ProbeSnapshot.latency_ms`
    /// when untracked.
    pub fn resolve_node_latency_ms(
        &self,
        node_id: &str,
        snap: Option<&ProbeSnapshot>,
    ) -> Option<f64> {
        let trimmed = node_id.trim();
        if !trimmed.is_empty() {
            if let Ok(pool) = self.node_health_pool.read() {
                return resolve_node_latency_ms_with_pool(&pool, trimmed, snap, Instant::now());
            }
        }
        snap.and_then(|s| s.latency_ms)
    }

    pub fn snapshot_node_health_pool(&self) -> NodeHealthPool {
        self.node_health_pool
            .read()
            .map(|pool| pool.clone())
            .unwrap_or_default()
    }

    pub fn snapshot_node_health_hints(&self) -> HashMap<String, NodeHealthHintDto> {
        self.node_health_pool
            .read()
            .map(|pool| pool.build_hints_snapshot(Instant::now()))
            .unwrap_or_default()
    }

    pub fn clear_node_health_pool(&self) {
        if let Ok(mut pool) = self.node_health_pool.write() {
            *pool = NodeHealthPool::new();
        }
    }

    pub fn prune_node_health_pool(&self, valid_ids: &HashSet<String>) {
        if let Ok(mut pool) = self.node_health_pool.write() {
            pool.prune_missing_nodes(valid_ids);
        }
    }

    pub fn record_power_off_takeover_memory(&self, was_sys_proxy: bool, was_eff_tun: bool) {
        if let Ok(mut guard) = self.power_off_takeover_memory.lock() {
            *guard = if was_sys_proxy || was_eff_tun {
                Some((was_sys_proxy, was_eff_tun))
            } else {
                None
            };
        }
    }

    pub fn take_power_off_takeover_memory(&self) -> Option<(bool, bool)> {
        self.power_off_takeover_memory
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    pub fn restore_power_off_takeover_memory(&self, memory: Option<(bool, bool)>) {
        if let Ok(mut guard) = self.power_off_takeover_memory.lock() {
            *guard = memory;
        }
    }

    pub fn clear_power_off_takeover_memory(&self) {
        if let Ok(mut guard) = self.power_off_takeover_memory.lock() {
            *guard = None;
        }
    }

    pub fn set_pending_nav(&self, route: Option<&str>) {
        let normalized = route
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Ok(mut guard) = self.pending_nav.lock() {
            *guard = normalized;
        }
    }

    pub fn take_pending_nav(&self) -> Option<String> {
        self.pending_nav.lock().ok().and_then(|mut guard| guard.take())
    }

    /// Store a freshly probed `TunServiceSnapshot` into the 2s TTL cache and mirror its
    /// standalone WinDivert hosting capability into `GlobalPreAccelManager` atomics (zero-I/O).
    pub fn store_tun_service_snapshot(&self, snap: TunServiceSnapshot) {
        let supports_gp = snap.can_host_global_preaccel();
        let upgrade_req = snap.can_operate_tun() && !snap.supports_global_preaccel;
        self.global_preaccel
            .set_helper_service_capabilities(supports_gp, upgrade_req);
        if let Ok(mut guard) = self.tun_service_snapshot_cache.lock() {
            *guard = Some((snap, Instant::now()));
        }
    }

    /// Return the cached snapshot only when present and within the 2s TTL (non-blocking).
    pub fn fresh_cached_tun_service_snapshot(&self) -> Option<TunServiceSnapshot> {
        let guard = self.tun_service_snapshot_cache.lock().ok()?;
        let (snap, ts) = guard.as_ref()?;
        if ts.elapsed() < TUN_SERVICE_SNAPSHOT_TTL {
            Some(snap.clone())
        } else {
            None
        }
    }

    /// Collect `(paths, expected_mihomo_path, exe_dir)` so Windows helper service probing can
    /// execute off-thread inside `spawn_blocking` without holding any locks.
    #[cfg(target_os = "windows")]
    pub fn prepare_tun_service_probe_inputs(&self) -> (AppPaths, Option<PathBuf>, Option<PathBuf>) {
        let cfg = self.snapshot_config();
        let extra = self.extra_binary_candidates();
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        let expected_mihomo = resolve_mihomo_binary_with_exe_dir(
            &cfg,
            &self.paths,
            exe_dir.as_deref(),
            &extra,
            false,
        )
        .ok()
        .and_then(|res| res.path);
        (self.paths.clone(), expected_mihomo, exe_dir)
    }

    /// Refresh the Windows `CatCloudHelperService` snapshot (respecting 2s TTL when `force == false`).
    /// Never holds `tun_service_snapshot_cache` while probing SCM or the Named Pipe.
    pub fn refresh_tun_service_snapshot(&self, force: bool) -> TunServiceSnapshot {
        if !force {
            if let Some(fresh) = self.fresh_cached_tun_service_snapshot() {
                return fresh;
            }
        }
        #[cfg(target_os = "windows")]
        let snap = {
            let (paths, expected_mihomo, exe_dir) = self.prepare_tun_service_probe_inputs();
            probe_tun_service_snapshot(&paths, expected_mihomo.as_deref(), exe_dir.as_deref())
        };
        #[cfg(not(target_os = "windows"))]
        let snap = TunServiceSnapshot::unsupported();
        self.store_tun_service_snapshot(snap.clone());
        snap
    }

    /// Async non-blocking variant of `refresh_tun_service_snapshot` that executes the Windows
    /// SCM / Named Pipe probe on Tokio's blocking pool without blocking async workers.
    pub async fn refresh_tun_service_snapshot_async(&self, force: bool) -> TunServiceSnapshot {
        if !force {
            if let Some(fresh) = self.fresh_cached_tun_service_snapshot() {
                return fresh;
            }
        }
        #[cfg(target_os = "windows")]
        let snap = {
            let (paths, expected_mihomo, exe_dir) = self.prepare_tun_service_probe_inputs();
            tokio::task::spawn_blocking(move || {
                probe_tun_service_snapshot(&paths, expected_mihomo.as_deref(), exe_dir.as_deref())
            })
            .await
            .unwrap_or_else(|e| TunServiceSnapshot {
                status: TunServiceStatus::Error(format!("probe task join error: {e}")),
                service_available: false,
                service_binary_path: None,
                service_version: None,
                protocol_version: None,
                mihomo_version: None,
                mihomo_sha256: None,
                running_core_pid: None,
                supports_global_preaccel: false,
                detail: Some(format!("probe task join error: {e}")),
            })
        };
        #[cfg(not(target_os = "windows"))]
        let snap = TunServiceSnapshot::unsupported();
        self.store_tun_service_snapshot(snap.clone());
        snap
    }

    /// Return a cached `TunServiceSnapshot` within the 2s TTL; on cache miss or expiration,
    /// performs a lock-free refresh without holding the cache mutex across I/O.
    pub fn cached_tun_service_snapshot(&self) -> TunServiceSnapshot {
        if let Some(fresh) = self.fresh_cached_tun_service_snapshot() {
            return fresh;
        }
        self.refresh_tun_service_snapshot(false)
    }

    /// Return a cached `TunServiceSnapshot` within a relaxed `max_age` window for steady-state
    /// high-frequency telemetry / tray refreshes, avoiding 2-second SCM + Named Pipe RPC churn
    /// while explicit lifecycle actions continue to call `refresh_tun_service_snapshot_async(true)`.
    pub fn cached_tun_service_snapshot_relaxed(&self, max_age: Duration) -> TunServiceSnapshot {
        if let Ok(guard) = self.tun_service_snapshot_cache.lock() {
            if let Some((snap, ts)) = guard.as_ref() {
                if ts.elapsed() < max_age {
                    return snap.clone();
                }
            }
        }
        self.refresh_tun_service_snapshot(false)
    }
}


/// RAII guard preventing concurrent duplicate refreshes of the same subscription ID.
pub(in crate::commands) struct SubRefreshGuard<'a> {
    pub(in crate::commands) set: &'a Mutex<HashSet<String>>,
    pub(in crate::commands) sub_id: String,
}

impl<'a> SubRefreshGuard<'a> {
    pub(in crate::commands) fn try_acquire(
        set: &'a Mutex<HashSet<String>>,
        sub_id: String,
    ) -> Option<Self> {
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if guard.insert(sub_id.clone()) {
            Some(Self { set, sub_id })
        } else {
            None
        }
    }
}


impl Drop for SubRefreshGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.set.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.sub_id);
    }
}

/// RAII guard clearing an `Arc<AtomicBool>` flag on drop (even on early return or panic).
#[cfg_attr(
    not(all(target_os = "windows", not(target_arch = "aarch64"))),
    allow(dead_code)
)]
pub(in crate::commands) struct AtomicFlagResetGuard(pub(in crate::commands) Arc<AtomicBool>);


impl Drop for AtomicFlagResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// RAII guard atomically claiming a borrowed `AtomicBool` flag and resetting it to `false` on drop
/// (covering early returns, errors, and panics).
pub(in crate::commands) struct AtomicBoolRefResetGuard<'a>(&'a AtomicBool);

impl<'a> AtomicBoolRefResetGuard<'a> {
    pub(in crate::commands) fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        if flag
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Some(Self(flag))
        } else {
            None
        }
    }
}

impl Drop for AtomicBoolRefResetGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}


pub(in crate::commands) fn prune_node_health_pool_from_db(state: &AppState) {
    let valid: Option<(Option<HashSet<String>>, Option<HashSet<String>>)> =
        state.storage.lock().ok().map(|db| {
            let node_ids = db
                .list_node_ids()
                .ok()
                .map(|ids| ids.into_iter().collect());
            let group_ids = db
                .list_multi_groups()
                .ok()
                .map(|groups| groups.into_iter().map(|g| g.id).collect());
            (node_ids, group_ids)
        });
    if let Some((node_ids, group_ids)) = valid {
        if let Ok(mut pool) = state.node_health_pool.write() {
            if let Some(ids) = node_ids {
                pool.prune_missing_nodes(&ids);
            }
            if let Some(gids) = group_ids {
                pool.prune_missing_groups(&gids);
            }
        }
    }
}


/// Compact frontend-facing config DTO bidirectionally mapped onto full `AppConfig`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiAppConfigDto {
    pub mixed_port: u16,
    pub controller_port: u16,
    pub dns_listen_port: u16,
    pub proxy_mode: ProxyMode,
    pub system_proxy_enabled: bool,
    pub proxy_guard_enabled: bool,
    pub proxy_guard_interval_sec: u64,
    pub tun_enabled: bool,
    pub tun_stack_mode: TunStackMode,
    #[serde(default)]
    pub tun_service_mode: Option<bool>,
    pub unified_delay: bool,
    pub ipv6_core_enabled: bool,
    pub ipv6_dns_enabled: bool,
    pub autostart_enabled: bool,
    pub silent_start: bool,
    /// `0` encodes `MemoryLimitTier::Auto`; `48`/`64`/`96` encode explicit tiers.
    pub gomemlimit_mb: u16,
    #[serde(default)]
    pub memory_tier: Option<MemoryLimitTier>,
    pub preaccel: UiPreAccelDto,
    pub personalization: UiPersonalizationDto,
    pub update: UiUpdateDto,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiPreAccelDto {
    pub enabled: bool,
    pub skip_443_native: bool,
    pub probe_url: String,
    pub fallback_probe_url: String,
    #[serde(default)]
    pub campus_portal_guard: Option<bool>,
    #[serde(default)]
    pub global_bypass_enabled: Option<bool>,
    #[serde(default)]
    pub standalone_windivert_enabled: Option<bool>,
    #[serde(default)]
    pub global_scope: Option<GlobalPreAccelScope>,
    #[serde(default)]
    pub global_target_processes: Option<Vec<String>>,
    #[serde(default)]
    pub global_excluded_processes: Option<Vec<String>>,
    #[serde(default)]
    pub windivert_dir: Option<String>,
    #[serde(default)]
    pub active_relay_id: Option<String>,
    #[serde(default)]
    pub dispatch_strategy: Option<PreAccelDispatchStrategy>,
    #[serde(default)]
    pub lb_strategy: Option<PreAccelLbStrategy>,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiThemeScheduleDto {
    pub light_start: String,
    pub warm_dark_start: String,
    pub midnight_start: String,
}


fn default_ui_language() -> String {
    "zh-CN".to_string()
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiPersonalizationDto {
    #[serde(default = "default_ui_language")]
    pub ui_language: String,
    pub theme_mode: ThemeMode,
    pub theme_schedule: UiThemeScheduleDto,
    pub wallpaper_path: Option<String>,
    pub wallpaper_opacity: f32,
    pub glass_blur_px: u32,
    pub animations_enabled: bool,
    pub mascot_enabled: bool,
    pub sparkline_enabled: bool,
    pub tray_icon_mode: TrayIconMode,
    #[serde(default)]
    pub onboarding_completed: bool,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiUpdateDto {
    pub repo: String,
    pub mode: UpdateApplyMode,
    pub check_interval_min: u64,
    pub include_prerelease: bool,
    #[serde(default)]
    pub auto_download: Option<bool>,
    #[serde(default)]
    pub skipped_version: Option<String>,
}


impl From<&AppConfig> for UiAppConfigDto {
    fn from(cfg: &AppConfig) -> Self {
        let gomemlimit_mb = match cfg.core_runtime.memory_tier {
            MemoryLimitTier::Auto => 0,
            MemoryLimitTier::Mb48 => 48,
            MemoryLimitTier::Mb64 => 64,
            MemoryLimitTier::Mb96 => 96,
        };
        Self {
            mixed_port: cfg.mixed_port,
            controller_port: cfg.controller_port,
            dns_listen_port: cfg.dns_listen_port,
            proxy_mode: cfg.proxy_mode.clone(),
            system_proxy_enabled: cfg.system_proxy.enabled,
            proxy_guard_enabled: cfg.system_proxy.proxy_guard.enabled,
            proxy_guard_interval_sec: cfg.system_proxy.proxy_guard.interval_sec,
            tun_enabled: cfg.tun.enabled,
            tun_stack_mode: cfg.tun.stack_mode.clone(),
            tun_service_mode: Some(cfg.tun.service_mode),
            unified_delay: cfg.unified_delay,
            ipv6_core_enabled: cfg.core_ipv6,
            ipv6_dns_enabled: cfg.dns.ipv6,
            autostart_enabled: cfg.behavior.autostart,
            silent_start: cfg.behavior.silent_start,
            gomemlimit_mb,
            memory_tier: Some(cfg.core_runtime.memory_tier.clone()),
            preaccel: UiPreAccelDto {
                enabled: cfg.preaccel.enabled,
                skip_443_native: cfg.preaccel.skip_443_native,
                probe_url: cfg.preaccel.probe_url.clone(),
                fallback_probe_url: cfg.preaccel.fallback_probe_url.clone(),
                campus_portal_guard: Some(cfg.preaccel.campus_portal_guard),
                global_bypass_enabled: Some(cfg.preaccel.enabled),
                standalone_windivert_enabled: Some(cfg.preaccel.standalone_windivert_enabled),
                global_scope: Some(cfg.preaccel.global_scope),
                global_target_processes: Some(cfg.preaccel.global_target_processes.clone()),
                global_excluded_processes: Some(cfg.preaccel.global_excluded_processes.clone()),
                windivert_dir: cfg.preaccel.windivert_dir.clone(),
                active_relay_id: cfg.preaccel.active_relay_id.clone(),
                dispatch_strategy: Some(cfg.preaccel.dispatch_strategy),
                lb_strategy: Some(cfg.preaccel.lb_strategy),
            },
            personalization: UiPersonalizationDto {
                ui_language: cfg.personalization.normalized_ui_language().to_string(),
                theme_mode: cfg.personalization.theme_mode.clone(),
                theme_schedule: UiThemeScheduleDto {
                    light_start: cfg.personalization.day_schedule.light_start.clone(),
                    warm_dark_start: cfg.personalization.day_schedule.warm_dark_start.clone(),
                    midnight_start: cfg.personalization.day_schedule.midnight_blue_start.clone(),
                },
                wallpaper_path: cfg.personalization.wallpaper_path.clone(),
                wallpaper_opacity: cfg.personalization.wallpaper_opacity,
                glass_blur_px: cfg.personalization.wallpaper_blur,
                animations_enabled: cfg.personalization.animations_enabled,
                mascot_enabled: cfg.personalization.mascot_enabled,
                sparkline_enabled: cfg.personalization.sparkline_enabled,
                tray_icon_mode: cfg.personalization.tray_icon_mode.clone(),
                onboarding_completed: cfg.personalization.onboarding_completed,
            },
            update: UiUpdateDto {
                repo: cfg.update.repo.clone(),
                mode: cfg.update.mode.clone(),
                check_interval_min: cfg.update.check_interval_min,
                include_prerelease: cfg.update.include_prerelease,
                auto_download: Some(cfg.update.auto_download),
                skipped_version: cfg.update.skipped_version.clone(),
            },
        }
    }
}

impl From<&Arc<AppConfig>> for UiAppConfigDto {
    fn from(cfg: &Arc<AppConfig>) -> Self {
        Self::from(cfg.as_ref())
    }
}


pub(in crate::commands) fn apply_ui_dto(cfg: &mut AppConfig, dto: &UiAppConfigDto) {
    cfg.mixed_port = dto.mixed_port;
    cfg.controller_port = dto.controller_port;
    cfg.dns_listen_port = dto.dns_listen_port;
    cfg.proxy_mode = dto.proxy_mode.clone();
    cfg.system_proxy.enabled = dto.system_proxy_enabled;
    cfg.system_proxy.proxy_guard.enabled = dto.proxy_guard_enabled;
    cfg.system_proxy.proxy_guard.interval_sec = dto.proxy_guard_interval_sec;
    cfg.tun.enabled = dto.tun_enabled;
    cfg.tun.stack_mode = dto.tun_stack_mode.clone();
    if let Some(service_mode) = dto.tun_service_mode {
        cfg.tun.service_mode = service_mode;
    }
    cfg.unified_delay = dto.unified_delay;
    cfg.core_ipv6 = dto.ipv6_core_enabled;
    cfg.dns.ipv6 = dto.ipv6_dns_enabled;
    cfg.behavior.autostart = dto.autostart_enabled;
    cfg.behavior.silent_start = dto.silent_start;
    cfg.core_runtime.memory_tier = if let Some(ref tier) = dto.memory_tier {
        tier.clone()
    } else {
        match dto.gomemlimit_mb {
            0 => MemoryLimitTier::Auto,
            1..=48 => MemoryLimitTier::Mb48,
            49..=64 => MemoryLimitTier::Mb64,
            _ => MemoryLimitTier::Mb96,
        }
    };
    let next_dispatch_strategy = dto
        .preaccel
        .dispatch_strategy
        .unwrap_or(cfg.preaccel.dispatch_strategy);
    let next_lb_strategy = dto
        .preaccel
        .lb_strategy
        .unwrap_or(cfg.preaccel.lb_strategy);
    let normalized_dto_active_relay_id = dto
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    // Keep `active_relay_id` strictly synchronized with `dispatch_strategy`:
    // - `LoadBalance` always clears `active_relay_id` to `None`.
    // - `Auto` / `Fallback` synchronize the normalized `dto.preaccel.active_relay_id` (empty -> `None`)
    //   so returning to multi-cloud LB via `(Auto, None)` clears a pinned relay even if the stored
    //   strategy was already `Auto`; legacy payloads omitting both fields retain the prior value.
    let next_active_relay_id = match next_dispatch_strategy {
        PreAccelDispatchStrategy::LoadBalance => None,
        PreAccelDispatchStrategy::Auto | PreAccelDispatchStrategy::Fallback => {
            if dto.preaccel.dispatch_strategy.is_some() || dto.preaccel.active_relay_id.is_some() {
                normalized_dto_active_relay_id
            } else {
                cfg.preaccel.active_relay_id.clone()
            }
        }
    };
    cfg.preaccel = PreAccelConfig {
        enabled: dto.preaccel.enabled,
        skip_443_native: dto.preaccel.skip_443_native,
        probe_url: dto.preaccel.probe_url.clone(),
        fallback_probe_url: dto.preaccel.fallback_probe_url.clone(),
        active_relay_id: next_active_relay_id,
        dispatch_strategy: next_dispatch_strategy,
        lb_strategy: next_lb_strategy,
        campus_portal_guard: dto
            .preaccel
            .campus_portal_guard
            .unwrap_or(cfg.preaccel.campus_portal_guard),
        global_bypass_enabled: dto.preaccel.enabled,
        standalone_windivert_enabled: dto
            .preaccel
            .standalone_windivert_enabled
            .unwrap_or(cfg.preaccel.standalone_windivert_enabled),
        global_scope: dto
            .preaccel
            .global_scope
            .unwrap_or(cfg.preaccel.global_scope),
        global_target_processes: dto
            .preaccel
            .global_target_processes
            .clone()
            .unwrap_or_else(|| cfg.preaccel.global_target_processes.clone()),
        global_excluded_processes: dto
            .preaccel
            .global_excluded_processes
            .clone()
            .unwrap_or_else(|| cfg.preaccel.global_excluded_processes.clone()),
        windivert_dir: match dto.preaccel.windivert_dir.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => cfg.preaccel.windivert_dir.clone(),
        },
        ..cfg.preaccel.clone()
    };
    cfg.preaccel.sync_unified_enabled(dto.preaccel.enabled);
    let resolved_ui_language = if dto.personalization.ui_language.trim().is_empty() {
        cfg.personalization.normalized_ui_language().to_string()
    } else {
        normalize_ui_language(&dto.personalization.ui_language).to_string()
    };
    cfg.personalization = PersonalizationConfig {
        theme_mode: dto.personalization.theme_mode.clone(),
        day_schedule: ThemeDaySchedule {
            light_start: dto.personalization.theme_schedule.light_start.clone(),
            warm_dark_start: dto.personalization.theme_schedule.warm_dark_start.clone(),
            midnight_blue_start: dto.personalization.theme_schedule.midnight_start.clone(),
        },
        wallpaper_path: dto.personalization.wallpaper_path.clone(),
        wallpaper_opacity: dto.personalization.wallpaper_opacity,
        wallpaper_blur: dto.personalization.glass_blur_px,
        animations_enabled: dto.personalization.animations_enabled,
        mascot_enabled: dto.personalization.mascot_enabled,
        sparkline_enabled: dto.personalization.sparkline_enabled,
        tray_icon_mode: dto.personalization.tray_icon_mode.clone(),
        language: resolved_ui_language,
        onboarding_completed: cfg.personalization.onboarding_completed
            || dto.personalization.onboarding_completed,
        ..cfg.personalization.clone()
    };
    // NOTE: `skipped_version` and `last_checked_at` are intentionally NOT copied from `dto.update`;
    // `skipped_version` may only be mutated via dedicated `skip_update_version` /
    // `clear_skipped_update_version` IPCs (or cleared upon explicit manual download).
    cfg.update = UpdateConfig {
        repo: dto.update.repo.clone(),
        mode: dto.update.mode.clone(),
        check_interval_min: dto.update.check_interval_min,
        include_prerelease: dto.update.include_prerelease,
        auto_download: dto
            .update
            .auto_download
            .unwrap_or(cfg.update.auto_download),
        ..cfg.update.clone()
    };
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreRuntimeInfoDto {
    pub running: bool,
    pub status: String,
    pub core_name: String,
    pub core_version: String,
    pub proxy_mode: ProxyMode,
    pub route_mode: String,
    pub mixed_port: u16,
    pub controller_addr: String,
    pub uptime_sec: u64,
    pub rule_count: usize,
    pub active_group_id: String,
    pub active_group_name: String,
    pub active_node_id: String,
    pub active_node_name: String,
    pub active_node_region: String,
    pub active_node_latency_ms: Option<f64>,
    pub active_node_up_mbps: Option<f64>,
    pub preaccel_active: bool,
    #[serde(default)]
    pub preaccel_enabled: bool,
    #[serde(default)]
    pub preaccel_effective_carrier: String,
    #[serde(default)]
    pub standalone_tunnel_suspended_for_tun: bool,
    #[serde(default)]
    pub global_preaccel_active: bool,
    #[serde(default)]
    pub global_preaccel_mode: String,
    #[serde(default)]
    pub global_preaccel_socks_port: Option<u16>,
    #[serde(default)]
    pub global_preaccel_connections: u64,
    #[serde(default)]
    pub global_windivert_active: bool,
    #[serde(default)]
    pub preaccel_install_state: String,
    #[serde(default)]
    pub global_preaccel_verify_state: String,
    #[serde(default)]
    pub global_preaccel_verify_ms: Option<u64>,
    #[serde(default)]
    pub dns_tls_diagnostics: Option<DnsTlsDiagnostics>,
    #[serde(default)]
    pub node_health_hints: HashMap<String, NodeHealthHintDto>,
    #[serde(default)]
    pub probing_active: bool,
    #[serde(default)]
    pub switching_active: bool,
    #[serde(default)]
    pub active_group_circuit_open: bool,
    #[serde(default)]
    pub active_group_state: Option<String>,
    pub preaccel_relay_name: Option<String>,
    pub captive_portal_required: bool,
    pub system_proxy_enabled: bool,
    pub tun_enabled: bool,
    pub tun_configured: bool,
    pub tun_needs_elevation: bool,
    #[serde(default)]
    pub power_on_tun_degraded: bool,
    pub tun_admin_ready: bool,
    #[serde(default)]
    pub tun_privilege_source: String,
    #[serde(default)]
    pub tun_service_status: String,
    #[serde(default)]
    pub tun_service_available: bool,
    #[serde(default)]
    pub tun_service_version: Option<String>,
    #[serde(default)]
    pub service_supports_global_preaccel: bool,
    #[serde(default)]
    pub effective_tun_mtu: Option<u16>,
    #[serde(default)]
    pub preaccel_transport: Option<PreAccelTransportDiagnostics>,
    pub app_version: String,
    pub os_label: String,
    pub autostart_enabled: bool,
    pub portable_mode: bool,
    pub last_update_check: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub tun_fallback_reason: Option<String>,
    #[serde(default)]
    pub third_party_tun_conflict: Option<String>,
    #[serde(default)]
    pub active_chain_topology: Option<serde_json::Value>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunServiceStatusDto {
    pub status: String,
    pub service_available: bool,
    #[serde(default)]
    pub can_operate_tun: bool,
    #[serde(default)]
    pub supports_global_preaccel: bool,
    pub service_version: Option<String>,
    pub mihomo_version: Option<String>,
    pub running_core_pid: Option<u32>,
    pub detail: Option<String>,
}


impl From<&TunServiceSnapshot> for TunServiceStatusDto {
    fn from(snap: &TunServiceSnapshot) -> Self {
        let detail = snap.detail.clone().or_else(|| match &snap.status {
            TunServiceStatus::Error(msg) if !msg.trim().is_empty() => Some(msg.clone()),
            _ => None,
        });
        Self {
            status: snap.status.as_wire_str().to_string(),
            service_available: snap.service_available,
            can_operate_tun: snap.can_operate_tun(),
            supports_global_preaccel: snap.supports_global_preaccel,
            service_version: snap.service_version.clone(),
            mihomo_version: snap.mihomo_version.clone(),
            running_core_pid: snap.running_core_pid,
            detail,
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallTunServiceResultDto {
    pub installed: bool,
    pub cancelled: bool,
    pub tun_enabled: bool,
    pub tun_error: Option<String>,
    pub service_status: TunServiceStatusDto,
    pub runtime: CoreRuntimeInfoDto,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallTunServiceResultDto {
    pub uninstalled: bool,
    pub cancelled: bool,
    pub service_status: TunServiceStatusDto,
    pub runtime: CoreRuntimeInfoDto,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomesticImBypassStatusDto {
    pub enabled: bool,
    pub effective: bool,
    pub cidr_count: usize,
    pub cidrs: Vec<String>,
    pub updated_at: Option<String>,
    pub stale: bool,
    pub applied_live: bool,
    pub added_count: usize,
    pub domains_queried: usize,
    pub domains_resolved: usize,
    pub message: Option<String>,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchResultDto {
    pub group_id: String,
    pub previous_node_id: Option<String>,
    pub active_node_id: String,
    pub active_node_name: String,
    pub active_node_region: String,
    pub latency_ms: Option<f64>,
    pub up_mbps: Option<f64>,
    pub closed_connections: usize,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitIpInfoDto {
    pub ip_masked: String,
    pub ip_raw: Option<String>,
    pub isp: String,
    pub location: String,
    pub timezone: String,
    pub google_clean: Option<bool>,
    pub core_running: bool,
    #[serde(default)]
    pub ip_clean: Option<bool>,
    #[serde(default)]
    pub ip_risk_level: Option<String>,
    #[serde(default)]
    pub ip_asn: Option<String>,
    #[serde(default)]
    pub ip_risk_flags: Option<String>,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteCheckItemDto {
    pub id: String,
    pub name: String,
    pub url: String,
    pub latency_ms: Option<u64>,
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_stage: Option<String>,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficEventPayload {
    pub up_bps: u64,
    pub down_bps: u64,
    pub up_total_bytes: u64,
    pub down_total_bytes: u64,
    pub active_connections: usize,
    #[serde(default)]
    pub tunnel_connections: usize,
    pub core_memory_mb: f64,
    pub timestamp_ms: i64,
}


pub(in crate::commands) fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}


pub(in crate::commands) fn format_speed_compact(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let v = bps as f64;
    if v >= MB {
        format!("{:.2} MB/s", v / MB)
    } else if v >= KB {
        format!("{:.0} KB/s", v / KB)
    } else {
        format!("{bps} B/s")
    }
}


pub(in crate::commands) fn mask_ip_address(ip: &str) -> String {
    let trimmed = ip.trim();
    if let Some((prefix, _last)) = trimmed.rsplit_once('.') {
        return format!("{prefix}.***");
    }
    if let Some((prefix, _last)) = trimmed.rsplit_once(':') {
        return format!("{prefix}:***");
    }
    "--.--.--.***".to_string()
}


pub(in crate::commands) fn sync_autostart_if_changed(old: &AppConfig, cfg: &AppConfig) {
    let autostart_changed = old.behavior.autostart != cfg.behavior.autostart;
    let silent_changed_while_enabled =
        cfg.behavior.autostart && old.behavior.silent_start != cfg.behavior.silent_start;
    if !autostart_changed && !silent_changed_while_enabled {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut args = Vec::new();
        if cfg.behavior.silent_start {
            args.push("--silent".to_string());
        }
        let plat = default_platform();
        let _ = plat.set_autostart(cfg.behavior.autostart, &exe, &args);
    }
}


pub(in crate::commands) fn current_unix_ms() -> u64 {
    Utc::now().timestamp_millis().max(0) as u64
}


pub fn open_directory_in_os(path: &std::path::Path) -> Result<String, String> {
    std::fs::create_dir_all(path).map_err(|e| e.to_string())?;
    let display = path.display().to_string();
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(path)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(path)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(display)
}


pub fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::io::Write;
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        // `clip.exe` natively decodes UTF-16LE with BOM (0xFF 0xFE) as CF_UNICODETEXT without
        // passing through legacy OEM code pages, eliminating Chinese mojibake on Windows.
        let mut utf16_bytes = Vec::with_capacity(2 + text.len().saturating_mul(2));
        utf16_bytes.extend_from_slice(&[0xFF, 0xFE]);
        for unit in text.encode_utf16() {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }

        let clip_ok = Command::new("clip")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .and_then(|mut child| {
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(&utf16_bytes)?;
                }
                child.wait()
            })
            .is_ok_and(|status| status.success());

        if clip_ok {
            return Ok(());
        }

        // Fallback to PowerShell `Set-Clipboard` with explicit UTF-8 stdin decoding.
        let mut child = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("无法写入 Windows 剪贴板：{e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("写入剪贴板数据失败：{e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("等待剪贴板写入完成失败：{e}"))?;
        if !status.success() {
            return Err(format!("写入 Windows 剪贴板失败（退出码：{status}）"));
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("无法调用 pbcopy 写入剪贴板：{e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("写入 pbcopy 失败：{e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("等待 pbcopy 完成失败：{e}"))?;
        if !status.success() {
            return Err(format!("pbcopy 返回失败状态：{status}"));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let candidates: &[(&str, &[&str])] = if is_wayland {
            &[
                ("wl-copy", &[]),
                ("xclip", &["-selection", "clipboard"]),
                ("xsel", &["--clipboard", "--input"]),
            ]
        } else {
            &[
                ("xclip", &["-selection", "clipboard"]),
                ("xsel", &["--clipboard", "--input"]),
                ("wl-copy", &[]),
            ]
        };

        let mut last_err: Option<String> = None;
        for (bin, args) in candidates {
            // Always redirect stdout/stderr to null so backgrounded clipboard daemons (`xclip`,
            // `wl-copy`) never inherit parent pipes and hang callers.
            let spawn_res = Command::new(bin)
                .args(*args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            match spawn_res {
                Ok(mut child) => {
                    let write_res = if let Some(mut stdin) = child.stdin.take() {
                        stdin.write_all(text.as_bytes())
                    } else {
                        Ok(())
                    };
                    if let Err(err) = write_res {
                        last_err = Some(format!("{bin} 写入失败：{err}"));
                        let _ = child.kill();
                        let _ = child.wait();
                        continue;
                    }
                    match child.wait() {
                        Ok(status) if status.success() => return Ok(()),
                        Ok(status) => {
                            last_err = Some(format!("{bin} 退出状态异常：{status}"));
                        }
                        Err(err) => {
                            last_err = Some(format!("等待 {bin} 结束失败：{err}"));
                        }
                    }
                }
                Err(err) => {
                    last_err = Some(format!("{bin} 不可用：{err}"));
                }
            }
        }

        Err(format!(
            "Linux 剪贴板写入失败，请安装 wl-clipboard（Wayland）或 xclip / xsel（X11）：{}",
            last_err.unwrap_or_else(|| "未找到可用剪贴板工具".to_string())
        ))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = text;
        Err("当前操作系统暂不支持内置剪贴板写入，请手动复制内容".to_string())
    }
}

// ============================================================================
// Tauri IPC Commands (Complete Aligned Contract)
// ============================================================================


pub(in crate::commands) const MAX_INLINE_OVERRIDE_YAML_BYTES: usize = 1024 * 1024;


pub(in crate::commands) fn normalize_inline_override_yaml(cfg: &mut AppConfig) {
    if let Some(raw) = cfg.rules_override.inline_override_yaml.as_deref() {
        if raw.trim().is_empty() {
            cfg.rules_override.inline_override_yaml = None;
        }
    }
}


pub(in crate::commands) fn sanitize_dialog_filename_stem(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '-'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}


pub(crate) fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}


pub(in crate::commands) fn resolve_node_latency_ms_with_pool(
    pool: &NodeHealthPool,
    node_id: &str,
    snap: Option<&ProbeSnapshot>,
    now: Instant,
) -> Option<f64> {
    let trimmed = node_id.trim();
    if !trimmed.is_empty() {
        if pool.is_in_cooldown(trimmed, now) {
            return None;
        }
        if let Some(entry) = pool.get(trimmed) {
            if entry.last_health == Some(RuntimeDualHealth::Failed) {
                return None;
            }
            if let Some(live_ms) = pool.live_latency_ms_at(trimmed, now) {
                return Some(live_ms);
            }
        }
    }
    snap.and_then(|s| s.latency_ms)
}


pub(in crate::commands) fn percent_encode_query_value(raw: &str) -> String {
    percent_encode_path_segment(raw)
}

fn record_relay_batch_soft_hold_into(
    slot: &mut Option<RelayBatchSoftHoldState>,
    moderate_non_collapsed_relays: HashMap<String, String>,
    version: u64,
    now: Instant,
) {
    if moderate_non_collapsed_relays.is_empty() {
        *slot = None;
    } else {
        *slot = Some(RelayBatchSoftHoldState {
            version,
            recorded_at: now,
            moderate_non_collapsed_relays,
        });
    }
}

fn clear_relay_batch_soft_hold_into(slot: &mut Option<RelayBatchSoftHoldState>) {
    *slot = None;
}

/// Remove `relay_id` (optionally scoped to `expected_fp`). Returns `true` when an entry was
/// actually removed so callers advance `version` monotonically.
fn remove_relay_from_batch_soft_hold_into(
    slot: &mut Option<RelayBatchSoftHoldState>,
    relay_id: &str,
    expected_fp: Option<&str>,
) -> bool {
    let rid = relay_id.trim();
    if rid.is_empty() {
        return false;
    }
    let Some(state) = slot.as_mut() else {
        return false;
    };
    let should_remove = match (state.moderate_non_collapsed_relays.get(rid), expected_fp) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(stored_fp), Some(exp_fp)) => stored_fp.is_empty() || stored_fp == exp_fp,
    };
    if !should_remove {
        return false;
    }
    state.moderate_non_collapsed_relays.remove(rid);
    if state.moderate_non_collapsed_relays.is_empty() {
        *slot = None;
    }
    true
}

fn snapshot_relay_batch_soft_hold_ids_from(
    slot: &Option<RelayBatchSoftHoldState>,
    max_age: Duration,
    now: Instant,
) -> HashSet<String> {
    match slot.as_ref() {
        Some(state) if now.saturating_duration_since(state.recorded_at) <= max_age => {
            state.moderate_non_collapsed_relays.keys().cloned().collect()
        }
        _ => HashSet::new(),
    }
}

fn merge_active_relay_audit_request(
    slot: &mut Option<ActiveRelayAuditRequest>,
    next_seq: u64,
    cleaned_hint: Option<String>,
    from_backup_pin: bool,
    now: Instant,
) {
    match slot.as_mut() {
        Some(existing) if !existing.from_backup_pin && !from_backup_pin => {
            existing.seq = next_seq;
            if existing.relay_hint != cleaned_hint && cleaned_hint.is_some() {
                existing.relay_hint = cleaned_hint;
            }
        }
        Some(existing) if existing.from_backup_pin && !from_backup_pin => {
            // Upgrade a delayed backup-pin audit into an urgent suspect-relay audit.
            existing.seq = next_seq;
            existing.from_backup_pin = false;
            if cleaned_hint.is_some() {
                existing.relay_hint = cleaned_hint;
            }
        }
        Some(existing) if !existing.from_backup_pin && from_backup_pin => {
            // A brand-new failover switched to a different relay: track the new relay.
            if cleaned_hint.is_some() && existing.relay_hint != cleaned_hint {
                *existing = ActiveRelayAuditRequest {
                    seq: next_seq,
                    relay_hint: cleaned_hint,
                    requested_at: now,
                    from_backup_pin: true,
                };
            }
        }
        Some(existing) if existing.from_backup_pin && from_backup_pin => {
            if existing.relay_hint == cleaned_hint {
                // Preserve earliest `requested_at` for repeated reminders on the SAME target so
                // the 90s audit deadline can never starve by sliding forward, while advancing `seq`.
                existing.seq = next_seq;
            } else {
                *existing = ActiveRelayAuditRequest {
                    seq: next_seq,
                    relay_hint: cleaned_hint,
                    requested_at: now,
                    from_backup_pin: true,
                };
            }
        }
        _ => {
            *slot = Some(ActiveRelayAuditRequest {
                seq: next_seq,
                relay_hint: cleaned_hint,
                requested_at: now,
                from_backup_pin,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_node_latency_shields_cooldown_and_storm_strong_cooldown_from_leaking() {
        let now = Instant::now();
        let snap = ProbeSnapshot {
            node_id: "tw-02".to_string(),
            tested_at: "2026-12-06T12:00:00Z".to_string(),
            ok: true,
            latency_ms: Some(120.0),
            ..Default::default()
        };

        // 1. Untracked node falls back to DB snapshot latency.
        let mut pool = NodeHealthPool::new();
        assert_eq!(
            resolve_node_latency_ms_with_pool(&pool, "tw-02", Some(&snap), now),
            Some(120.0)
        );

        // 2. Healthy runtime probe prefers fresh EWMA latency.
        pool.record_probe_result("tw-02", RuntimeDualHealth::FullHealthy, Some(84.0), now);
        assert_eq!(
            resolve_node_latency_ms_with_pool(&pool, "tw-02", Some(&snap), now),
            Some(84.0)
        );

        // 3. Active storm strong cooldown MUST return `None` — even with historical DB latency
        //    AND even if a light `FullHealthy` probe arrives before the 900s cooldown expires.
        pool.record_session_storm_failure("tw-02", now);
        pool.record_probe_result(
            "tw-02",
            RuntimeDualHealth::FullHealthy,
            Some(75.0),
            now + Duration::from_secs(30),
        );
        assert_eq!(
            resolve_node_latency_ms_with_pool(
                &pool,
                "tw-02",
                Some(&snap),
                now + Duration::from_secs(30),
            ),
            None
        );

        // 4. Regular failure backoff cooldown also shields stale DB latency.
        let mut pool_fail = NodeHealthPool::new();
        pool_fail.record_probe_result("tw-02", RuntimeDualHealth::Failed, None, now);
        assert_eq!(
            resolve_node_latency_ms_with_pool(
                &pool_fail,
                "tw-02",
                Some(&snap),
                now + Duration::from_secs(5),
            ),
            None
        );
    }

    #[test]
    fn merge_active_relay_audit_request_preserves_earliest_deadline_for_same_backup_target() {
        let t0 = Instant::now();
        let mut slot: Option<ActiveRelayAuditRequest> = None;
        merge_active_relay_audit_request(&mut slot, 1, Some("r4".into()), true, t0);
        let first = slot.clone().unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(first.requested_at, t0);

        // Repeated backup-pin reminder for SAME target 30s later advances seq WITHOUT sliding deadline!
        merge_active_relay_audit_request(
            &mut slot,
            2,
            Some("r4".into()),
            true,
            t0 + Duration::from_secs(30),
        );
        let second = slot.clone().unwrap();
        assert_eq!(second.seq, 2);
        assert_eq!(second.requested_at, t0);
        assert!(second.from_backup_pin);

        // Switching to a DIFFERENT backup target resets deadline to the new switch timestamp.
        let t_switch = t0 + Duration::from_secs(45);
        merge_active_relay_audit_request(&mut slot, 3, Some("r2".into()), true, t_switch);
        let third = slot.clone().unwrap();
        assert_eq!(third.seq, 3);
        assert_eq!(third.relay_hint.as_deref(), Some("r2"));
        assert_eq!(third.requested_at, t_switch);

        // Urgent suspect-relay audit upgrades backup-pin without losing target hint.
        merge_active_relay_audit_request(
            &mut slot,
            4,
            None,
            false,
            t0 + Duration::from_secs(50),
        );
        let fourth = slot.unwrap();
        assert_eq!(fourth.seq, 4);
        assert!(!fourth.from_backup_pin);
        assert_eq!(fourth.relay_hint.as_deref(), Some("r2"));
    }

    #[test]
    fn relay_batch_soft_hold_state_supports_eviction_and_ttl_expiry() {
        let t0 = Instant::now();
        let mut slot: Option<RelayBatchSoftHoldState> = None;

        // Recording an empty map leaves slot as None.
        record_relay_batch_soft_hold_into(&mut slot, HashMap::new(), 0, t0);
        assert!(slot.is_none());

        // Recording non-empty map stores state and snapshots cleanly within TTL (inclusive boundary).
        record_relay_batch_soft_hold_into(
            &mut slot,
            [("r1".to_string(), "fp1".to_string()), ("r2".to_string(), "fp2".to_string())]
                .into_iter()
                .collect(),
            1,
            t0,
        );
        let at_exact_ttl = snapshot_relay_batch_soft_hold_ids_from(
            &slot,
            RELAY_BATCH_SOFT_HOLD_TTL,
            t0 + RELAY_BATCH_SOFT_HOLD_TTL,
        );
        assert!(at_exact_ttl.contains("r1") && at_exact_ttl.contains("r2"));

        // Past TTL (> 600s) -> returns empty set.
        let expired = snapshot_relay_batch_soft_hold_ids_from(
            &slot,
            RELAY_BATCH_SOFT_HOLD_TTL,
            t0 + RELAY_BATCH_SOFT_HOLD_TTL + Duration::from_secs(1),
        );
        assert!(expired.is_empty());

        // Blank/whitespace or wrong-fp removal is a no-op; removing "r1" retains "r2"; removing last clears to None.
        assert!(!remove_relay_from_batch_soft_hold_into(&mut slot, "   ", None));
        assert!(!remove_relay_from_batch_soft_hold_into(&mut slot, "r1", Some("fp-wrong")));
        assert_eq!(slot.as_ref().unwrap().moderate_non_collapsed_relays.len(), 2);
        assert!(remove_relay_from_batch_soft_hold_into(&mut slot, "r1", Some("fp1")));
        let after_evict = snapshot_relay_batch_soft_hold_ids_from(
            &slot,
            RELAY_BATCH_SOFT_HOLD_TTL,
            t0 + Duration::from_secs(10),
        );
        assert!(!after_evict.contains("r1") && after_evict.contains("r2"));
        assert!(remove_relay_from_batch_soft_hold_into(&mut slot, "r2", None));
        assert!(slot.is_none(), "evicting final relay must reset slot to None");

        // Explicit clear wipes populated slot.
        record_relay_batch_soft_hold_into(
            &mut slot,
            [("r3".to_string(), "fp3".to_string())].into_iter().collect(),
            2,
            t0,
        );
        assert!(slot.is_some());
        clear_relay_batch_soft_hold_into(&mut slot);
        assert!(slot.is_none());
    }

    #[test]
    fn manual_selection_epoch_blocks_stale_in_flight_health_recheck_requeue() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-epoch-recheck-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let state = AppState::new(paths, AppConfig::default(), storage, job_guard);

        // 1. Background batch queues health recheck at epoch 0; runner dequeues it WITH its epoch.
        state.request_preaccel_health_recheck();
        let dequeued_epoch = state
            .take_preaccel_health_recheck()
            .expect("dequeued recheck must carry its owning epoch");
        assert_eq!(dequeued_epoch, 0);

        // 2. While runner/guard is awaiting, user explicitly selects a relay -> bumps epoch to 1
        //    AND a brand-new batch queues a fresh epoch-1 recheck.
        let next_epoch = state.bump_preaccel_manual_selection_epoch();
        assert_eq!(next_epoch, dequeued_epoch + 1);
        state.request_preaccel_health_recheck();

        // 3. Stale epoch-0 guard aborts and attempts to re-queue with old dequeued_epoch 0:
        //    MUST be ignored and MUST NOT clobber or drop the fresh epoch-1 signal!
        state.requeue_preaccel_health_recheck_for_epoch_silent(dequeued_epoch);
        assert_eq!(
            state.take_preaccel_health_recheck(),
            Some(next_epoch),
            "fresh epoch-1 signal must survive a stale epoch-0 requeue attempt"
        );

        // 4. Subsequent stale epoch-0 requeue into an empty slot must also be rejected.
        state.requeue_preaccel_health_recheck_for_epoch_silent(dequeued_epoch);
        assert_eq!(
            state.take_preaccel_health_recheck(),
            None,
            "stale pre-selection recheck must not be re-injected after manual selection epoch bump"
        );

        // 5. Same-epoch requeue is preserved normally.
        state.requeue_preaccel_health_recheck_for_epoch_silent(next_epoch);
        assert_eq!(state.take_preaccel_health_recheck(), Some(next_epoch));
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn preaccel_exit_relay_inhibit_escalates_and_scopes_by_entry_and_dial_key() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-exit-inhibit-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let state = AppState::new(paths, AppConfig::default(), storage, job_guard);

        let t0 = Instant::now();
        let hk_entry = "hk-ip4.example.com:14000";
        let tw_entry = "tw-direct.example.com:22509";
        let sh_relay_v1 = "relay-sh@fp-v1";
        let sh_relay_v2 = "relay-sh@fp-v2";

        // 1. Escalates 20m -> 60m -> 180m within 3h window for the same (entry, dial_key).
        let (s1, d1) = state.record_preaccel_exit_relay_inhibit(hk_entry, sh_relay_v1, t0);
        assert_eq!((s1, d1), (1, PREACCEL_EXIT_RELAY_INHIBIT_STEP1));

        let hk_set: HashSet<String> = [hk_entry.to_string()].into_iter().collect();
        let tw_set: HashSet<String> = [tw_entry.to_string()].into_iter().collect();

        // Active for hk_entry, completely absent for tw_entry (different exit host!).
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&hk_set, t0 + Duration::from_secs(60))
            .contains(sh_relay_v1));
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&tw_set, t0 + Duration::from_secs(60))
            .is_empty());
        // Edited relay with new 7-column dial fingerprint is NOT inhibited.
        assert!(!state
            .snapshot_inhibited_relay_dial_keys_for_entries(&hk_set, t0 + Duration::from_secs(60))
            .contains(sh_relay_v2));

        // 2nd hit at +25m (after 20m expires, still inside 3h window) -> escalates to 60m.
        let t2 = t0 + Duration::from_secs(25 * 60);
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&hk_set, t2)
            .is_empty());
        let (s2, d2) = state.record_preaccel_exit_relay_inhibit(hk_entry, sh_relay_v1, t2);
        assert_eq!((s2, d2), (2, PREACCEL_EXIT_RELAY_INHIBIT_STEP2));

        // 3rd hit at +90m -> escalates to 180m cap.
        let t3 = t2 + Duration::from_secs(65 * 60);
        let (s3, d3) = state.record_preaccel_exit_relay_inhibit(hk_entry, sh_relay_v1, t3);
        assert_eq!((s3, d3), (3, PREACCEL_EXIT_RELAY_INHIBIT_STEP3));
        assert!(state.has_any_active_preaccel_exit_relay_inhibit(t3 + Duration::from_secs(60)));

        // Targeted per-relay clear removes only that relay's entries (preserving others).
        let _ = state.record_preaccel_exit_relay_inhibit(hk_entry, sh_relay_v1, t3);
        let _ = state.record_preaccel_exit_relay_inhibit(hk_entry, "relay-hz@fp-v1", t3);
        state.clear_preaccel_exit_relay_inhibit_for_relay_id("relay-sh");
        let remaining = state
            .snapshot_inhibited_relay_dial_keys_for_entries(&hk_set, t3 + Duration::from_secs(10));
        assert!(!remaining.contains(sh_relay_v1));
        assert!(remaining.contains("relay-hz@fp-v1"));

        // Explicit user/CLI clear-pin immediately clears all automatic exit-relay inhibitions.
        state.request_preaccel_guard_clear_pin();
        assert!(!state.has_any_active_preaccel_exit_relay_inhibit(t3 + Duration::from_secs(60)));
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&hk_set, t3 + Duration::from_secs(60))
            .is_empty());

        // IPv6 & trailing-dot canonicalization on `preaccel_exit_entry_host_key`.
        let mut ipv6_node = catcloud_core::models::ProxyNode::default();
        ipv6_node.server = "[2001:0DB8::1]".into();
        ipv6_node.port = 443;
        assert_eq!(
            preaccel_exit_entry_host_key(&ipv6_node).as_deref(),
            Some("[2001:db8::1]:443")
        );
        let mut fqdn_node = catcloud_core::models::ProxyNode::default();
        fqdn_node.server = "HK-IP4.Example.COM.".into();
        fqdn_node.port = 14000;
        assert_eq!(
            preaccel_exit_entry_host_key(&fqdn_node).as_deref(),
            Some("hk-ip4.example.com:14000")
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn preaccel_relay_global_inhibit_matches_any_or_empty_entries_escalates_and_clears_precisely() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-global-inhibit-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let state = AppState::new(paths, AppConfig::default(), storage, job_guard);

        let t0 = Instant::now();
        let hk_set: HashSet<String> = ["hk-ip4.example.com:14000".to_string()]
            .into_iter()
            .collect();
        let tw_set: HashSet<String> = ["tw-direct.example.com:22509".to_string()]
            .into_iter()
            .collect();
        let empty_set: HashSet<String> = HashSet::new();
        let sh_relay_v1 = "relay-sh@fp-v1";
        let sh_relay_v2 = "relay-sh@fp-v2";
        let hz_relay_v1 = "relay-hz@fp-v1";
        let gz_relay_v1 = "relay-gz@fp-v1";

        // 1. Global `"*"` inhibition applies to arbitrary exits AND empty `entry_keys`, while
        //    remaining bound to the exact 7-column dial fingerprint.
        let (s1, d1) = state.record_preaccel_exit_relay_inhibit(
            PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            sh_relay_v1,
            t0,
        );
        assert_eq!((s1, d1), (1, PREACCEL_EXIT_RELAY_INHIBIT_STEP1));
        let t_mid = t0 + Duration::from_secs(60);
        assert!(state.has_any_active_preaccel_exit_relay_inhibit(t_mid));
        assert!(!state.has_any_active_per_exit_preaccel_relay_inhibit(t_mid));
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&empty_set, t_mid)
            .contains(sh_relay_v1));
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&hk_set, t_mid)
            .contains(sh_relay_v1));
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&tw_set, t_mid)
            .contains(sh_relay_v1));
        assert!(!state
            .snapshot_inhibited_relay_dial_keys_for_entries(&empty_set, t_mid)
            .contains(sh_relay_v2));

        // 2. Escalates 20m -> 60m -> 180m within the 3h sliding window after earlier step expires.
        let t2 = t0 + Duration::from_secs(25 * 60);
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&empty_set, t2)
            .is_empty());
        let (s2, d2) = state.record_preaccel_exit_relay_inhibit(
            PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            sh_relay_v1,
            t2,
        );
        assert_eq!((s2, d2), (2, PREACCEL_EXIT_RELAY_INHIBIT_STEP2));
        let t3 = t2 + Duration::from_secs(65 * 60);
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&empty_set, t3)
            .is_empty());
        let (s3, d3) = state.record_preaccel_exit_relay_inhibit(
            PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            sh_relay_v1,
            t3,
        );
        assert_eq!((s3, d3), (3, PREACCEL_EXIT_RELAY_INHIBIT_STEP3));

        // 3. Coexistence with per-exit inhibition: empty set returns only `"*"`, hk returns both,
        //    tw returns only `"*"`.
        let _ = state.record_preaccel_exit_relay_inhibit(
            "hk-ip4.example.com:14000",
            gz_relay_v1,
            t3,
        );
        let t_check = t3 + Duration::from_secs(10);
        assert!(state.has_any_active_per_exit_preaccel_relay_inhibit(t_check));
        let snap_empty = state.snapshot_inhibited_relay_dial_keys_for_entries(&empty_set, t_check);
        assert!(snap_empty.contains(sh_relay_v1));
        assert!(!snap_empty.contains(gz_relay_v1));
        let snap_hk = state.snapshot_inhibited_relay_dial_keys_for_entries(&hk_set, t_check);
        assert!(snap_hk.contains(sh_relay_v1) && snap_hk.contains(gz_relay_v1));
        let snap_tw = state.snapshot_inhibited_relay_dial_keys_for_entries(&tw_set, t_check);
        assert!(snap_tw.contains(sh_relay_v1) && !snap_tw.contains(gz_relay_v1));

        // 4. `clear_preaccel_exit_relay_inhibit_for_relay_id` removes only the edited/deleted
        //    relay's `"*"` entry while preserving other relays' `"*"` entries.
        let _ = state.record_preaccel_exit_relay_inhibit(
            PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            hz_relay_v1,
            t3,
        );
        state.clear_preaccel_exit_relay_inhibit_for_relay_id("relay-sh");
        let after_relay_clear =
            state.snapshot_inhibited_relay_dial_keys_for_entries(&empty_set, t_check);
        assert!(!after_relay_clear.contains(sh_relay_v1));
        assert!(after_relay_clear.contains(hz_relay_v1));

        // 5. Explicit user/CLI `request_preaccel_guard_clear_pin` wipes all `"*"` & per-exit entries.
        state.request_preaccel_guard_clear_pin();
        assert!(!state.has_any_active_preaccel_exit_relay_inhibit(t_check));
        assert!(!state.has_any_active_per_exit_preaccel_relay_inhibit(t_check));
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&empty_set, t_check)
            .is_empty());
        assert!(state
            .snapshot_inhibited_relay_dial_keys_for_entries(&hk_set, t_check)
            .is_empty());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn preaccel_grace_reads_never_delete_other_sessions_and_dedup_before_eviction() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-grace-session-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let state = AppState::new(paths, AppConfig::default(), storage, job_guard);

        let id_s2 = state
            .record_preaccel_soft_failover_grace(
                2,
                "Relay-SH".to_string(),
                "Relay-HZ".to_string(),
            )
            .expect("session 2 soft grace");
        // Reading with an older session_id MUST NOT destroy session 2's live grace!
        assert!(state
            .snapshot_active_preaccel_smooth_return_graces(1, Instant::now())
            .is_empty());
        assert!(!state.is_relay_protected_by_smooth_return_grace(1, "Relay-SH", Instant::now()));
        let s2_live = state.snapshot_active_preaccel_smooth_return_graces(2, Instant::now());
        assert_eq!(s2_live.len(), 1);
        assert_eq!(s2_live[0].id, id_s2);
        assert!(s2_live[0].is_soft_degraded_failover);
        assert_eq!(s2_live[0].grace_duration, PREACCEL_SOFT_FAILOVER_GRACE_DURATION);

        // Session-scoped relay removal MUST NOT remove other sessions or unrelated relays.
        state.remove_preaccel_smooth_return_graces_for_relays_in_session(
            1,
            &["Relay-SH".to_string()],
        );
        assert!(state.is_relay_protected_by_smooth_return_grace(2, "Relay-SH", Instant::now()));

        // Fill up to capacity and repeat the same departed relay: must evict duplicate first,
        // preserving unrelated relays' active grace windows.
        for idx in 1..PREACCEL_SMOOTH_RETURN_GRACE_MAX_ENTRIES {
            let _ = state.record_preaccel_soft_failover_grace(
                2,
                format!("Relay-Other-{idx}"),
                "Relay-HZ".to_string(),
            );
        }
        let id_dup = state
            .record_preaccel_soft_failover_grace(
                2,
                "Relay-SH".to_string(),
                "Relay-TX".to_string(),
            )
            .expect("dedup slot");
        let after_dup = state.snapshot_active_preaccel_smooth_return_graces(2, Instant::now());
        assert_eq!(after_dup.len(), PREACCEL_SMOOTH_RETURN_GRACE_MAX_ENTRIES);
        assert!(after_dup.iter().any(|g| g.id == id_dup && g.new_relay_name == "Relay-TX"));
        assert!(
            after_dup.iter().any(|g| g.departed_relay_name == "Relay-Other-1"),
            "repeating an already-graced relay must replace its own slot instead of evicting unrelated relays"
        );

        // Reserved (unconfirmed) grace MUST survive `remove_confirmed_preaccel_graces_for_relays_in_session`
        // (Hold observing pre-switch active carrier) and block narrow stale-peer bypass!
        let t_before = Instant::now();
        let res_id = state
            .reserve_preaccel_soft_failover_grace(
                3,
                "Relay-PreSwitch".to_string(),
                "Relay-Backup".to_string(),
            )
            .expect("session 3 reserve");
        // Late write from older session 2 MUST NOT wipe session 3's reservation or enter the table,
        // EVEN AFTER session 3 clears its table (monotonic session watermark)!
        assert!(
            state
                .record_preaccel_soft_failover_grace(
                    2,
                    "Relay-Old".to_string(),
                    "Relay-HZ".to_string(),
                )
                .is_none(),
            "stale older session write must be rejected"
        );
        state.remove_confirmed_preaccel_graces_for_relays_in_session(
            3,
            &["Relay-PreSwitch".to_string()],
        );
        assert!(
            state.is_relay_protected_by_smooth_return_grace(3, "Relay-PreSwitch", Instant::now()),
            "Hold retiring confirmed graces MUST NOT delete an in-flight unconfirmed reservation"
        );
        assert!(state.has_concurrent_or_unconfirmed_grace_for_relay(
            3,
            "Relay-PreSwitch",
            t_before,
            Instant::now()
        ));
        assert!(state.confirm_preaccel_smooth_return_grace(res_id, Some("Relay-Confirmed")));
        // P1-2 regression: retiring confirmed graces with an earlier `observed_at` MUST NOT delete
        // a newly confirmed grace whose `started_at >= observed_at`!
        state.remove_confirmed_preaccel_graces_for_relays_in_session_before(
            3,
            &["Relay-PreSwitch".to_string()],
            t_before,
        );
        assert!(
            state.is_relay_protected_by_smooth_return_grace(3, "Relay-PreSwitch", Instant::now()),
            "Hold with stale pre-switch observation timestamp must NOT delete a newer confirmed grace"
        );
        state.remove_confirmed_preaccel_graces_for_relays_in_session_before(
            3,
            &["Relay-PreSwitch".to_string()],
            Instant::now() + Duration::from_secs(1),
        );
        assert!(
            !state.is_relay_protected_by_smooth_return_grace(3, "Relay-PreSwitch", Instant::now()),
            "fresh observation strictly after confirmed grace cleanly retires departed grace"
        );
        // Empty table STILL rejects older session 2 via monotonic watermark!
        assert!(
            state
                .record_preaccel_soft_failover_grace(
                    2,
                    "Relay-Old-Empty".to_string(),
                    "Relay-HZ".to_string(),
                )
                .is_none(),
            "monotonic session watermark must still reject older session even when table is empty"
        );

        // P2-G regression: reserving & confirming a 5m soft grace on top of an existing confirmed
        // 30m window MUST preserve the original 30m window AND MUST NOT silently extend its
        // absolute `expires_at` deadline!
        let long_id = state
            .record_preaccel_smooth_return_grace(
                4,
                "Relay-Long30m".to_string(),
                "Relay-P1".to_string(),
            )
            .expect("long 30m grace");
        let orig_long_expires = state
            .snapshot_active_preaccel_smooth_return_graces(4, Instant::now())
            .into_iter()
            .find(|g| g.id == long_id)
            .unwrap()
            .expires_at;
        for idx in 0..PREACCEL_SMOOTH_RETURN_GRACE_MAX_ENTRIES {
            let _ = state.record_preaccel_soft_failover_grace(
                4,
                format!("Relay-Unrelated-{idx}"),
                "Relay-P1".to_string(),
            );
        }
        let temp_res_id = state
            .reserve_preaccel_soft_failover_grace(
                4,
                "Relay-Long30m".to_string(),
                "Relay-P2".to_string(),
            )
            .expect("overlapping reserve");
        assert!(state.confirm_preaccel_smooth_return_grace(temp_res_id, Some("Relay-P2")));
        let s4_after_confirm = state.snapshot_active_preaccel_smooth_return_graces(4, Instant::now());
        let long_entry = s4_after_confirm.iter().find(|g| g.id == long_id).unwrap();
        assert_eq!(long_entry.expires_at, orig_long_expires);
        let short_entry = s4_after_confirm.iter().find(|g| g.id == temp_res_id).unwrap();
        assert!(short_entry.is_soft_degraded_failover);
        assert_eq!(short_entry.grace_duration, PREACCEL_SOFT_FAILOVER_GRACE_DURATION);
        state.remove_preaccel_smooth_return_grace(temp_res_id);
        let s4_after = state.snapshot_active_preaccel_smooth_return_graces(4, Instant::now());
        assert!(
            s4_after.iter().any(|g| g.id == long_id && !g.is_soft_degraded_failover),
            "revoking an overlapping reservation must NEVER destroy an earlier confirmed 30m window"
        );
        assert!(
            s4_after.iter().any(|g| g.departed_relay_name == "Relay-Unrelated-0"),
            "exceeding soft capacity must NEVER evict unrelated active grace windows"
        );

        // P2-I regression: single-member soft-hold eviction MUST advance `version` so a stale
        // batch rollback can NEVER resurrect an evicted collapsed member, and endpoint-scoped
        // eviction must spare a new endpoint reusing the same relay ID.
        let (prev_none, v1) = state.swap_provisional_relay_batch_soft_hold(HashMap::from([
            ("r1".to_string(), "fp-a".to_string()),
            ("r2".to_string(), "fp-b".to_string()),
        ]));
        assert!(prev_none.is_none() && v1 > 0);
        // Watchdog evicts collapsed r1 while r2 remains: version MUST advance!
        state.remove_relay_from_batch_soft_hold("r1");
        assert!(
            !state.restore_relay_batch_soft_hold_state_if_version(
                v1,
                Some(RelayBatchSoftHoldState {
                    version: 99,
                    recorded_at: Instant::now(),
                    moderate_non_collapsed_relays: HashMap::from([("r1".to_string(), "fp-a".to_string())]),
                }),
                RELAY_BATCH_SOFT_HOLD_TTL,
            ),
            "single-member eviction must advance version so stale rollback cannot resurrect evicted relay"
        );
        state.remove_relay_from_batch_soft_hold_if_endpoint_matches("r2", "fp-old");
        assert!(
            state
                .snapshot_relay_batch_soft_hold_ids(RELAY_BATCH_SOFT_HOLD_TTL)
                .contains("r2"),
            "mismatched old endpoint fingerprint must NOT evict fresh soft-hold member"
        );
        state.remove_relay_from_batch_soft_hold_if_endpoint_matches("r2", "fp-b");
        assert!(
            state
                .snapshot_relay_batch_soft_hold_ids(RELAY_BATCH_SOFT_HOLD_TTL)
                .is_empty()
        );

        // P2-H regression: monotonic tombstone generation catches `0 -> 1 -> 0` ABA and lightweight
        // same-endpoint resets before DB write via `try_commit_relay_streak_transaction`.
        let (s0, fp0, seq0, gen0) = state.peek_relay_low_down_streak_entry("r-aba");
        assert_eq!((s0, fp0.as_str(), seq0, gen0), (0, "", 0, 0));
        // Concurrent lightweight save resets streak even though streak was already 0 -> tombstone gen advances!
        state.reset_relay_low_down_streak("r-aba");
        let tx_conflict = state
            .try_commit_relay_streak_transaction(
                "r-aba",
                s0,
                &fp0,
                seq0,
                gen0,
                1,
                "fp-v1",
                10,
                || Ok::<bool, ()>(true),
            )
            .unwrap();
        assert_eq!(
            tx_conflict,
            RelayStreakTxOutcome::StreakConflict,
            "tombstone generation must reject stale batch before executing DB write"
        );
        let (s1, fp1, seq1, gen1) = state.peek_relay_low_down_streak_entry("r-aba");
        assert!(gen1 > gen0 && s1 == 0);
        let epoch_before = state.preaccel_health_publish_epoch();
        let tx_ok = state
            .try_commit_relay_streak_transaction(
                "r-aba",
                s1,
                &fp1,
                seq1,
                gen1,
                1,
                "fp-v1",
                10,
                || Ok::<bool, ()>(true),
            )
            .unwrap();
        assert_eq!(tx_ok, RelayStreakTxOutcome::Committed);
        assert!(state.preaccel_health_publish_epoch() > epoch_before);
        state.reset_relay_low_down_streak_if_endpoint_matches("r-aba", "fp-old");
        assert_eq!(
            state.peek_relay_low_down_streak("r-aba"),
            1,
            "mismatched old endpoint fingerprint must NOT clear fresh streak"
        );
        state.reset_relay_low_down_streak_if_endpoint_matches("r-aba", "fp-v1");
        assert_eq!(state.peek_relay_low_down_streak("r-aba"), 0);
        assert!(
            state.peek_relay_low_down_streak_entry("r-aba").3 > gen1,
            "reset must preserve monotonic tombstone generation"
        );

        // R6 regressions:
        // 1. `advance_preaccel_smooth_return_grace_session_floor` rejects late older-session writes
        //    even when the grace table is empty; `confirm_preaccel_smooth_return_grace` rejects
        //    already-expired reservations and stays idempotent on already-confirmed entries.
        state.clear_preaccel_smooth_return_grace();
        state.advance_preaccel_smooth_return_grace_session_floor(20);
        assert!(
            state
                .reserve_preaccel_soft_failover_grace(19, "Old-Relay".into(), "New-Relay".into())
                .is_none(),
            "superseded session write must fail immediately after empty-table session floor advance"
        );
        let live_gid = state
            .reserve_preaccel_soft_failover_grace(20, "Live-Relay".into(), "Target-Relay".into())
            .expect("current session reservation must succeed");
        assert!(state.confirm_preaccel_smooth_return_grace(live_gid, Some("Target-Relay")));
        let first_deadline = state
            .snapshot_active_preaccel_smooth_return_graces(20, Instant::now())
            .into_iter()
            .find(|g| g.id == live_gid)
            .expect("confirmed grace present")
            .expires_at;
        std::thread::sleep(Duration::from_millis(5));
        assert!(state.confirm_preaccel_smooth_return_grace(live_gid, Some("Target-Relay")));
        let second_deadline = state
            .snapshot_active_preaccel_smooth_return_graces(20, Instant::now())
            .into_iter()
            .find(|g| g.id == live_gid)
            .expect("confirmed grace still present")
            .expires_at;
        assert_eq!(
            first_deadline, second_deadline,
            "re-confirming an already-confirmed grace must stay idempotent without extending deadline"
        );
        let expired_gid = state
            .reserve_preaccel_soft_failover_grace(20, "Exp-Relay".into(), "Target-Relay".into())
            .expect("reserve exp grace");
        {
            let mut guard = state.preaccel_smooth_return_grace.lock().unwrap();
            let e = guard.iter_mut().find(|g| g.id == expired_gid).unwrap();
            e.expires_at = Instant::now() - Duration::from_secs(1);
        }
        assert!(
            !state.confirm_preaccel_smooth_return_grace(expired_gid, Some("Target-Relay")),
            "confirm_preaccel_smooth_return_grace MUST reject & prune an already-expired reservation"
        );

        // 2. Versioned soft-hold CAS (including empty-slot token!) & live fingerprint consumption:
        state.clear_relay_batch_soft_hold();
        let empty_tok = state.relay_batch_soft_hold_version();
        let mut r_live = catcloud_core::models::PreAccelRelay {
            id: "r-fp".into(),
            name: "FP-Relay".into(),
            server: "fp-test.example.invalid".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let fp_v1 = preaccel_relay_endpoint_fingerprint(&r_live);
        assert!(state.commit_relay_batch_soft_hold_if_version(
            empty_tok,
            HashMap::from([("r-fp".to_string(), fp_v1.clone())]),
        ));
        // Concurrent update invalidates old empty token so stale clear/commit cannot clobber it!
        assert!(!state.clear_relay_batch_soft_hold_if_version(empty_tok));
        assert!(
            state
                .snapshot_relay_batch_soft_hold_ids_for_relays(&[r_live.clone()], RELAY_BATCH_SOFT_HOLD_TTL)
                .contains("r-fp")
        );
        // Editing the relay endpoint changes its live fingerprint -> old soft-hold no longer matches!
        r_live.port = 8443;
        assert!(
            !state
                .snapshot_relay_batch_soft_hold_ids_for_relays(&[r_live], RELAY_BATCH_SOFT_HOLD_TTL)
                .contains("r-fp"),
            "edited relay endpoint MUST NOT inherit soft-hold protection from previous fingerprint"
        );

        // 3. Per-relay monotonic metric row versions `(throughput_ver, rtt_ver)` + shared ChainRuntime epoch:
        let rv0 = state.snapshot_relay_health_row_version("r-ver");
        let ep0 = state.preaccel_health_publish_epoch();
        state.bump_relay_health_row_version("r-ver", false, true);
        let rv1 = state.snapshot_relay_health_row_version("r-ver");
        assert_eq!(rv1.0, rv0.0);
        assert!(rv1.1 > rv0.1);
        assert!(state.preaccel_health_publish_epoch() > ep0);
        let ep1 = state.preaccel_health_publish_epoch();
        state.chain_runtime.update_relay_selection(
            Some("Relay-X".into()),
            false,
            true,
            &["Relay-Dead".into()],
            Duration::from_secs(180),
        );
        assert!(
            state.preaccel_health_publish_epoch() > ep1,
            "ChainRuntime::update_relay_selection must atomically advance AppState health epoch"
        );

        // R7 regressions (P2-I & P2-2):
        // 4. Pre-probe provisional soft-hold CAS rejects stale provisional publication after a
        //    concurrent clear/eviction, and evicting an out-of-batch relay still advances version!
        state.clear_relay_batch_soft_hold();
        let pre_probe_ver = state.relay_batch_soft_hold_version();
        state.clear_relay_batch_soft_hold();
        assert!(
            state
                .swap_provisional_relay_batch_soft_hold_if_version(
                    pre_probe_ver,
                    HashMap::from([("r-stale".to_string(), "fp-stale".to_string())]),
                )
                .is_none(),
            "stale pre-probe version MUST NOT transiently publish provisional soft-hold"
        );
        let live_ver = state.relay_batch_soft_hold_version();
        let (_, prov_ver) = state
            .swap_provisional_relay_batch_soft_hold_if_version(
                live_ver,
                HashMap::from([("r-in-batch".to_string(), "fp-in".to_string())]),
            )
            .expect("current version provisional swap succeeds");
        state.remove_relay_from_batch_soft_hold("r-out-of-batch");
        assert!(
            !state.restore_relay_batch_soft_hold_state_if_version(
                prov_ver,
                None,
                RELAY_BATCH_SOFT_HOLD_TTL,
            ),
            "evicting an out-of-batch relay while a hold is active must bump version so stale rollback cannot resurrect it"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn resolve_verified_primary_group_and_preaccel_inhibit_entry_isolation() {
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };
        use catcloud_core::models::{ChainDialerTarget, ProxyNode, RouteTargetMode};

        let mk_node = |id: &str, server: &str, port: u16| ProxyNode {
            id: id.into(),
            sub_id: "sub-1".into(),
            name: id.into(),
            server: server.into(),
            port,
            enabled: true,
            ..Default::default()
        };
        let n_front = mk_node("n-front", "hk.example.invalid", 443);
        let mut n_tw = mk_node("n-tw", "tw.example.invalid", 8443);
        n_tw.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "grp-front".into(),
        });
        let n_bo = mk_node("n-bo", "bo.example.invalid", 443);
        let n_ai1 = mk_node("n-ai1", "ai1.example.invalid", 443);
        let n_ai2 = mk_node("n-ai2", "ai2.example.invalid", 443);
        let nodes = vec![n_front, n_tw, n_bo, n_ai1, n_ai2];

        let grp_front = MultiGroup {
            id: "grp-front".into(),
            name: "Front-Only".into(),
            member_node_ids: vec!["n-front".into()],
            active_node_id: Some("n-front".into()),
            independent_routing: false,
            ..Default::default()
        };
        let grp_bolivia = MultiGroup {
            id: "grp-bolivia".into(),
            name: "Bolivia-Listener".into(),
            member_node_ids: vec!["n-bo".into()],
            active_node_id: Some("n-bo".into()),
            independent_routing: true,
            match_rules: Vec::new(),
            ..Default::default()
        };
        let grp_tw = MultiGroup {
            id: "grp-tw".into(),
            name: "TW-Main".into(),
            member_node_ids: vec!["n-tw".into()],
            active_node_id: Some("n-tw".into()),
            independent_routing: false,
            ..Default::default()
        };
        let grp_ai_ruled = MultiGroup {
            id: "grp-ai".into(),
            name: "AI-Ruled".into(),
            member_node_ids: vec!["n-ai1".into()],
            active_node_id: Some("n-ai1".into()),
            independent_routing: true,
            match_rules: vec!["DOMAIN-SUFFIX,anthropic.com".into()],
            ..Default::default()
        };
        let grp_multi_indep = MultiGroup {
            id: "grp-multi".into(),
            name: "Multi-Indep".into(),
            member_node_ids: vec!["n-ai1".into(), "n-ai2".into()],
            active_node_id: Some("n-ai2".into()),
            independent_routing: true,
            match_rules: Vec::new(),
            ..Default::default()
        };
        let groups = vec![
            grp_front.clone(),
            grp_bolivia.clone(),
            grp_tw.clone(),
            grp_ai_ruled.clone(),
            grp_multi_indep.clone(),
        ];

        let mut topo = CompiledRoutingTopology::default();
        topo.chain_only_group_ids.insert("grp-front".into());
        for g in &groups {
            topo.group_names.insert(g.id.clone(), g.name.clone());
            topo.select_group_ids.insert(g.id.clone());
            topo.group_members
                .insert(g.id.clone(), g.member_node_ids.clone());
        }
        for n in &nodes {
            topo.node_names.insert(n.id.clone(), n.name.clone());
        }
        topo.bindings.insert(
            "n-tw".into(),
            CompiledDialerBinding::ChainGroup {
                group_id: "grp-front".into(),
                group_name: "Front-Only".into(),
                is_select_group: true,
            },
        );
        topo.bindings
            .insert("n-front".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings
            .insert("n-bo".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings
            .insert("n-ai1".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings
            .insert("n-ai2".into(), CompiledDialerBinding::GlobalPreAccel);

        // 1. Stale/deleted, None, or chain-only active_group_id MUST NOT fabricate a primary group
        //    from DB order (even with chain-only or auxiliary independent groups listed first).
        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.active_group_id = Some("grp-deleted".into());
        assert_eq!(
            resolve_verified_primary_group_id(&cfg, &groups, &nodes, Some(&topo)),
            None
        );
        cfg.active_group_id = None;
        assert_eq!(
            resolve_verified_primary_group_id(&cfg, &groups, &nodes, Some(&topo)),
            None
        );
        cfg.active_group_id = Some("grp-front".into());
        assert_eq!(
            resolve_verified_primary_group_id(&cfg, &groups, &nodes, Some(&topo)),
            None
        );

        // 2. Explicitly pinning an `independent_routing == true` group as primary MUST be honored.
        cfg.active_group_id = Some("grp-bolivia".into());
        assert_eq!(
            resolve_verified_primary_group_id(&cfg, &groups, &nodes, Some(&topo)).as_deref(),
            Some("grp-bolivia")
        );

        // 3. Normal primary (`grp-tw`): `resolve_active_preaccel_entry_host_keys` includes primary
        //    entry (`hk.example.invalid:443`), rule-bearing independent group (`ai1`), and
        //    multi-member independent group (`ai2`), while EXCLUDING single-node rule-less
        //    `grp-bolivia` (`bo.example.invalid:443`) so it never locks global relay return!
        cfg.active_group_id = Some("grp-tw".into());
        let keys = resolve_active_preaccel_entry_host_keys(&cfg, &nodes, &groups, &topo);
        assert!(keys.contains("hk.example.invalid:443"));
        assert!(keys.contains("ai1.example.invalid:443"));
        assert!(keys.contains("ai2.example.invalid:443"));
        assert!(
            !keys.contains("bo.example.invalid:443"),
            "single-node rule-less independent group must NOT lock global return inhibition: {keys:?}"
        );
    }

    #[test]
    fn relay_moderate_dip_streak_expires_after_20m_ttl_and_isolates_directions() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-streak-ttl-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard = Arc::new(JobGuard::new().expect("job guard"));
        let state = AppState::new(paths, AppConfig::default(), storage, job_guard);

        let t0 = Instant::now();
        let (s0, fp0, seq0, gen0, dir0) = state.peek_relay_low_down_streak_entry_at("r1", t0);
        assert_eq!((s0, fp0.as_str(), seq0, gen0, dir0), (0, "", 0, 0, RelayModerateDipStreakDirection::Any));

        // Round 1: UpOnly moderate dip at t0.
        let r1 = state
            .try_commit_relay_streak_transaction_with_dir(
                "r1",
                s0,
                &fp0,
                seq0,
                gen0,
                dir0,
                1,
                "fp-1",
                1,
                RelayModerateDipStreakDirection::UpOnly,
                t0,
                || Ok::<bool, ()>(true),
            )
            .unwrap();
        assert_eq!(r1, RelayStreakTxOutcome::Committed);

        // Within 20 min (e.g. +10m): still active with direction = UpOnly.
        let t_10m = t0 + Duration::from_secs(10 * 60);
        let (s1, fp1, seq1, gen1, dir1) = state.peek_relay_low_down_streak_entry_at("r1", t_10m);
        assert_eq!((s1, fp1.as_str(), seq1, dir1), (1, "fp-1", 1, RelayModerateDipStreakDirection::UpOnly));
        assert!(gen1 > gen0);

        // Past 20 min TTL (+30m): automatically expires to streak = 0 while retaining tombstone gen1!
        let t_30m = t0 + Duration::from_secs(30 * 60);
        let (s_exp, fp_exp, seq_exp, gen_exp, dir_exp) =
            state.peek_relay_low_down_streak_entry_at("r1", t_30m);
        assert_eq!(
            (s_exp, fp_exp.as_str(), seq_exp, gen_exp, dir_exp),
            (0, "", 0, gen1, RelayModerateDipStreakDirection::Any)
        );

        // Fresh commit at +30m using expired view succeeds and writes streak = 1 (not 2!).
        let r2 = state
            .try_commit_relay_streak_transaction_with_dir(
                "r1",
                s_exp,
                &fp_exp,
                seq_exp,
                gen_exp,
                dir_exp,
                1,
                "fp-1",
                2,
                RelayModerateDipStreakDirection::DownOnly,
                t_30m,
                || Ok::<bool, ()>(true),
            )
            .unwrap();
        assert_eq!(r2, RelayStreakTxOutcome::Committed);
        let (s2, _, _, _, dir2) = state.peek_relay_low_down_streak_entry_at("r1", t_30m);
        assert_eq!((s2, dir2), (1, RelayModerateDipStreakDirection::DownOnly));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn bug07a_observe_mihomo_log_for_storm_single_mode_isolates_independent_group_logs() {
        use catcloud_core::core_adapter::SINGLE_NODE_GROUP_NAME;
        use catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology;
        use catcloud_core::models::{MultiGroupState, ProxyNode, RouteTargetMode};

        let mk_node = |id: &str, name: &str| ProxyNode {
            id: id.into(),
            sub_id: "sub-1".into(),
            name: name.into(),
            server: format!("{id}.example.invalid"),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_single = mk_node("n-single", "台湾主单节点");
        let n_bo = mk_node("n-bo", "玻利维亚直连节点");
        let n_front = mk_node("n-front", "香港前置");
        let n_main = mk_node("n-main", "日本主力节点");
        let nodes = vec![n_single.clone(), n_bo.clone(), n_front.clone(), n_main.clone()];

        let grp_front = MultiGroup {
            id: "grp-front".into(),
            name: "前置组".into(),
            member_node_ids: vec!["n-front".into()],
            active_node_id: Some("n-front".into()),
            ..Default::default()
        };
        let grp_bolivia_open = MultiGroup {
            id: "grp-bolivia-open".into(),
            name: "玻利维亚熔断组".into(),
            independent_routing: true,
            state: MultiGroupState::CircuitOpen,
            member_node_ids: vec!["n-bo".into()],
            active_node_id: None,
            ..Default::default()
        };
        let grp_bolivia_empty = MultiGroup {
            id: "grp-bolivia-empty".into(),
            name: "玻利维亚空组".into(),
            independent_routing: true,
            member_node_ids: Vec::new(),
            active_node_id: None,
            ..Default::default()
        };
        let grp_bolivia_renamed = MultiGroup {
            id: "grp-bolivia-renamed".into(),
            name: " 玻利维亚独立组 ".into(),
            independent_routing: true,
            member_node_ids: vec!["n-bo".into()],
            active_node_id: Some("n-bo".into()),
            ..Default::default()
        };
        let grp_main = MultiGroup {
            id: "grp-main".into(),
            name: "主力组".into(),
            member_node_ids: vec!["n-main".into()],
            active_node_id: Some("n-main".into()),
            ..Default::default()
        };
        let groups = vec![
            grp_front,
            grp_bolivia_open,
            grp_bolivia_empty,
            grp_bolivia_renamed,
            grp_main,
        ];

        let mut topo = CompiledRoutingTopology::default();
        topo.chain_only_group_ids.insert("grp-front".into());
        topo.group_names
            .insert("grp-bolivia-open".into(), "玻利维亚熔断组".into());
        topo.group_names
            .insert("grp-bolivia-empty".into(), "玻利维亚空组".into());
        topo.group_names
            .insert("grp-bolivia-renamed".into(), "玻利维亚独立组 (2)".into());
        topo.group_names.insert("grp-main".into(), "主力组".into());

        // 1. Single mode: independent groups (CircuitOpen, empty, compiled-renamed) and unknown
        //    override groups MUST NEVER bleed / fall back to `active_single_node_id`.
        let mut single_cfg = AppConfig::default();
        single_cfg.route_mode = RouteTargetMode::Single;
        single_cfg.active_single_node_id = Some("n-single".into());

        assert!(
            AppState::resolve_storm_log_active_node(
                "玻利维亚熔断组",
                &single_cfg,
                &nodes,
                &groups,
                &topo,
            )
            .is_none(),
            "CircuitOpen independent group must return None and never fall back to primary single node"
        );
        assert!(
            AppState::resolve_storm_log_active_node(
                "玻利维亚空组",
                &single_cfg,
                &nodes,
                &groups,
                &topo,
            )
            .is_none(),
            "empty independent group must return None and never fall back to primary single node"
        );
        assert!(
            AppState::resolve_storm_log_active_node(
                "CustomOverrideProxyGroup",
                &single_cfg,
                &nodes,
                &groups,
                &topo,
            )
            .is_none(),
            "unknown override group in Single mode must never fall back to primary single node"
        );
        assert_eq!(
            AppState::resolve_storm_log_active_node(
                "玻利维亚独立组 (2)",
                &single_cfg,
                &nodes,
                &groups,
                &topo,
            )
            .map(|n| n.id.as_str()),
            Some("n-bo"),
            "compiled topology group name must resolve strictly to that group's own active node"
        );

        // 2. Single mode: ONLY `SINGLE_NODE_GROUP_NAME` and primary aliases map to `active_single_node_id`.
        for allowed in [SINGLE_NODE_GROUP_NAME, "🚀 节点选择", "PROXY", "GLOBAL"] {
            assert_eq!(
                AppState::resolve_storm_log_active_node(
                    allowed,
                    &single_cfg,
                    &nodes,
                    &groups,
                    &topo,
                )
                .map(|n| n.id.as_str()),
                Some("n-single"),
                "expected Single-mode primary alias `{allowed}` to resolve to n-single"
            );
        }

        // 3. Group mode: `is_primary_alias` resolves strictly via verified primary group identity
        //    and NEVER falls back to arbitrary DB order when `active_group_id` is dangling or unset.
        let mut group_cfg = AppConfig::default();
        group_cfg.route_mode = RouteTargetMode::Group;
        group_cfg.active_group_id = Some("grp-deleted".into());
        let non_circuit_groups: Vec<MultiGroup> = groups
            .iter()
            .filter(|g| g.id == "grp-front" || g.id == "grp-main")
            .cloned()
            .collect();
        assert!(
            AppState::resolve_storm_log_active_node(
                "PROXY",
                &group_cfg,
                &nodes,
                &non_circuit_groups,
                &topo,
            )
            .is_none(),
            "dangling active_group_id under primary alias MUST return None rather than grabbing first DB row"
        );
        group_cfg.active_group_id = Some("grp-main".into());
        assert_eq!(
            AppState::resolve_storm_log_active_node(
                "PROXY",
                &group_cfg,
                &nodes,
                &non_circuit_groups,
                &topo,
            )
            .map(|n| n.id.as_str()),
            Some("n-main"),
            "verified explicit active_group_id under primary alias must resolve to primary group active node"
        );

        // 4. End-to-end `AppState::observe_mihomo_log_for_storm` check in Single mode:
        //    repeated warnings on an independent or unknown override group MUST NOT wake global
        //    preaccel suspect-E2E checks.
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-bug07a-storm-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = Storage::open_in_memory().expect("open mem db");
        storage
            .upsert_subscription(&catcloud_core::models::SubscriptionRecord {
                id: "sub-1".into(),
                name: "Sub-1".into(),
                ..Default::default()
            })
            .expect("insert sub");
        storage.upsert_node(&n_single).expect("insert single node");
        storage.upsert_node(&n_bo).expect("insert bo node");
        storage
            .upsert_multi_group(&groups[1])
            .expect("insert circuit-open independent group");
        let mut live_cfg = AppConfig::default();
        live_cfg.route_mode = RouteTargetMode::Single;
        live_cfg.active_single_node_id = Some("n-single".into());
        live_cfg.preaccel.enabled = true;
        live_cfg.preaccel.auto_failover = true;
        let job_guard = Arc::new(JobGuard::new().expect("job guard"));
        let state = AppState::new(paths, live_cfg, storage, job_guard);
        for port in 50001..=50004 {
            state.observe_mihomo_log_for_storm(
                "warning",
                &format!(
                    "[TCP] dial 玻利维亚熔断组 (match RuleSet/test) 127.0.0.1:{port} --> example.com:443 error: dial tcp: i/o timeout"
                ),
            );
            state.observe_mihomo_log_for_storm(
                "warning",
                &format!(
                    "[TCP] dial CustomOverrideGroup (match RuleSet/test) 127.0.0.1:{port} --> example.com:443 error: dial tcp: i/o timeout"
                ),
            );
        }
        assert!(
            !state.has_pending_preaccel_suspect_e2e(),
            "independent/override group errors in Single mode must never trigger global preaccel suspect-E2E"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn p1_12_early_suspect_filters_single_node_independent_prefers_compiled_name_and_protects_primary_slot()
    {
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };
        use catcloud_core::models::{MultiGroupMode, ProxyNode, RouteTargetMode};

        let mk_node = |id: &str, name: &str, ip: &str| ProxyNode {
            id: id.into(),
            sub_id: "sub-1".into(),
            name: name.into(),
            server: ip.into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_main_1 = mk_node("n-main-1", "TW-1", "198.51.100.1");
        let n_main_2 = mk_node("n-main-2", "TW-2", "198.51.100.2");
        let n_indep_single = mk_node("n-indep-single", "BO-1", "198.51.100.3");
        let n_indep_failover_1 = mk_node("n-indep-f1", "JP-1", "198.51.100.4");
        let n_indep_failover_2 = mk_node("n-indep-f2", "JP-2", "198.51.100.5");
        let nodes = vec![
            n_main_1.clone(),
            n_main_2.clone(),
            n_indep_single.clone(),
            n_indep_failover_1.clone(),
            n_indep_failover_2.clone(),
        ];

        // Two groups with colliding raw name "同名组":
        // - first row `grp-raw-first` has compiled name "同名组 (2)";
        // - second row `grp-compiled-exact` has compiled name "同名组".
        // Full-table compiled-name precedence MUST match `grp-compiled-exact`, NEVER `grp-raw-first`!
        let grp_raw_first = MultiGroup {
            id: "grp-raw-first".into(),
            name: "同名组".into(),
            mode: MultiGroupMode::StickyBest,
            independent_routing: true,
            member_node_ids: vec!["n-indep-single".into()],
            active_node_id: Some("n-indep-single".into()),
            ..Default::default()
        };
        let grp_compiled_exact = MultiGroup {
            id: "grp-compiled-exact".into(),
            name: "同名组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-main-1".into(), "n-main-2".into()],
            active_node_id: Some("n-main-1".into()),
            ..Default::default()
        };
        let grp_indep_failover = MultiGroup {
            id: "grp-indep-failover".into(),
            name: "独立双节点组".into(),
            mode: MultiGroupMode::StickyBest,
            independent_routing: true,
            member_node_ids: vec!["n-indep-f1".into(), "n-indep-f2".into()],
            active_node_id: Some("n-indep-f1".into()),
            ..Default::default()
        };
        let groups = vec![
            grp_raw_first.clone(),
            grp_compiled_exact.clone(),
            grp_indep_failover.clone(),
        ];

        let mut topo = CompiledRoutingTopology::default();
        topo.group_names
            .insert("grp-raw-first".into(), "同名组 (2)".into());
        topo.group_names
            .insert("grp-compiled-exact".into(), "同名组".into());
        topo.group_names
            .insert("grp-indep-failover".into(), "独立双节点组".into());
        topo.select_group_ids.insert("grp-raw-first".into());
        topo.select_group_ids.insert("grp-compiled-exact".into());
        topo.select_group_ids.insert("grp-indep-failover".into());
        topo.group_members
            .insert("grp-raw-first".into(), vec!["n-indep-single".into()]);
        topo.group_members.insert(
            "grp-compiled-exact".into(),
            vec!["n-main-1".into(), "n-main-2".into()],
        );
        topo.group_members.insert(
            "grp-indep-failover".into(),
            vec!["n-indep-f1".into(), "n-indep-f2".into()],
        );
        for nid in [
            "n-main-1",
            "n-main-2",
            "n-indep-single",
            "n-indep-f1",
            "n-indep-f2",
        ] {
            topo.bindings
                .insert(nid.into(), CompiledDialerBinding::GlobalPreAccel);
        }

        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.active_group_id = Some("grp-compiled-exact".into());
        cfg.preaccel.enabled = true;
        cfg.preaccel.auto_failover = true;

        // 1. Full-table compiled-name precedence beats an earlier row's raw name.
        let resolved_exact =
            AppState::resolve_storm_log_target("同名组", &cfg, &nodes, &groups, &topo)
                .expect("compiled exact match");
        assert_eq!(resolved_exact.0.id, "n-main-1");
        assert_eq!(resolved_exact.1.as_deref(), Some("grp-compiled-exact"));
        assert!(resolved_exact.2, "expected primary flag true");
        assert!(resolved_exact.3, "primary group must be eligible");

        // 2. Single-node non-failover independent group (`同名组 (2)`) MUST be marked ineligible!
        let resolved_single_indep =
            AppState::resolve_storm_log_target("同名组 (2)", &cfg, &nodes, &groups, &topo)
                .expect("compiled single indep match");
        assert_eq!(resolved_single_indep.0.id, "n-indep-single");
        assert!(!resolved_single_indep.2);
        assert!(
            !resolved_single_indep.3,
            "single-node non-failover independent group must NOT be eligible for global preaccel fast-check"
        );

        // 3. Duplicate raw names with NO compiled exact match MUST return None (no ambiguous guess).
        let empty_topo = CompiledRoutingTopology::default();
        assert!(
            AppState::resolve_storm_log_named_group("同名组", &groups, &empty_topo).is_none(),
            "ambiguous duplicate raw group names without compiled exact match must return None"
        );

        // 4. End-to-end `observe_mihomo_log_for_storm` + pending slot protection:
        //    - Single-node independent group early-suspect logs MUST NOT enqueue suspect-E2E;
        //    - An eligible non-primary independent group MUST NOT overwrite a pending primary hint.
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-p112-slot-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = Storage::open_in_memory().expect("open mem db");
        storage
            .upsert_subscription(&catcloud_core::models::SubscriptionRecord {
                id: "sub-1".into(),
                name: "Sub-1".into(),
                ..Default::default()
            })
            .unwrap();
        for n in &nodes {
            storage.upsert_node(n).unwrap();
        }
        for g in &groups {
            storage.upsert_multi_group(g).unwrap();
        }
        let state = AppState::new(paths, cfg, storage, Arc::new(JobGuard::new().unwrap()));
        state.publish_test_topology(topo);
        let ver = state.routing_snapshot().0;

        // Feed early-suspect logs on single-node independent group `同名组 (2)` (2 distinct ports).
        for port in 40001..=40002 {
            state.observe_mihomo_log_for_storm(
                "warning",
                &format!(
                    "[TCP] dial 同名组 (2) (match RuleSet/test) 127.0.0.1:{port} --> example.invalid:443 error: dial tcp: i/o timeout"
                ),
            );
        }
        assert!(
            !state.has_pending_preaccel_suspect_e2e(),
            "single-node independent group early-suspect logs must NOT enqueue suspect-E2E"
        );

        // Enqueue a primary-route hint, then attempt to enqueue a non-primary independent hint:
        // primary hint MUST remain intact.
        state.request_preaccel_suspect_e2e_check_with_context(
            Some("同名组".into()),
            Some("grp-compiled-exact".into()),
            Some("198.51.100.1:443".into()),
            true,
            ver,
        );
        state.request_preaccel_suspect_e2e_check_with_context(
            Some("独立双节点组".into()),
            Some("grp-indep-failover".into()),
            Some("198.51.100.4:443".into()),
            false,
            ver,
        );
        let taken = state
            .take_preaccel_suspect_e2e_entry()
            .expect("primary hint must be preserved");
        assert!(taken.is_primary);
        assert_eq!(taken.group_id.as_deref(), Some("grp-compiled-exact"));
        assert_eq!(taken.route_hint.as_deref(), Some("同名组"));
        assert_eq!(taken.entry_host_key.as_deref(), Some("198.51.100.1:443"));

        // Conversely, a primary hint MAY supersede a pending non-primary independent hint.
        state.request_preaccel_suspect_e2e_check_with_context(
            Some("独立双节点组".into()),
            Some("grp-indep-failover".into()),
            Some("198.51.100.4:443".into()),
            false,
            ver,
        );
        state.request_preaccel_suspect_e2e_check_with_context(
            Some("同名组".into()),
            Some("grp-compiled-exact".into()),
            Some("198.51.100.1:443".into()),
            true,
            ver,
        );
        let taken2 = state
            .take_preaccel_suspect_e2e_entry()
            .expect("primary hint supersedes non-primary");
        assert!(taken2.is_primary);
        assert_eq!(taken2.group_id.as_deref(), Some("grp-compiled-exact"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn p1_04_partitioned_entry_keys_and_inhibit_buckets_separate_primary_independent_and_global() {
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };
        use catcloud_core::models::{ProxyNode, RouteTargetMode};

        let mk_node = |id: &str, ip: &str| ProxyNode {
            id: id.into(),
            sub_id: "sub-1".into(),
            name: id.into(),
            server: ip.into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_p = mk_node("n-p", "198.51.100.10");
        let n_i = mk_node("n-i", "198.51.100.20");
        let nodes = vec![n_p, n_i];
        let g_p = MultiGroup {
            id: "grp-p".into(),
            name: "Primary".into(),
            member_node_ids: vec!["n-p".into()],
            active_node_id: Some("n-p".into()),
            ..Default::default()
        };
        let g_i = MultiGroup {
            id: "grp-i".into(),
            name: "IndepRule".into(),
            independent_routing: true,
            match_rules: vec!["DOMAIN-SUFFIX,indep.example.invalid".into()],
            member_node_ids: vec!["n-i".into()],
            active_node_id: Some("n-i".into()),
            ..Default::default()
        };
        let groups = vec![g_p, g_i];

        let mut topo = CompiledRoutingTopology::default();
        topo.group_names.insert("grp-p".into(), "Primary".into());
        topo.group_names.insert("grp-i".into(), "IndepRule".into());
        topo.select_group_ids.insert("grp-p".into());
        topo.select_group_ids.insert("grp-i".into());
        topo.group_members.insert("grp-p".into(), vec!["n-p".into()]);
        topo.group_members.insert("grp-i".into(), vec!["n-i".into()]);
        topo.bindings
            .insert("n-p".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings
            .insert("n-i".into(), CompiledDialerBinding::GlobalPreAccel);

        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.active_group_id = Some("grp-p".into());

        let part = resolve_partitioned_preaccel_entry_host_keys(&cfg, &nodes, &groups, &topo);
        assert!(part.primary_entry_keys.contains("198.51.100.10:443"));
        assert!(!part.primary_entry_keys.contains("198.51.100.20:443"));
        assert!(part.independent_entry_keys.contains("198.51.100.20:443"));

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-p104-state-part-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).unwrap();
        let storage = Storage::open_in_memory().unwrap();
        let state = AppState::new(paths, cfg, storage, Arc::new(JobGuard::new().unwrap()));
        let t0 = Instant::now();
        let _ = state.record_preaccel_exit_relay_inhibit("198.51.100.20:443", "r-indep@fp", t0);
        let _ = state.record_preaccel_exit_relay_inhibit("198.51.100.10:443", "r-primary@fp", t0);
        let _ = state.record_preaccel_exit_relay_inhibit(
            PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            "r-wide@fp",
            t0,
        );

        let snap =
            state.snapshot_partitioned_inhibited_relay_dial_keys(&part, t0 + Duration::from_secs(5));
        assert!(snap.relay_wide.contains("r-wide@fp"));
        assert!(snap.primary_per_exit.contains("r-primary@fp"));
        assert!(snap.independent_only_per_exit.contains("r-indep@fp"));
        let eff = snap.effective_for_primary_return();
        assert!(eff.contains("r-wide@fp"));
        assert!(eff.contains("r-primary@fp"));
        assert!(!eff.contains("r-indep@fp"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}

