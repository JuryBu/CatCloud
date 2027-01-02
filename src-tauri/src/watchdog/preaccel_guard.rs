//! Runtime domestic pre-acceleration relay health guard integrated into the strategy watchdog.
//!
//! Performs low-overhead domestic 204 health checks against Mihomo's `⚡ 国内预加速入口`
//! (`PREACCEL_SELECT_GROUP`) and enabled domestic relays (at most once every 45s or immediately
//! during confirmed session storms), automatically:
//! - failing over via Controller `PUT /proxies/⚡ 国内预加速入口` when the active relay times out,
//!   suffers sustained high latency (`>= 120ms` for 2 consecutive rounds vs a `< 60ms` healthy
//!   backup), or is flagged throughput-degraded while a healthy `< 60ms` backup exists;
//! - temporarily degrading to `DIRECT` when every enabled relay is unreachable, and smoothly
//!   restoring `🔄 预加速自动双活` (`PREACCEL_FALLBACK_GROUP`) once relays recover;
//! - enforcing a strict `>= 120s` anti-ping-pong cooldown between automatic switches.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::CatError;
use catcloud_core::core_adapter::ActiveConnection;
use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;
use catcloud_core::models::{AppConfig, PreAccelRelay};
use catcloud_core::preaccel::expected_probe_status_for_url;
use catcloud_core::preaccel::generator::{
    DEFAULT_DOMESTIC_204_FALLBACK, DEFAULT_DOMESTIC_204_PRIMARY, PREACCEL_AFFINITY_GROUP_PREFIX,
    PREACCEL_DEGRADED_DIRECT_TOKEN, PREACCEL_FALLBACK_GROUP, PREACCEL_LB_GROUP,
    PREACCEL_SELECT_GROUP, cmp_healthy_relays, format_preaccel_drain_target_label,
    is_affinity_group_degraded_direct_chain, is_preaccel_degraded_direct_chain,
    is_preaccel_dialer_target, is_preaccel_lb_group_name, is_relay_throughput_collapsed,
    is_relay_throughput_degraded, preaccel_lb_avoid_group_name, validate_domestic_probe_url,
};
use catcloud_core::preaccel::schema::normalize_relay_host_key;
use catcloud_core::storage::RELAY_FAILED_SPEED_SENTINEL_MBPS;

use crate::commands::{self, AppState};

use super::storm::{RelayDialAlert, normalize_relay_endpoint};

mod cross_cloud;
mod old_sessions;
mod reference;

/// Routine check cadence for domestic pre-acceleration relays (zero excess overhead).
pub(crate) const PREACCEL_GUARD_CHECK_INTERVAL: Duration = Duration::from_secs(45);

/// Minimum spacing between storm-triggered checks to prevent probe flooding during error bursts.
pub(crate) const PREACCEL_GUARD_STORM_MIN_INTERVAL: Duration = Duration::from_secs(10);

/// Anti-ping-pong cooldown enforced after any automatic pre-acceleration relay switch or recovery.
pub(crate) const PREACCEL_GUARD_SWITCH_COOLDOWN: Duration = Duration::from_secs(120);

/// Domestic HTTPS 204 probe timeout passed to Mihomo Controller `/proxies/<relay>/delay`.
pub(crate) const PREACCEL_GUARD_PROBE_TIMEOUT_MS: u64 = 3500;

/// Live domestic 204 latency threshold (ms) considered severely degraded.
pub(crate) const PREACCEL_GUARD_HIGH_LATENCY_MS: u64 = 120;

/// Maximum live latency (ms) required for a backup relay to qualify as a fast healthy alternative.
pub(crate) const PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS: u64 = 60;

/// Consecutive high-latency rounds (`>= 120ms`) required before switching away from the active relay.
pub(crate) const PREACCEL_GUARD_HIGH_LATENCY_ROUNDS: u32 = 2;

/// Extreme single-tick domestic RTT (ms) that immediately breaks through a 5-minute
/// soft-failover grace window even on the first observation.
pub(crate) const PREACCEL_SOFT_GRACE_EXTREME_LATENCY_MS: u64 = 500;

/// Consecutive ticks with domestic RTT `>= 120ms` required for a mildly degraded relay under a
/// 5-minute soft-failover grace window to escalate into hard zombie teardown.
pub(crate) const PREACCEL_SOFT_GRACE_SUSTAINED_HIGH_LAT_ROUNDS: u32 = 2;

/// Consecutive healthy rounds on `PREACCEL_FALLBACK_GROUP` required before restoring auto-fallback
/// from a temporary backup pin (after cooldown has elapsed).
pub(crate) const PREACCEL_GUARD_RECOVERY_ROUNDS: u32 = 2;

/// Upper bound on relays probed in a single watchdog tick to keep overhead strictly bounded.
const MAX_RELAYS_PROBED_PER_TICK: usize = 8;

/// Brief delay before the second-pass zombie sweep to catch concurrent in-flight dials that
/// completed while `PUT /proxies/⚡ 国内预加速入口` or the first drain pass was running.
const PREACCEL_GUARD_DRAIN_SECOND_PASS_DELAY: Duration = Duration::from_millis(80);

/// Retry-before-penalize spacing when the currently active relay times out on a single 204 probe,
/// preventing one-off late-evening packet jitter from force-closing 15+ live AI streams.
const PREACCEL_GUARD_ACTIVE_RETRY_DELAY: Duration = Duration::from_millis(800);

/// Quick confirmation delay when Mihomo fallback just demoted a higher-priority relay during an
/// active session storm yet its single-shot 204 probe briefly flashed green.
const PREACCEL_GUARD_DEMOTED_REPROBE_DELAY: Duration = Duration::from_millis(500);

/// Minimum spacing (90 seconds) between suspect domestic-relay E2E verifications so upstream
/// outages never cause rapid E2E probe storms while still catching intermittent blackholes early.
pub(crate) const PREACCEL_GUARD_SUSPECT_E2E_MIN_INTERVAL: Duration = Duration::from_secs(90);

/// Maximum time a pending lightweight suspect-E2E check yields to global `high_throughput` (which
/// includes local DIRECT downloads) before being granted one bounded low-byte 204 A/B slot.
pub(crate) const PREACCEL_GUARD_SUSPECT_E2E_STARVATION_BYPASS: Duration = Duration::from_secs(45);

/// Periodic lightweight end-to-end 204 verification interval (4 minutes) closing the blind window
/// when a half-dead domestic relay keeps flashing green on single-hop domestic 204.
pub(crate) const PREACCEL_GUARD_E2E_VERIFY_INTERVAL: Duration = Duration::from_secs(240);

/// Fast anti-storm floor (12s) dedicated to urgent correlated multi-exit timeout signals
/// (`>= 2` independent overseas exits timing out simultaneously), bypassing the 90s single-source
/// throttle so real domestic-cloud blackholes isolate within `< 10s` of detection.
pub(crate) const PREACCEL_GUARD_URGENT_E2E_MIN_INTERVAL: Duration = Duration::from_secs(12);

/// Base quarantine duration (10 minutes) enforced before automatically returning traffic back into
/// a pool containing a recently faulted domestic relay, preventing 120s ping-pong rebounds.
pub(crate) const PREACCEL_GUARD_FAULT_QUARANTINE_BASE: Duration = Duration::from_secs(600);

/// Escalated quarantine duration (15 minutes) when the same domestic relay faults again within
/// [`PREACCEL_GUARD_FAULT_REPEAT_WINDOW`] (60 minutes).
pub(crate) const PREACCEL_GUARD_FAULT_QUARANTINE_REPEAT: Duration = Duration::from_secs(900);

/// Recurrence lookback window (60 minutes) for escalating a flapping domestic relay's quarantine
/// from 10 minutes to 15 minutes.
pub(crate) const PREACCEL_GUARD_FAULT_REPEAT_WINDOW: Duration = Duration::from_secs(3600);

/// Hard upper cap (30 minutes) so an unprobed fault quarantine can never leak indefinitely
/// when the outer selector is no longer guard-pinned or continuous throughput suppresses probes.
pub(crate) const PREACCEL_GUARD_FAULT_QUARANTINE_MAX_TTL: Duration = Duration::from_secs(30 * 60);

/// Grace after `min_duration` (3 minutes) after which one bounded E2E recovery confirmation
/// probe may run even during sustained `high_throughput`, preventing permanent starvation.
pub(crate) const PREACCEL_GUARD_FAULT_RECOVERY_STARVATION_BYPASS: Duration =
    Duration::from_secs(180);

/// Per-relay fault quarantine record requiring BOTH minimum dwell time (10m / 15m on repeat)
/// AND positive end-to-end health verification before `RestoreAutoFallback` may re-admit the relay.
#[derive(Debug, Clone)]
pub(crate) struct RelayFaultQuarantine {
    pub dial_key: Option<String>,
    pub quarantined_at: Instant,
    pub min_duration: Duration,
    pub throughput_version: Option<u64>,
    pub e2e_verified_recovered: bool,
    pub last_recovery_probe_at: Option<Instant>,
    /// Original pending-quarantine `recorded_at` token for idempotent settlement across
    /// immediate confirmation and delayed `reconcile_selector` without double-escalating 10m->15m.
    pub committed_recorded_at: Option<Instant>,
}

/// Returns `true` when a pending lightweight suspect-E2E check has already yielded to global
/// `high_throughput` for at least `PREACCEL_GUARD_SUSPECT_E2E_STARVATION_BYPASS` (45s), granting
/// one bounded low-byte 204 A/B verification slot so sustained DIRECT downloads cannot starve a
/// failing domestic relay indefinitely.
pub(crate) fn suspect_e2e_may_bypass_high_throughput(requested_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(requested_at) >= PREACCEL_GUARD_SUSPECT_E2E_STARVATION_BYPASS
}

/// In-memory quarantine TTL (10 minutes) for a domestic relay confirmed as an E2E blackhole while
/// still flashing green on single-hop domestic 204, preventing `RestoreAutoFallback` from bouncing
/// back to a still-broken relay right after the 120s switch cooldown expires.
pub(crate) const PREACCEL_GUARD_E2E_BLACKHOLE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreAccelGuardTickOutcome {
    /// No failover switch, faulty-relay drain, or active relay fault occurred.
    Noop,
    /// A domestic relay fault/outage was confirmed (e.g. during anti-ping-pong cooldown,
    /// `closed == 0` short-lived connect errors, or transient Controller PUT failure) without
    /// changing outer selector; callers should clear same-tick storm alerts to avoid blaming exits.
    FaultyRelayObserved,
    /// A faulty relay was switched away from, degraded to `DIRECT`, or had zombie connections
    /// drained; callers should clear same-tick storm alerts and yield overseas probing for 1 tick.
    MitigatedFaultyRelay,
    /// Smooth healthy recovery back to `PREACCEL_FALLBACK_GROUP` (or clean backup from `DIRECT`).
    SmoothRestored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PreAccelGuardTickReport {
    pub outcome: PreAccelGuardTickOutcome,
    pub wave_review: Option<super::relay_wave_book::WaveReviewReceipt>,
    /// True ONLY when an explicit forced cross-cloud review (`requested`) proved fresh
    /// `Comparison::ControlHealthy` + post-probe route/reference readback without needing any
    /// stale tunnel drain and without any subsequent ordinary-tick relay fault.
    pub forced_cloud_review_verified_healthy: bool,
    /// Orthogonal repeat-review proof (`ControlHealthy` or post-readback `AllComparedFailed`) for
    /// pure `repeat_only_origin` targets; unconditionally cleared if this tick mitigates/observes
    /// a relay fault, enters smooth restore, or degrades to direct.
    pub forced_repeat_review_proof: super::chain_runtime::RepeatReviewProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayLiveSample {
    /// Exact Mihomo proxy name registered under `PREACCEL_SELECT_GROUP`.
    pub proxy_name: String,
    /// Live domestic 204 RTT in milliseconds (`None` = timeout / 0ms / unreachable).
    pub live_delay_ms: Option<u64>,
    /// True when persisted throughput metrics classify this relay as throughput-degraded.
    pub throughput_degraded: bool,
    /// True when persisted throughput metrics classify this relay as severely collapsed
    /// (`< 1.0 Mbps` or `0.0` failed speed sentinel), requiring immediate connection teardown
    /// rather than graceful draining.
    pub throughput_collapsed: bool,
    /// True when this relay is currently held under first-round moderate one-way debounce
    /// (`relay_low_down_streaks > 0`): protects it when already active, yet forbids promoting it
    /// as a "healthy backup" or recovery head using its stale pre-dip DB baseline.
    pub low_down_debouncing: bool,
    /// True when live single-hop domestic 204 still flashed green, yet isolated A/B E2E
    /// verification against the same overseas exit proved this relay is blackholing traffic
    /// while a healthy backup relay forwarded cleanly.
    pub e2e_blackhole: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreAccelGuardSnapshot {
    /// Currently selected target of `PREACCEL_SELECT_GROUP` (`PREACCEL_FALLBACK_GROUP`, relay name, or `"DIRECT"`).
    pub select_target: String,
    /// Currently effective relay proxy carrying traffic (`None` when `DIRECT` or unknown).
    pub effective_relay_name: Option<String>,
    /// Current live target selected inside `PREACCEL_FALLBACK_GROUP` (if readable).
    pub fallback_group_now: Option<String>,
    /// Live probe results for all enabled compiled relays.
    pub samples: Vec<RelayLiveSample>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PreAccelGuardDecision {
    Hold,
    SwitchToBackup {
        from_target: String,
        to_relay: String,
        to_relay_delay_ms: u64,
        reason: String,
        /// True when triggered by sustained single-hop high latency (Subcase 3b) so the guard
        /// writes a global (`"*"`) 20m -> 60m -> 180m return inhibition for `from_target` upon
        /// confirmed switch completion.
        inhibit_global_return: bool,
    },
    DegradeToDirect {
        from_target: String,
        reason: String,
    },
    RestoreAutoFallback {
        from_target: String,
        recovered_relay: String,
        recovered_delay_ms: u64,
        reason: String,
    },
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PreAccelGuardState {
    /// Timestamp of the last completed routine (45s) guard probe.
    pub last_check_at: Option<Instant>,
    /// Timestamp of the last completed storm-triggered (10s min-interval) guard probe, kept
    /// separate from `last_check_at` so a storm arriving < 10s after a routine probe is never blind.
    pub last_storm_check_at: Option<Instant>,
    /// Independent timestamp for live relay-dial-triggered probes so non-active/one-off relay
    /// timeouts never consume the 10s storm cadence slot.
    pub last_relay_dial_check_at: Option<Instant>,
    /// Independent timestamp for `account_guard`-triggered suspect domestic-relay E2E checks
    /// (throttled to >= 90s).
    pub last_suspect_e2e_check_at: Option<Instant>,
    /// Independent timestamp for urgent correlated multi-exit E2E checks (throttled to >= 12s).
    pub last_urgent_e2e_check_at: Option<Instant>,
    pub last_switch_at: Option<Instant>,
    /// Concrete relay name most recently departed due to a fault/degradation failover, used so the
    /// 120s anti-ping-pong cooldown blocks bouncing back to the broken relay without blocking
    /// emergency failover to an uninvolved 3rd healthy backup relay.
    pub last_departed_relay: Option<String>,
    /// True when the latest `last_switch_at` was a smooth `RestoreAutoFallback` (never blocks an
    /// immediate re-failover if the primary relapses right after restoration).
    pub last_switch_was_restore: bool,
    pub consecutive_high_latency_rounds: u32,
    pub tracked_active_relay: Option<String>,
    pub degraded_to_direct_by_guard: bool,
    /// True when outer `PREACCEL_SELECT_GROUP` returned to `PREACCEL_FALLBACK_GROUP` from a
    /// guard-owned DIRECT degradation, yet inner fallback had not yet left `DIRECT` (or its
    /// degraded-DIRECT tunnel teardown failed/was deferred) so the teardown remains owed.
    pub pending_degraded_direct_teardown: bool,
    pub pinned_backup_by_guard: Option<String>,
    pub consecutive_recovery_rounds: u32,
    /// Last observed concrete domestic relay carrying traffic (`effective_relay_name`), used to
    /// detect Mihomo-internal `fallback` transitions (`A -> B` or `A -> DIRECT`) even when
    /// `PREACCEL_SELECT_GROUP` stays pointed at `PREACCEL_FALLBACK_GROUP`.
    pub last_observed_actual_relay: Option<String>,
    /// Last observed complete set of actual active domestic relay carriers (single concrete relay
    /// OR complete active LB member set), so `Hold` computes true set-difference departures
    /// (`prev_active_carriers - curr_active_carriers`) and never treats an LB worst-member change
    /// among still-active members as a global carrier departure.
    pub last_observed_active_carriers: HashSet<String>,
    /// Bounded round-robin cursor for domestic 204 sampling across large relay pools
    /// (`> MAX_RELAYS_PROBED_PER_TICK`) while recovering from guard-degraded `DIRECT`. Advances on
    /// every completed truncated domestic recovery pass that remains on `DIRECT` (both `Hold` with
    /// no candidate nominated and failed E2E switches), guaranteeing full-pool coverage.
    pub direct_recovery_domestic_cursor: usize,
    /// Independent bounded round-robin cursor for E2E candidate bucket rotation inside
    /// `cross_cloud::select_bounded_destination_candidates_with_rescue`, advanced strictly when E2E
    /// probing ran and returned `None` while still recovering from `DIRECT`.
    pub direct_recovery_e2e_cursor: usize,
    /// Degraded/dead relays whose lingering zombie connections have already been drained while
    /// traffic remains away from them; cleared automatically once a relay probes healthy again.
    pub drained_degraded_relays: HashSet<String>,
    /// Timestamp of the last completed lightweight overseas E2E verification check.
    pub last_e2e_verify_at: Option<Instant>,
    /// Relays confirmed as single-hop-204-green E2E blackholes (`proxy_name -> (dial_key, confirmed_at)`),
    /// quarantined across ticks (and paired with persisted 0.0 Mbps sentinels) so `RestoreAutoFallback`
    /// never bounces back to a still-broken relay after 120s cooldown, while keying by stable
    /// `relay_id@7-column-fingerprint` so hot-editing credentials/TLS/IPv6 immediately clears
    /// stale blackhole quarantine without requiring manual pin clear.
    pub e2e_blackholed_relays: HashMap<String, (Option<String>, Instant)>,
    /// Monotonic DB throughput row versions captured when each relay was quarantined in
    /// `e2e_blackholed_relays`, allowing subsequent fresh bidirectional background/manual speed
    /// probes (`>= 3.0 Mbps` both ways, non-degraded, non-debouncing) to clear blackhole
    /// quarantine early without ever being fooled by RTT-only probes or clock skew.
    pub e2e_blackhole_throughput_versions: HashMap<String, u64>,
    /// Timestamp of the last `Hold`-path Mihomo fallback zombie drain, guarding against rapid
    /// back-and-forth teardown churn (e.g. 54s ping-pong between two live relays).
    pub last_hold_drain_at: Option<Instant>,
    last_cross_cloud_start: Option<(String, Instant)>,
    cross_cloud_retry_pending: bool,
    /// Edge-trigger latch ensuring `request_fast_relay_recovery()` is signaled ONCE when the
    /// reachable relay pool transitions into all-degraded state (reset once any reachable relay
    /// recovers), preventing 45s level-triggered pings from defeating exponential backoff.
    all_degraded_recovery_signaled: bool,
    /// Monotonic ownership sequence stamped whenever the guard commits automatic DIRECT/pin
    /// ownership or accepts a newer user/CLI clear-pin request, preventing a delayed clear signal
    /// from an earlier operation from wiping newer automatic recovery ownership.
    pub ownership_seq: u64,
    /// Authoritative `core_session_id` paired with `ownership_seq`.
    pub ownership_session_id: u64,
    /// Monotonic ordinary-tick sequence counter incremented upon entering every routine guard
    /// observation pass (including ticks that later abort on incomplete group views), ensuring
    /// soft-grace consecutive high-latency streaks ONLY accumulate across truly adjacent completed
    /// observations.
    pub guard_tick_seq: u64,
    /// Per-`grace.id` consecutive high-latency (`>= 120ms`) streaks `(last_tick_seq, streak)`
    /// tracked exclusively for 5-minute soft-degraded failover grace windows so sustained high
    /// latency (`>= 2` adjacent completed ticks) breaks through while skipped/aborted ticks or
    /// recycled grace generations break continuity.
    pub grace_high_latency_streaks: HashMap<u64, (u64, u32)>,
    /// Round-robin cursor rotating across eligible cross-entry independent witness exits during
    /// single-cloud E2E blackhole corroboration.
    pub relay_witness_cursor: usize,
    /// Last observed concrete relay selected by each compiled per-host affinity fallback group
    /// (`🎯 预加速亲和 · <head>` -> concrete relay proxy name), used to detect `A -> B` failover
    /// transitions inside an affinity group and clear transient storm counters for `(G, A)`.
    pub last_observed_affinity_group_relays: HashMap<String, String>,
    /// Runtime fault quarantine records preventing 120s ping-pong rebounds back to a recently
    /// faulted domestic cloud until 10m (15m on repeat within 60m) elapses AND end-to-end health
    /// is positively verified.
    pub fault_quarantined_relays: HashMap<String, RelayFaultQuarantine>,
    /// Recent fault departure timestamps (`proxy_name -> Instant`) used to detect recurrence
    /// within [`PREACCEL_GUARD_FAULT_REPEAT_WINDOW`] and escalate quarantine from 10m to 15m.
    pub recent_fault_departures: HashMap<String, Instant>,
}

impl PreAccelGuardState {
    pub(crate) fn reset(&mut self) {
        self.last_check_at = None;
        self.last_storm_check_at = None;
        self.last_relay_dial_check_at = None;
        self.last_suspect_e2e_check_at = None;
        self.last_urgent_e2e_check_at = None;
        self.last_switch_at = None;
        self.last_departed_relay = None;
        self.last_switch_was_restore = false;
        self.consecutive_high_latency_rounds = 0;
        self.tracked_active_relay = None;
        self.degraded_to_direct_by_guard = false;
        self.pending_degraded_direct_teardown = false;
        self.pinned_backup_by_guard = None;
        self.consecutive_recovery_rounds = 0;
        self.last_observed_actual_relay = None;
        self.last_observed_active_carriers.clear();
        self.direct_recovery_domestic_cursor = 0;
        self.direct_recovery_e2e_cursor = 0;
        self.drained_degraded_relays.clear();
        self.last_e2e_verify_at = None;
        self.e2e_blackholed_relays.clear();
        self.e2e_blackhole_throughput_versions.clear();
        self.last_hold_drain_at = None;
        self.last_cross_cloud_start = None;
        self.cross_cloud_retry_pending = false;
        self.all_degraded_recovery_signaled = false;
        self.guard_tick_seq = 0;
        // NEVER reset `ownership_seq` (or `ownership_session_id`) back to 0!
        // `AppState::preaccel_guard_last_manual_clear_seq` is process-monotonic; zeroing
        // `ownership_seq` on transient controller loss / direct mode / toggle would make
        // `has_pending_preaccel_guard_clear_pin_after(0)` return `true` forever after any prior
        // consumed manual selection, permanently starving automatic failover/recovery!
        self.grace_high_latency_streaks.clear();
        self.relay_witness_cursor = 0;
        self.last_observed_affinity_group_relays.clear();
        self.fault_quarantined_relays.clear();
        self.recent_fault_departures.clear();
    }

    /// Record a 10m (or 15m on repeat within 60m) fault quarantine on a departed faulty domestic
    /// relay so `RestoreAutoFallback` cannot rebound onto it after 120s without both dwell time
    /// AND positive end-to-end health confirmation.
    #[cfg(test)]
    pub(crate) fn mark_relay_fault_quarantined(
        &mut self,
        proxy_name: String,
        dial_key: Option<String>,
        throughput_version: Option<u64>,
        now: Instant,
    ) {
        self.mark_relay_fault_quarantined_with_token(
            proxy_name,
            dial_key,
            throughput_version,
            now,
            None,
        );
    }

    pub(crate) fn mark_relay_fault_quarantined_with_token(
        &mut self,
        proxy_name: String,
        dial_key: Option<String>,
        throughput_version: Option<u64>,
        now: Instant,
        committed_recorded_at: Option<Instant>,
    ) {
        if is_control_proxy_entry(&proxy_name) {
            return;
        }
        if let Some(tok) = committed_recorded_at
            && self
                .fault_quarantined_relays
                .get(&proxy_name)
                .is_some_and(|existing| existing.committed_recorded_at == Some(tok))
        {
            return;
        }
        let is_repeat = self
            .recent_fault_departures
            .get(&proxy_name)
            .is_some_and(|prev| {
                now.saturating_duration_since(*prev) <= PREACCEL_GUARD_FAULT_REPEAT_WINDOW
            });
        let min_duration = if is_repeat {
            PREACCEL_GUARD_FAULT_QUARANTINE_REPEAT
        } else {
            PREACCEL_GUARD_FAULT_QUARANTINE_BASE
        };
        self.recent_fault_departures.insert(proxy_name.clone(), now);
        self.fault_quarantined_relays.insert(
            proxy_name,
            RelayFaultQuarantine {
                dial_key,
                quarantined_at: now,
                min_duration,
                throughput_version,
                e2e_verified_recovered: false,
                last_recovery_probe_at: None,
                committed_recorded_at,
            },
        );
    }

    /// Idempotently commit deferred `PendingSelectorQuarantine` entries whose original
    /// `expected_target` matches `observed_target`, whose age is within the 240s reconciliation
    /// window, and whose `relay_name` is genuinely absent from `active_carrier_set`.
    pub(crate) fn commit_pending_fault_quarantines(
        &mut self,
        pending: &[super::chain_runtime::PendingSelectorQuarantine],
        observed_target: &str,
        active_carrier_set: &HashSet<&str>,
        observed_at: Instant,
    ) {
        let mut seen: HashSet<&str> = HashSet::new();
        for pq in pending {
            if pq.expected_target != observed_target {
                continue;
            }
            if observed_at.saturating_duration_since(pq.recorded_at)
                > PREACCEL_PENDING_INHIBIT_CONFIRM_WINDOW
            {
                continue;
            }
            let rname = pq.relay_name.trim();
            if rname.is_empty()
                || is_control_proxy_entry(rname)
                || active_carrier_set.contains(rname)
                || !seen.insert(rname)
            {
                continue;
            }
            self.mark_relay_fault_quarantined_with_token(
                rname.to_string(),
                pq.dial_key.clone(),
                pq.throughput_version,
                observed_at,
                Some(pq.recorded_at),
            );
        }
    }

    /// Return `true` when `proxy_name` is still blocked from automatic pool re-admission (either
    /// inside its 10m/15m quarantine window OR awaiting post-window E2E recovery confirmation).
    pub(crate) fn is_relay_fault_quarantined(&self, proxy_name: &str, now: Instant) -> bool {
        self.fault_quarantined_relays.get(proxy_name).is_some_and(|q| {
            let elapsed = now.saturating_duration_since(q.quarantined_at);
            elapsed < PREACCEL_GUARD_FAULT_QUARANTINE_MAX_TTL
                && (elapsed < q.min_duration || !q.e2e_verified_recovered)
        })
    }

    /// Return `true` when `proxy_name`'s 10m/15m dwell window has elapsed and it is due for one
    /// bounded E2E recovery confirmation probe (rate-limited to at most once every 45s).
    pub(crate) fn is_fault_quarantine_due_for_e2e_recovery_probe(
        &self,
        proxy_name: &str,
        now: Instant,
    ) -> bool {
        self.fault_quarantined_relays.get(proxy_name).is_some_and(|q| {
            !q.e2e_verified_recovered
                && now.saturating_duration_since(q.quarantined_at) >= q.min_duration
                && q.last_recovery_probe_at.is_none_or(|prev| {
                    now.saturating_duration_since(prev) >= PREACCEL_GUARD_CHECK_INTERVAL
                })
        })
    }

    /// Prune fault-quarantine records whose 7-column dial identity changed/removed, OR whose
    /// 10m/15m dwell window has elapsed AND a newer bidirectional real speed probe committed
    /// healthy (`>= 3.0 Mbps` both ways, non-degraded, non-debouncing) throughput.
    pub(crate) fn prune_fault_quarantines_with_recovery(
        &mut self,
        now: Instant,
        current_dial_keys: &HashMap<&str, String>,
        relay_lookup: &HashMap<String, &PreAccelRelay>,
        current_throughput_versions: &HashMap<String, u64>,
        debouncing_relay_ids: &HashSet<String>,
    ) {
        self.recent_fault_departures.retain(|_, ts| {
            now.saturating_duration_since(*ts) <= PREACCEL_GUARD_FAULT_REPEAT_WINDOW
        });
        self.fault_quarantined_relays.retain(|proxy_name, q| {
            let identity_ok = match (q.dial_key.as_deref(), current_dial_keys.get(proxy_name.as_str())) {
                (Some(saved), Some(cur)) => saved == cur.as_str(),
                (Some(_), None) => false,
                (None, Some(_)) => false,
                (None, None) => true,
            };
            if !identity_ok {
                return false;
            }
            let elapsed = now.saturating_duration_since(q.quarantined_at);
            if q.e2e_verified_recovered || elapsed >= PREACCEL_GUARD_FAULT_QUARANTINE_MAX_TTL {
                return false;
            }
            let dwell_elapsed = elapsed >= q.min_duration;
            if !dwell_elapsed {
                // While still inside the 10m/15m quarantine window, advance the baseline version
                // to any speed probe observed BEFORE window expiry so a mid-window stale probe can
                // never auto-release the relay the instant the timer hits 10m/15m; ONLY a fresh
                // bidirectional speed test committed AFTER dwell expiry qualifies.
                if let Some(&relay) = relay_lookup.get(proxy_name.as_str())
                    && let Some(&cur_ver) = current_throughput_versions.get(&relay.id)
                {
                    q.throughput_version = Some(q.throughput_version.map_or(cur_ver, |v| v.max(cur_ver)));
                }
                return true;
            }
            if let Some(recorded_ver) = q.throughput_version
                && let Some(&relay) = relay_lookup.get(proxy_name.as_str())
                && let Some(&cur_ver) = current_throughput_versions.get(&relay.id)
                && cur_ver > recorded_ver
                && !debouncing_relay_ids.contains(&relay.id)
                && !is_relay_throughput_degraded(relay)
                && !is_relay_throughput_collapsed(relay)
                && relay.last_up_mbps.is_some_and(|v| {
                    v.is_finite()
                        && v >= crate::pool_maintenance::RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
                })
                && relay.last_down_mbps.is_some_and(|v| {
                    v.is_finite()
                        && v >= crate::pool_maintenance::RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
                })
            {
                return false;
            }
            true
        });
    }

    pub(crate) fn cross_cloud_retry_pending(&self) -> bool {
        self.cross_cloud_retry_pending
    }

    pub(crate) fn relay_dial_key(relay: &PreAccelRelay) -> String {
        format!(
            "{}@{}",
            relay.id,
            catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(relay).fingerprint()
        )
    }

    pub(crate) fn mark_relay_e2e_blackhole(
        &mut self,
        proxy_name: String,
        dial_key: Option<String>,
        now: Instant,
    ) {
        self.e2e_blackhole_throughput_versions.remove(&proxy_name);
        self.e2e_blackholed_relays
            .insert(proxy_name, (dial_key, now));
    }

    pub(crate) fn mark_relay_e2e_blackhole_with_throughput_version(
        &mut self,
        proxy_name: String,
        dial_key: Option<String>,
        throughput_version: u64,
        now: Instant,
    ) {
        self.e2e_blackhole_throughput_versions
            .insert(proxy_name.clone(), throughput_version);
        self.e2e_blackholed_relays
            .insert(proxy_name, (dial_key, now));
    }

    pub(crate) fn clear_relay_e2e_blackhole(&mut self, proxy_name: &str) {
        self.e2e_blackholed_relays.remove(proxy_name);
        self.e2e_blackhole_throughput_versions.remove(proxy_name);
    }

    /// Clear a quarantined blackhole entry ONLY when its recorded 7-column dial identity matches
    /// `expected_dial_key` (or when either side has no identity key), preventing a stale switch
    /// confirmation from erasing a freshly recreated relay generation with the same proxy name.
    pub(crate) fn clear_relay_e2e_blackhole_if_matches(
        &mut self,
        proxy_name: &str,
        expected_dial_key: Option<&str>,
    ) {
        let should_clear = match (
            self.e2e_blackholed_relays
                .get(proxy_name)
                .and_then(|(saved, _)| saved.as_deref()),
            expected_dial_key,
        ) {
            (Some(saved), Some(expected)) => saved == expected,
            _ => true,
        };
        if should_clear {
            self.clear_relay_e2e_blackhole(proxy_name);
        }
    }

    pub(crate) fn prune_expired_e2e_blackholes(&mut self, now: Instant) {
        self.e2e_blackholed_relays.retain(|_, (_, confirmed_at)| {
            now.saturating_duration_since(*confirmed_at) < PREACCEL_GUARD_E2E_BLACKHOLE_TTL
        });
        self.e2e_blackhole_throughput_versions
            .retain(|name, _| self.e2e_blackholed_relays.contains_key(name));
    }

    /// Prune expired blackhole entries AND any entry whose compiled proxy name now points to a
    /// different relay ID or changed 7-column dial identity (or was removed/disabled), so a
    /// hot-edited relay never inherits a prior identity's E2E blackhole quarantine or hard-dead flag.
    pub(crate) fn prune_e2e_blackholes_with_identities(
        &mut self,
        now: Instant,
        current_dial_keys: &HashMap<&str, String>,
    ) {
        self.e2e_blackholed_relays
            .retain(|proxy_name, (saved_key, confirmed_at)| {
                if now.saturating_duration_since(*confirmed_at) >= PREACCEL_GUARD_E2E_BLACKHOLE_TTL
                {
                    return false;
                }
                match (saved_key.as_deref(), current_dial_keys.get(proxy_name.as_str())) {
                    (Some(saved), Some(current)) => saved == current.as_str(),
                    (Some(_), None) => false,
                    (None, Some(_)) => false,
                    (None, None) => true,
                }
            });
        self.e2e_blackhole_throughput_versions
            .retain(|name, _| self.e2e_blackholed_relays.contains_key(name));
    }

    /// Prune expired/identity-drifted blackholes AND automatically release any quarantined relay
    /// whose post-quarantine real bidirectional speed probe committed a newer throughput row
    /// version (`cur_ver > recorded_ver`) with healthy non-degraded, non-debouncing speeds
    /// (`>= 3.0 Mbps` both directions). Leaves 20m return inhibition untouched so healthy backup
    /// relays still do not bounce back early.
    pub(crate) fn prune_e2e_blackholes_with_recovery(
        &mut self,
        now: Instant,
        current_dial_keys: &HashMap<&str, String>,
        relay_lookup: &HashMap<String, &PreAccelRelay>,
        current_throughput_versions: &HashMap<String, u64>,
        debouncing_relay_ids: &HashSet<String>,
    ) {
        self.prune_e2e_blackholes_with_identities(now, current_dial_keys);
        let recovered: Vec<String> = self
            .e2e_blackholed_relays
            .keys()
            .filter(|proxy_name| {
                let Some(&recorded_ver) =
                    self.e2e_blackhole_throughput_versions.get(proxy_name.as_str())
                else {
                    return false;
                };
                let Some(&relay) = relay_lookup.get(proxy_name.as_str()) else {
                    return false;
                };
                let Some(&cur_ver) = current_throughput_versions.get(&relay.id) else {
                    return false;
                };
                cur_ver > recorded_ver
                    && !debouncing_relay_ids.contains(&relay.id)
                    && !is_relay_throughput_degraded(relay)
                    && !is_relay_throughput_collapsed(relay)
                    && relay.last_up_mbps.is_some_and(|v| {
                        v.is_finite()
                            && v >= crate::pool_maintenance::RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
                    })
                    && relay.last_down_mbps.is_some_and(|v| {
                        v.is_finite()
                            && v >= crate::pool_maintenance::RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
                    })
            })
            .cloned()
            .collect();
        for name in recovered {
            self.clear_relay_e2e_blackhole(&name);
        }
    }

    pub(crate) fn is_relay_e2e_blackholed(&self, proxy_name: &str, now: Instant) -> bool {
        self.e2e_blackholed_relays
            .get(proxy_name)
            .is_some_and(|(_, confirmed_at)| {
                now.saturating_duration_since(*confirmed_at) < PREACCEL_GUARD_E2E_BLACKHOLE_TTL
            })
    }

    fn is_cooldown_elapsed(&self, now: Instant) -> bool {
        self.last_switch_at.is_none_or(|prev| {
            now.saturating_duration_since(prev) >= PREACCEL_GUARD_SWITCH_COOLDOWN
        })
    }

    /// Pure deterministic state-machine tick evaluating whether to hold, fail over to the fastest
    /// healthy backup relay, degrade to `DIRECT` on total relay outage, or restore
    /// `PREACCEL_FALLBACK_GROUP` once healthy again after the 120s anti-ping-pong cooldown.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn evaluate(
        &mut self,
        snapshot: &PreAccelGuardSnapshot,
        now: Instant,
    ) -> PreAccelGuardDecision {
        self.evaluate_with_fallback_context(snapshot, &[], false, now)
    }

    /// Deterministic state-machine tick with explicit `fallback_is_lb` (uses `snapshot.samples`
    /// ordering as fallback order when tests do not pass a separate `fallback_order`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn evaluate_with_lb_flag(
        &mut self,
        snapshot: &PreAccelGuardSnapshot,
        fallback_is_lb: bool,
        now: Instant,
    ) -> PreAccelGuardDecision {
        self.evaluate_with_fallback_context(snapshot, &[], fallback_is_lb, now)
    }

    /// Full deterministic state-machine tick receiving Mihomo's actual `PREACCEL_FALLBACK_GROUP`
    /// concrete relay ordering (`fallback_order`, falling back to `snapshot.samples` order when
    /// empty) and whether `PREACCEL_FALLBACK_GROUP` currently resolves to `PREACCEL_LB_GROUP`.
    pub(crate) fn evaluate_with_fallback_context(
        &mut self,
        snapshot: &PreAccelGuardSnapshot,
        fallback_order: &[String],
        fallback_is_lb: bool,
        now: Instant,
    ) -> PreAccelGuardDecision {
        // In multi-cloud LB mode, `fallback_order` only lists secondary-protocol fallbacks after
        // `PREACCEL_LB_GROUP`, omitting healthy LB primary members; fall back to `snapshot.samples`
        // ordering so LB primary members are never ranked behind secondary fallbacks.
        let backup_order: &[String] = if fallback_is_lb { &[] } else { fallback_order };
        self.evaluate_with_e2e_backup(
            snapshot,
            fallback_order,
            backup_order,
            fallback_is_lb,
            now,
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_with_e2e_backup(
        &mut self,
        snapshot: &PreAccelGuardSnapshot,
        fallback_order: &[String],
        backup_priority_order: &[String],
        fallback_is_lb: bool,
        now: Instant,
        verified_backup: Option<&str>,
        require_verified_backup: bool,
    ) -> PreAccelGuardDecision {
        self.evaluate_with_e2e_backup_and_soft_hold(
            snapshot,
            fallback_order,
            backup_priority_order,
            fallback_is_lb,
            now,
            verified_backup,
            require_verified_backup,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_with_e2e_backup_and_soft_hold(
        &mut self,
        snapshot: &PreAccelGuardSnapshot,
        fallback_order: &[String],
        backup_priority_order: &[String],
        fallback_is_lb: bool,
        now: Instant,
        verified_backup: Option<&str>,
        require_verified_backup: bool,
        suppress_subcase_3c_blind_switch: bool,
    ) -> PreAccelGuardDecision {
        let empty = HashSet::new();
        self.evaluate_with_full_context(
            snapshot,
            fallback_order,
            backup_priority_order,
            fallback_is_lb,
            &[],
            false,
            now,
            verified_backup,
            require_verified_backup,
            suppress_subcase_3c_blind_switch,
            &empty,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(test), allow(dead_code))]
    fn evaluate_with_full_context(
        &mut self,
        snapshot: &PreAccelGuardSnapshot,
        fallback_order: &[String],
        backup_priority_order: &[String],
        fallback_is_lb: bool,
        lb_members: &[String],
        fallback_lb_unexpanded: bool,
        now: Instant,
        verified_backup: Option<&str>,
        require_verified_backup: bool,
        suppress_subcase_3c_blind_switch: bool,
        inhibited_return_relay_names: &HashSet<String>,
    ) -> PreAccelGuardDecision {
        self.evaluate_with_full_context_and_inner_direct(
            snapshot,
            fallback_order,
            backup_priority_order,
            fallback_is_lb,
            lb_members,
            fallback_lb_unexpanded,
            false,
            now,
            verified_backup,
            require_verified_backup,
            suppress_subcase_3c_blind_switch,
            inhibited_return_relay_names,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_with_full_context_and_inner_direct(
        &mut self,
        snapshot: &PreAccelGuardSnapshot,
        fallback_order: &[String],
        backup_priority_order: &[String],
        fallback_is_lb: bool,
        lb_members: &[String],
        fallback_lb_unexpanded: bool,
        fallback_inner_is_direct: bool,
        now: Instant,
        verified_backup: Option<&str>,
        require_verified_backup: bool,
        suppress_subcase_3c_blind_switch: bool,
        inhibited_return_relay_names: &HashSet<String>,
    ) -> PreAccelGuardDecision {
        self.evaluate_with_full_context_and_demotion_evidence(
            snapshot,
            fallback_order,
            backup_priority_order,
            fallback_is_lb,
            lb_members,
            fallback_lb_unexpanded,
            fallback_inner_is_direct,
            now,
            verified_backup,
            require_verified_backup,
            suppress_subcase_3c_blind_switch,
            inhibited_return_relay_names,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_with_full_context_and_demotion_evidence(
        &mut self,
        snapshot: &PreAccelGuardSnapshot,
        fallback_order: &[String],
        backup_priority_order: &[String],
        fallback_is_lb: bool,
        lb_members: &[String],
        fallback_lb_unexpanded: bool,
        fallback_inner_is_direct: bool,
        now: Instant,
        verified_backup: Option<&str>,
        require_verified_backup: bool,
        suppress_subcase_3c_blind_switch: bool,
        inhibited_return_relay_names: &HashSet<String>,
        recent_full_speed_pair: bool,
    ) -> PreAccelGuardDecision {
        if snapshot.samples.is_empty() {
            return PreAccelGuardDecision::Hold;
        }
        self.prune_expired_e2e_blackholes(now);

        // Reconcile manual user changes to `PREACCEL_SELECT_GROUP`.
        if self.degraded_to_direct_by_guard
            && !snapshot.select_target.eq_ignore_ascii_case("DIRECT")
        {
            self.degraded_to_direct_by_guard = false;
            self.consecutive_recovery_rounds = 0;
        }
        if self
            .pinned_backup_by_guard
            .as_deref()
            .is_some_and(|pinned| pinned != snapshot.select_target)
        {
            self.pinned_backup_by_guard = None;
            self.consecutive_recovery_rounds = 0;
            self.last_switch_at = None;
            self.last_departed_relay = None;
            self.last_switch_was_restore = false;
        }

        let cooldown_elapsed = self.is_cooldown_elapsed(now);
        // Check the FULL union of reachable auto-pool members (`lb_members ∪ fallback_order`):
        // in hybrid two-layer LB + secondary-protocol fallback pools, releasing a healthy pin
        // hands full control to `PREACCEL_FALLBACK_GROUP`, so ANY inhibited member in EITHER the
        // nested LB group OR the outer fallback list could carry traffic on a brief jitter.
        // If `PREACCEL_FALLBACK_GROUP.all` includes LB yet its member list failed to expand
        // (`fallback_lb_unexpanded`), treat the pool as potentially inhibited ONLY for unpin
        // (`fail_closed_if_unexpanded = true`), never blocking emergency DIRECT escape.
        let auto_pool_has_inhibited_member = |fail_closed_if_unexpanded: bool| -> bool {
            if inhibited_return_relay_names.is_empty() {
                return false;
            }
            if fail_closed_if_unexpanded && fallback_lb_unexpanded {
                return true;
            }
            let has_explicit_union = !lb_members.is_empty() || !fallback_order.is_empty();
            if has_explicit_union {
                lb_members
                    .iter()
                    .chain(fallback_order.iter())
                    .any(|name| inhibited_return_relay_names.contains(name))
            } else {
                snapshot
                    .samples
                    .iter()
                    .any(|s| inhibited_return_relay_names.contains(&s.proxy_name))
            }
        };

        // Case 1: Entry currently points to `DIRECT`.
        if snapshot.select_target.eq_ignore_ascii_case("DIRECT") {
            self.consecutive_high_latency_rounds = 0;
            if !self.degraded_to_direct_by_guard {
                // Respect explicit manual `DIRECT` selection.
                return PreAccelGuardDecision::Hold;
            }
            let best_healthy = pick_fastest_backup(&snapshot.samples, None, None, true);
            let best_any = best_healthy
                .or_else(|| pick_fastest_backup(&snapshot.samples, None, None, false));
            let Some(recovered) = best_any else {
                self.consecutive_recovery_rounds = 0;
                return PreAccelGuardDecision::Hold;
            };
            if !cooldown_elapsed {
                return PreAccelGuardDecision::Hold;
            }

            let recovered_ms = recovered.live_delay_ms.unwrap_or(1);
            // If `PREACCEL_FALLBACK_GROUP` itself is pointing to an unhealthy/degraded relay while
            // a clean fast relay is already back online, switch straight to the clean relay.
            if let Some(ref fb_now) = snapshot.fallback_group_now
                && let Some(fb_sample) = snapshot.samples.iter().find(|s| &s.proxy_name == fb_now)
            {
                if is_live_sample_faulty(fb_sample) || fb_sample.low_down_debouncing {
                    // Two-tier DIRECT recovery: when auto-pool head is faulty/debouncing, prefer a
                    // clean backup NOT currently under return inhibition; fall back to all samples
                    // only if every clean candidate is inhibited so DIRECT never locks.
                    let picked = pick_preferred_backup_with_inhibit(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(fb_now.as_str()),
                        Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
                        true,
                        inhibited_return_relay_names,
                    )
                    .cloned();
                    if let Some(clean_fast) = picked {
                        let to_ms = clean_fast.live_delay_ms.unwrap_or(1);
                        let to_name = clean_fast.proxy_name;
                        self.degraded_to_direct_by_guard = false;
                        self.pinned_backup_by_guard = Some(to_name.clone());
                        self.last_switch_at = Some(now);
                        self.last_departed_relay = None;
                        self.last_switch_was_restore = false;
                        self.consecutive_recovery_rounds = 0;
                        return PreAccelGuardDecision::SwitchToBackup {
                            from_target: "DIRECT".to_string(),
                            to_relay: to_name,
                            to_relay_delay_ms: to_ms,
                            reason: format!(
                                "国内中转已恢复可达（自动池首选中转「{fb_now}」仍异常，先切至健康备线）"
                            ),
                            inhibit_global_return: false,
                        };
                    }
                }
                // Symmetric protection with Subcase 3d & `cross_cloud::eligible_replacement`:
                // only pin `fb_now` directly when it is genuinely clean (<60ms, non-degraded,
                // non-debouncing) while a higher-priority relay is still faulty; if `fb_now` is
                // debouncing or >=60ms and no clean backup exists, fall through to
                // `RestoreAutoFallback` so we cleanly exit DIRECT without deadlocking in
                // `check_switch_destination`.
                if !fallback_is_lb
                    && !is_live_sample_faulty(fb_sample)
                    && !fb_sample.low_down_debouncing
                    && !inhibited_return_relay_names.contains(fb_now)
                    && has_higher_priority_faulty_relay(snapshot, fallback_order, fb_now)
                    && let Some(fb_ms) = fb_sample
                        .live_delay_ms
                        .filter(|&ms| ms < PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS)
                {
                    let to_name = fb_now.clone();
                    self.degraded_to_direct_by_guard = false;
                    self.pinned_backup_by_guard = Some(to_name.clone());
                    self.last_switch_at = Some(now);
                    self.last_departed_relay = None;
                    self.last_switch_was_restore = false;
                    self.consecutive_recovery_rounds = 0;
                    return PreAccelGuardDecision::SwitchToBackup {
                        from_target: "DIRECT".to_string(),
                        to_relay: to_name,
                        to_relay_delay_ms: fb_ms,
                        reason: "国内中转已恢复可达（更高顺位主中转仍故障，先锁定健康备线防止回弹）"
                            .to_string(),
                        inhibit_global_return: false,
                    };
                }
            }

            // When Mihomo's internal `PREACCEL_FALLBACK_GROUP` is STILL parked on `DIRECT`
            // (`fallback_inner_is_direct`), do NOT hand outer selection back to `fallback` (which
            // would trap traffic on `PREACCEL_FALLBACK_GROUP -> DIRECT`!). Pin the recovered clean
            // relay directly first, and let Subcase 3d restore `fallback` smoothly once Mihomo's
            // internal probe catches up and leaves `DIRECT`.
            if fallback_inner_is_direct {
                let picked = backup_priority_order
                    .iter()
                    .filter_map(|name| snapshot.samples.iter().find(|s| &s.proxy_name == name))
                    .chain(snapshot.samples.iter())
                    .find(|s| {
                        !inhibited_return_relay_names.contains(&s.proxy_name)
                            && !is_live_sample_faulty(s)
                            && !s.low_down_debouncing
                            && !self.is_relay_e2e_blackholed(&s.proxy_name, now)
                            && s.live_delay_ms
                                .is_some_and(|ms| ms < PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS)
                    })
                    .unwrap_or(recovered);
                let to_ms = picked.live_delay_ms.unwrap_or(1);
                let to_name = picked.proxy_name.clone();
                self.degraded_to_direct_by_guard = false;
                self.pinned_backup_by_guard = Some(to_name.clone());
                self.last_switch_at = Some(now);
                self.last_departed_relay = None;
                self.last_switch_was_restore = false;
                self.consecutive_recovery_rounds = 0;
                return PreAccelGuardDecision::SwitchToBackup {
                    from_target: "DIRECT".to_string(),
                    to_relay: to_name,
                    to_relay_delay_ms: to_ms,
                    reason: "国内中转已恢复可达（自动双活池内层仍停留在 DIRECT，先直切健康中转避免滞留直连）"
                        .to_string(),
                    inhibit_global_return: false,
                };
            }

            // When the auto fallback/LB pool contains any relay currently under return inhibition,
            // prefer pinning a clean uninhibited backup directly instead of releasing the whole
            // pool (if every healthy relay is inhibited, fall through so DIRECT never deadlocks).
            if auto_pool_has_inhibited_member(false) {
                let uninhibited_clean = backup_priority_order
                    .iter()
                    .filter_map(|name| snapshot.samples.iter().find(|s| &s.proxy_name == name))
                    .chain(snapshot.samples.iter())
                    .find(|s| {
                        !inhibited_return_relay_names.contains(&s.proxy_name)
                            && !is_live_sample_faulty(s)
                            && !s.low_down_debouncing
                            && !self.is_relay_e2e_blackholed(&s.proxy_name, now)
                            && s.live_delay_ms
                                .is_some_and(|ms| ms < PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS)
                    });
                if let Some(clean) = uninhibited_clean {
                    let to_ms = clean.live_delay_ms.unwrap_or(1);
                    let to_name = clean.proxy_name.clone();
                    self.degraded_to_direct_by_guard = false;
                    self.pinned_backup_by_guard = Some(to_name.clone());
                    self.last_switch_at = Some(now);
                    self.last_departed_relay = None;
                    self.last_switch_was_restore = false;
                    self.consecutive_recovery_rounds = 0;
                    return PreAccelGuardDecision::SwitchToBackup {
                        from_target: "DIRECT".to_string(),
                        to_relay: to_name,
                        to_relay_delay_ms: to_ms,
                        reason: "国内中转已恢复可达（自动池含回切抑制中转，先锁定未受抑健康备线）"
                            .to_string(),
                        inhibit_global_return: false,
                    };
                }
            }

            self.degraded_to_direct_by_guard = false;
            self.pinned_backup_by_guard = None;
            self.last_switch_at = Some(now);
            self.last_departed_relay = None;
            self.last_switch_was_restore = true;
            self.consecutive_recovery_rounds = 0;
            return PreAccelGuardDecision::RestoreAutoFallback {
                from_target: "DIRECT".to_string(),
                recovered_relay: recovered.proxy_name.clone(),
                recovered_delay_ms: recovered_ms,
                reason: "临时 DIRECT 保通期间检测到国内中转恢复可达且已过冷却窗".to_string(),
            };
        }

        // Case 2: Total relay pool outage -> immediately degrade to `DIRECT` to keep internet alive.
        if snapshot.samples.iter().all(|s| s.live_delay_ms.is_none()) {
            self.consecutive_high_latency_rounds = 0;
            self.consecutive_recovery_rounds = 0;
            self.degraded_to_direct_by_guard = true;
            self.pinned_backup_by_guard = None;
            self.last_switch_at = Some(now);
            self.last_departed_relay = None;
            self.last_switch_was_restore = false;
            return PreAccelGuardDecision::DegradeToDirect {
                from_target: snapshot.select_target.clone(),
                reason: format!(
                    "全部 {} 条已启用国内中转实时 204 探活均超时或无响应",
                    snapshot.samples.len()
                ),
            };
        }

        // Case 3: Active relay inspection (at least one enabled relay is reachable).
        let Some(active_name) = snapshot.effective_relay_name.as_deref() else {
            // Escape `PREACCEL_FALLBACK_GROUP -> DIRECT` inner-fallback deadlock: when outer
            // selector is on `PREACCEL_FALLBACK_GROUP`, inner fallback is STILL confirmed `DIRECT`,
            // yet at least one domestic relay already probes reachable, pin a healthy relay
            // directly instead of stalling forever in `Hold`!
            if snapshot.select_target == PREACCEL_FALLBACK_GROUP
                && !fallback_is_lb
                && fallback_inner_is_direct
                && (cooldown_elapsed
                    || self.pending_degraded_direct_teardown
                    || self.last_switch_was_restore)
            {
                let picked = backup_priority_order
                    .iter()
                    .filter_map(|name| snapshot.samples.iter().find(|s| &s.proxy_name == name))
                    .chain(snapshot.samples.iter())
                    .find(|s| {
                        !inhibited_return_relay_names.contains(&s.proxy_name)
                            && !is_live_sample_faulty(s)
                            && !s.low_down_debouncing
                            && !self.is_relay_e2e_blackholed(&s.proxy_name, now)
                            && s.live_delay_ms
                                .is_some_and(|ms| ms < PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS)
                    })
                    .or_else(|| pick_fastest_backup(&snapshot.samples, None, None, true))
                    .or_else(|| pick_fastest_backup(&snapshot.samples, None, None, false));
                if let Some(target) = picked {
                    let to_ms = target.live_delay_ms.unwrap_or(1);
                    let to_name = target.proxy_name.clone();
                    self.degraded_to_direct_by_guard = false;
                    self.pinned_backup_by_guard = Some(to_name.clone());
                    self.last_switch_at = Some(now);
                    self.last_departed_relay = None;
                    self.last_switch_was_restore = false;
                    self.consecutive_recovery_rounds = 0;
                    self.consecutive_high_latency_rounds = 0;
                    return PreAccelGuardDecision::SwitchToBackup {
                        from_target: "DIRECT".to_string(),
                        to_relay: to_name,
                        to_relay_delay_ms: to_ms,
                        reason: "检测到「自动双活」内层仍停留在 DIRECT 但国内中转已恢复可达，立即直切健康中转脱离直连滞留"
                            .to_string(),
                        inhibit_global_return: false,
                    };
                }
            }
            return PreAccelGuardDecision::Hold;
        };

        if self.tracked_active_relay.as_deref() != Some(active_name) {
            self.tracked_active_relay = Some(active_name.to_string());
            self.consecutive_high_latency_rounds = 0;
        }

        let active_sample = snapshot
            .samples
            .iter()
            .find(|s| s.proxy_name == active_name);

        // Subcase 3a: Active relay live probe failed (timeout / 0ms).
        let Some(active_ms) = active_sample.and_then(|s| s.live_delay_ms) else {
            self.consecutive_high_latency_rounds = 0;
            self.consecutive_recovery_rounds = 0;
            let emergency_third_relay_only = !cooldown_elapsed && !self.last_switch_was_restore;
            let target = if emergency_third_relay_only {
                let avoid_departed = self.last_departed_relay.as_deref();
                pick_preferred_backup_excluding_two_with_inhibit(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    avoid_departed,
                    None,
                    true,
                    inhibited_return_relay_names,
                )
                .or_else(|| {
                    pick_preferred_backup_excluding_two_with_inhibit(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        avoid_departed,
                        None,
                        false,
                        inhibited_return_relay_names,
                    )
                })
            } else {
                pick_preferred_backup_with_inhibit(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    None,
                    true,
                    inhibited_return_relay_names,
                )
                .or_else(|| {
                    pick_preferred_backup_with_inhibit(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        None,
                        false,
                        inhibited_return_relay_names,
                    )
                })
                .or_else(|| {
                    pick_preferred_blackhole_rescue_with_inhibit(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        inhibited_return_relay_names,
                    )
                })
            };
            let Some(target) = target else {
                return PreAccelGuardDecision::Hold;
            };
            let to_name = target.proxy_name.clone();
            let to_ms = target.live_delay_ms.unwrap_or(1);
            if !require_verified_backup {
                self.clear_relay_e2e_blackhole(&to_name);
            }
            self.pinned_backup_by_guard = Some(to_name.clone());
            self.degraded_to_direct_by_guard = false;
            self.last_switch_at = Some(now);
            self.last_departed_relay = Some(active_name.to_string());
            self.last_switch_was_restore = false;
            return PreAccelGuardDecision::SwitchToBackup {
                from_target: active_name.to_string(),
                to_relay: to_name,
                to_relay_delay_ms: to_ms,
                reason: format!("当前在用中转「{active_name}」实时 204 探活失败（超时/0ms）"),
                inhibit_global_return: false,
            };
        };

        // Subcase 3a-e2e: Active relay flashed green on single-hop domestic 204, yet isolated A/B
        // E2E verification confirmed it is blackholing traffic while a healthy backup forwards.
        if active_sample
            .is_some_and(|s| s.e2e_blackhole || self.is_relay_e2e_blackholed(&s.proxy_name, now))
        {
            if !require_verified_backup {
                self.e2e_blackholed_relays
                    .entry(active_name.to_string())
                    .or_insert((None, now));
            }
            self.consecutive_high_latency_rounds = 0;
            self.consecutive_recovery_rounds = 0;
            let emergency_third_relay_only = !cooldown_elapsed && !self.last_switch_was_restore;
            let target = if require_verified_backup {
                let has_regular_backup = snapshot.samples.iter().any(|sample| {
                    sample.proxy_name != active_name
                        && sample.live_delay_ms.is_some()
                        && !sample.e2e_blackhole
                        && cross_cloud::backup_allowed(self, &sample.proxy_name, now)
                });
                verified_backup.and_then(|name| {
                    if name == active_name {
                        return None;
                    }
                    let sample = snapshot.samples.iter().find(|sample| {
                        sample.proxy_name == name && sample.live_delay_ms.is_some()
                    })?;
                    let regular_ok = !sample.e2e_blackhole && cross_cloud::backup_allowed(self, name, now);
                    let rescue_ok = !emergency_third_relay_only && !has_regular_backup;
                    (regular_ok || rescue_ok).then_some(sample)
                })
            } else if emergency_third_relay_only {
                let avoid_departed = self.last_departed_relay.as_deref();
                pick_preferred_backup_excluding_two_with_inhibit(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    avoid_departed,
                    None,
                    true,
                    inhibited_return_relay_names,
                )
                .or_else(|| {
                    pick_preferred_backup_excluding_two_with_inhibit(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        avoid_departed,
                        None,
                        false,
                        inhibited_return_relay_names,
                    )
                })
            } else {
                pick_preferred_backup_with_inhibit(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    None,
                    true,
                    inhibited_return_relay_names,
                )
                .or_else(|| {
                    pick_preferred_backup_with_inhibit(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        None,
                        false,
                        inhibited_return_relay_names,
                    )
                })
                .or_else(|| {
                    pick_preferred_blackhole_rescue_with_inhibit(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        inhibited_return_relay_names,
                    )
                })
            };
            let Some(target) = target else {
                return PreAccelGuardDecision::Hold;
            };
            let to_name = target.proxy_name.clone();
            let to_ms = target.live_delay_ms.unwrap_or(1);
            if !require_verified_backup {
                self.clear_relay_e2e_blackhole(&to_name);
            }
            self.pinned_backup_by_guard = Some(to_name.clone());
            self.degraded_to_direct_by_guard = false;
            self.last_switch_at = Some(now);
            self.last_departed_relay = Some(active_name.to_string());
            self.last_switch_was_restore = false;
            return PreAccelGuardDecision::SwitchToBackup {
                from_target: active_name.to_string(),
                to_relay: to_name,
                to_relay_delay_ms: to_ms,
                reason: format!(
                    "当前在用中转「{active_name}」单跳 204 假绿（{active_ms} ms）但经现役出口实时 E2E 探活黑洞，对照备线 E2E 正常，立即熔断切备"
                ),
                inhibit_global_return: false,
            };
        }

        // Subcase 3b: Active relay live latency >= 120ms for 2 consecutive rounds while a healthy
        // non-degraded backup measures < 60ms.
        if active_ms >= PREACCEL_GUARD_HIGH_LATENCY_MS {
            self.consecutive_recovery_rounds = 0;
            self.consecutive_high_latency_rounds =
                self.consecutive_high_latency_rounds.saturating_add(1);
            if self.consecutive_high_latency_rounds < PREACCEL_GUARD_HIGH_LATENCY_ROUNDS {
                return PreAccelGuardDecision::Hold;
            }
            let Some(target) = pick_preferred_backup_with_inhibit(
                &snapshot.samples,
                backup_priority_order,
                Some(active_name),
                Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
                true,
                inhibited_return_relay_names,
            ) else {
                return PreAccelGuardDecision::Hold;
            };
            if !cooldown_elapsed && !self.last_switch_was_restore {
                return PreAccelGuardDecision::Hold;
            }
            let rounds = self.consecutive_high_latency_rounds;
            let to_name = target.proxy_name.clone();
            let to_ms = target.live_delay_ms.unwrap_or(1);
            self.consecutive_high_latency_rounds = 0;
            self.pinned_backup_by_guard = Some(to_name.clone());
            self.degraded_to_direct_by_guard = false;
            self.last_switch_at = Some(now);
            self.last_departed_relay = Some(active_name.to_string());
            self.last_switch_was_restore = false;
            return PreAccelGuardDecision::SwitchToBackup {
                from_target: active_name.to_string(),
                to_relay: to_name,
                to_relay_delay_ms: to_ms,
                reason: format!(
                    "当前在用中转「{active_name}」连续 {rounds} 轮高延迟（实测 {active_ms} ms >= {PREACCEL_GUARD_HIGH_LATENCY_MS} ms），同池存在低延迟健康备线"
                ),
                inhibit_global_return: true,
            };
        }

        // Active relay live latency is healthy (< 120ms).
        self.consecutive_high_latency_rounds = 0;

        // Subcase 3c: Active relay has low 204 RTT (green light) yet is flagged throughput-degraded
        // (e.g. 19.1ms RTT with 0.7 Mbps collapse) while a healthy non-degraded < 60ms backup exists.
        // Symmetric with Subcase 3a / 3a-e2e: during the 120s anti-ping-pong cooldown, NEVER bounce
        // back to `last_departed_relay`, yet allow immediate escape onto an uninvolved 3rd healthy
        // < 60ms backup so a newly audited slow backup (e.g. 90s post-failover audit) exits promptly.
        if active_sample.is_some_and(|s| s.throughput_degraded) {
            self.consecutive_recovery_rounds = 0;
            if suppress_subcase_3c_blind_switch {
                return PreAccelGuardDecision::Hold;
            }
            let emergency_third_relay_only = !cooldown_elapsed && !self.last_switch_was_restore;
            let target = if emergency_third_relay_only {
                let avoid_departed = self.last_departed_relay.as_deref();
                pick_preferred_backup_excluding_two_with_inhibit(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    avoid_departed,
                    Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
                    true,
                    inhibited_return_relay_names,
                )
            } else {
                pick_preferred_backup_with_inhibit(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
                    true,
                    inhibited_return_relay_names,
                )
            };
            if let Some(target) = target {
                let to_name = target.proxy_name.clone();
                let to_ms = target.live_delay_ms.unwrap_or(1);
                self.pinned_backup_by_guard = Some(to_name.clone());
                self.degraded_to_direct_by_guard = false;
                self.last_switch_at = Some(now);
                self.last_departed_relay = Some(active_name.to_string());
                self.last_switch_was_restore = false;
                return PreAccelGuardDecision::SwitchToBackup {
                    from_target: active_name.to_string(),
                    to_relay: to_name,
                    to_relay_delay_ms: to_ms,
                    reason: format!(
                        "当前在用中转「{active_name}」虽 204 延迟正常（{active_ms} ms）但实测吞吐已跌穿劣化，自动切至未劣化健康备线"
                    ),
                    inhibit_global_return: false,
                };
            }
            return PreAccelGuardDecision::Hold;
        }

        // Subcase 3d-pre: Outer `PREACCEL_SELECT_GROUP` is still pointed at `PREACCEL_FALLBACK_GROUP`,
        // while Mihomo's internal `fallback` group has already moved traffic onto a lower-priority
        // concrete healthy relay (`!fallback_is_lb`, `active_idx > 0` in actual fallback ordering).
        // Immediately pin that healthy relay on `PREACCEL_SELECT_GROUP` with anti-ping-pong
        // cooldown to stop Mihomo's internal probe from bouncing back to a flapping primary relay.
        let pin_allowed_by_cooldown = cooldown_elapsed
            || self.last_switch_was_restore
            || self.last_departed_relay.as_deref() != Some(active_name);
        if !fallback_is_lb
            && snapshot.select_target == PREACCEL_FALLBACK_GROUP
            && snapshot.fallback_group_now.as_deref() == Some(active_name)
            && !is_control_proxy_entry(active_name)
            && pin_allowed_by_cooldown
            && let Some(active_idx) = fallback_priority_index(snapshot, fallback_order, active_name)
            && active_idx > 0
        {
            let prev_clean = self
                .last_observed_actual_relay
                .as_deref()
                .map(str::trim)
                .filter(|prev| !is_control_proxy_entry(prev));
            let departed_trigger: Option<(String, bool)> = match prev_clean {
                // Steady state: already observed running on `active_name` — NEVER re-pin!
                Some(prev_name) if prev_name == active_name => None,
                // Observed transition `prev_name -> active_name`: only pin when `prev_name` sits
                // at a strictly higher priority (`prev_idx < active_idx`) in Mihomo `fallback`.
                Some(prev_name) => {
                    let prev_idx = fallback_priority_index(snapshot, fallback_order, prev_name);
                    if prev_idx.is_some_and(|p| p < active_idx) {
                        let prev_faulty = snapshot
                            .samples
                            .iter()
                            .find(|s| s.proxy_name == prev_name)
                            .is_some_and(is_live_sample_faulty);
                        Some((prev_name.to_string(), prev_faulty))
                    } else {
                        None
                    }
                }
                // True first observation after startup/reset: if Mihomo fallback is already on a
                // lower-priority backup (`active_idx > 0`) while a strictly higher-priority relay
                // in `fallback_order[..active_idx]` probes faulty, pin immediately.
                None => find_first_faulty_higher_priority_relay(snapshot, fallback_order, active_idx)
                    .map(|name| (name, true)),
            };

            if let Some((departed_name, departed_faulty)) = departed_trigger {
                if !departed_faulty && recent_full_speed_pair {
                    tracing::info!(
                        departed = %departed_name,
                        active = %active_name,
                        "preaccel guard vetoed Subcase 3d-pre pin: both domestic relays passed same-batch bidirectional full-speed check within 45s and departed relay is healthy"
                    );
                    return PreAccelGuardDecision::Hold;
                }
                let to_name = active_name.to_string();
                self.pinned_backup_by_guard = Some(to_name.clone());
                self.degraded_to_direct_by_guard = false;
                self.consecutive_recovery_rounds = 0;
                self.last_switch_at = Some(now);
                self.last_departed_relay = Some(departed_name.clone());
                self.last_switch_was_restore = false;
                let reason = if departed_faulty {
                    format!(
                        "检测到「{PREACCEL_FALLBACK_GROUP}」已切离故障/劣化中转「{departed_name}」，立即锁定健康备线防止秒级回弹"
                    )
                } else {
                    format!(
                        "检测到「{PREACCEL_FALLBACK_GROUP}」刚将高优中转「{departed_name}」降级切至备线，立即锁定健康备线防止半残闪绿回弹"
                    )
                };
                return PreAccelGuardDecision::SwitchToBackup {
                    from_target: departed_name,
                    to_relay: to_name,
                    to_relay_delay_ms: active_ms,
                    reason,
                    inhibit_global_return: false,
                };
            }
        }

        // Subcase 3d: Currently pinned on a healthy backup by the guard — smoothly restore
        // `PREACCEL_FALLBACK_GROUP` once cooldown (>= 120s) has elapsed and the fallback pool's
        // live head proves consistently healthy (< 60ms, non-degraded) for 2 consecutive rounds.
        // In non-LB mode, stay pinned while `fallback_group_now` is still on the same pinned
        // backup AND a strictly higher-priority relay in `fallback_order` remains faulty,
        // avoiding premature unpin -> rebound churn. In LB mode, `fallback_group_now` already
        // represents the worst LB member so `< 60ms` proves the whole LB pool is healthy.
        if self.pinned_backup_by_guard.as_deref() == Some(snapshot.select_target.as_str()) {
            if !cooldown_elapsed {
                self.consecutive_recovery_rounds = 0;
                return PreAccelGuardDecision::Hold;
            }
            let pinned_name = snapshot.select_target.as_str();
            let higher_priority_still_faulty = !fallback_is_lb
                && (has_higher_priority_faulty_relay(snapshot, fallback_order, pinned_name)
                    || fallback_priority_index(snapshot, fallback_order, pinned_name).is_some_and(
                        |idx| {
                            let higher: Vec<&str> = if !fallback_order.is_empty() {
                                fallback_order
                                    .iter()
                                    .take(idx)
                                    .map(String::as_str)
                                    .collect()
                            } else {
                                snapshot
                                    .samples
                                    .iter()
                                    .take(idx)
                                    .map(|s| s.proxy_name.as_str())
                                    .collect()
                            };
                            higher.into_iter().any(|name| {
                                self.is_relay_e2e_blackholed(name, now)
                                    || inhibited_return_relay_names.contains(name)
                                    || snapshot.samples.iter().any(|s| {
                                        s.proxy_name == name && s.low_down_debouncing
                                    })
                            })
                        },
                    ));
            let pool_inhibited = auto_pool_has_inhibited_member(true);
            let lb_pool_blackholed = fallback_is_lb
                && if !lb_members.is_empty() {
                    lb_members
                        .iter()
                        .any(|name| self.is_relay_e2e_blackholed(name, now))
                } else {
                    snapshot
                        .samples
                        .iter()
                        .any(|s| s.e2e_blackhole || self.is_relay_e2e_blackholed(&s.proxy_name, now))
                };
            let fb_healthy = if fallback_lb_unexpanded || pool_inhibited || lb_pool_blackholed {
                None
            } else {
                snapshot
                    .fallback_group_now
                    .as_deref()
                    .filter(|fb_name| !(*fb_name == pinned_name && higher_priority_still_faulty))
                    .and_then(|fb_name| snapshot.samples.iter().find(|s| s.proxy_name == fb_name))
                    .and_then(|s| {
                        let ms = s.live_delay_ms?;
                        if !s.throughput_degraded
                            && !s.low_down_debouncing
                            && !s.e2e_blackhole
                            && !self.is_relay_e2e_blackholed(&s.proxy_name, now)
                            && !inhibited_return_relay_names.contains(&s.proxy_name)
                            && ms < PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS
                        {
                            Some((s.proxy_name.clone(), ms))
                        } else {
                            None
                        }
                    })
            };
            if let Some((fb_name, fb_ms)) = fb_healthy {
                self.consecutive_recovery_rounds =
                    self.consecutive_recovery_rounds.saturating_add(1);
                if self.consecutive_recovery_rounds >= PREACCEL_GUARD_RECOVERY_ROUNDS {
                    let from_target = snapshot.select_target.clone();
                    self.pinned_backup_by_guard = None;
                    self.consecutive_recovery_rounds = 0;
                    self.last_switch_at = Some(now);
                    self.last_departed_relay = None;
                    self.last_switch_was_restore = true;
                    return PreAccelGuardDecision::RestoreAutoFallback {
                        from_target,
                        recovered_relay: fb_name,
                        recovered_delay_ms: fb_ms,
                        reason: format!(
                            "已过 {cooldown}s 防乒乓冷却且「{PREACCEL_FALLBACK_GROUP}」连续 {rounds} 轮实测健康",
                            cooldown = PREACCEL_GUARD_SWITCH_COOLDOWN.as_secs(),
                            rounds = PREACCEL_GUARD_RECOVERY_ROUNDS,
                        ),
                    };
                }
            } else {
                self.consecutive_recovery_rounds = 0;
            }
        }

        PreAccelGuardDecision::Hold
    }
}

fn fallback_priority_index(
    snapshot: &PreAccelGuardSnapshot,
    fallback_order: &[String],
    relay_name: &str,
) -> Option<usize> {
    if !fallback_order.is_empty() {
        fallback_order.iter().position(|n| n == relay_name)
    } else {
        snapshot.samples.iter().position(|s| s.proxy_name == relay_name)
    }
}

fn find_first_faulty_higher_priority_relay(
    snapshot: &PreAccelGuardSnapshot,
    fallback_order: &[String],
    target_idx: usize,
) -> Option<String> {
    if !fallback_order.is_empty() {
        fallback_order.iter().take(target_idx).find_map(|name| {
            if is_control_proxy_entry(name) {
                return None;
            }
            snapshot
                .samples
                .iter()
                .find(|s| s.proxy_name == *name && is_live_sample_faulty(s))
                .map(|s| s.proxy_name.clone())
        })
    } else {
        snapshot
            .samples
            .iter()
            .take(target_idx)
            .find(|s| !is_control_proxy_entry(&s.proxy_name) && is_live_sample_faulty(s))
            .map(|s| s.proxy_name.clone())
    }
}

fn has_higher_priority_faulty_relay(
    snapshot: &PreAccelGuardSnapshot,
    fallback_order: &[String],
    relay_name: &str,
) -> bool {
    fallback_priority_index(snapshot, fallback_order, relay_name)
        .is_some_and(|idx| find_first_faulty_higher_priority_relay(snapshot, fallback_order, idx).is_some())
}

/// Classify a domestic relay's live 204 RTT into coarse health tiers so healthy low-latency
/// relays (`< 60ms`) stay strictly ranked by user `priority` rather than getting hijacked by a
/// 0.6ms cross-city RTT difference on a lower-priority fallback relay, while genuinely sluggish
/// (`60..120ms`) or high-latency (`>= 120ms`) relays still yield to healthy `< 60ms` alternatives.
pub(super) fn relay_live_delay_tier(live_delay_ms: Option<u64>) -> u8 {
    match live_delay_ms {
        Some(ms) if ms < PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS => 0,
        Some(ms) if ms < PREACCEL_GUARD_HIGH_LATENCY_MS => 1,
        Some(_) => 2,
        None => 3,
    }
}

fn priority_rank_in_order(
    proxy_name: &str,
    priority_order: &[String],
    samples: &[RelayLiveSample],
) -> usize {
    if !priority_order.is_empty() {
        priority_order
            .iter()
            .position(|name| name == proxy_name)
            .unwrap_or(usize::MAX)
    } else {
        samples
            .iter()
            .position(|s| s.proxy_name == proxy_name)
            .unwrap_or(usize::MAX)
    }
}

/// Shared backup eligibility predicate ensuring `pick_preferred_backup`, `pick_fastest_backup`,
/// and `cross_cloud::eligible_replacement` never drift on exclusion/health/latency bounds.
pub(super) fn is_sample_eligible_backup(
    s: &RelayLiveSample,
    exclude_a: Option<&str>,
    exclude_b: Option<&str>,
    max_delay_exclusive_ms: Option<u64>,
    require_not_throughput_degraded: bool,
) -> bool {
    is_sample_eligible_backup_with_blackhole_rescue(
        s,
        exclude_a,
        exclude_b,
        max_delay_exclusive_ms,
        require_not_throughput_degraded,
        false,
    )
}

pub(super) fn is_sample_eligible_backup_with_blackhole_rescue(
    s: &RelayLiveSample,
    exclude_a: Option<&str>,
    exclude_b: Option<&str>,
    max_delay_exclusive_ms: Option<u64>,
    require_not_throughput_degraded: bool,
    allow_blackhole_rescue: bool,
) -> bool {
    if exclude_a.is_some_and(|ex| ex == s.proxy_name)
        || exclude_b.is_some_and(|ex| ex == s.proxy_name)
    {
        return false;
    }
    if s.e2e_blackhole && !allow_blackhole_rescue {
        return false;
    }
    if require_not_throughput_degraded && (s.throughput_degraded || s.low_down_debouncing) {
        return false;
    }
    let Some(ms) = s.live_delay_ms else {
        return false;
    };
    max_delay_exclusive_ms.is_none_or(|limit| ms < limit)
}

fn relay_has_any_persisted_quality_metric(relay: &PreAccelRelay) -> bool {
    [
        relay.last_up_mbps,
        relay.last_mbps,
        relay.last_down_mbps,
        relay.last_direct_up_mbps,
        relay.last_direct_down_mbps,
        relay.last_probe_ms,
    ]
    .into_iter()
    .flatten()
    .any(|v| v.is_finite() && v > 0.0)
}

pub(super) fn sample_health_tier(sample: &RelayLiveSample) -> u8 {
    if sample.throughput_degraded {
        2
    } else if sample.low_down_debouncing {
        1
    } else {
        0
    }
}

/// Single-source backup relay comparator shared by `verify_ordinary`, `check_switch_destination`,
/// and `evaluate_with_e2e_backup` (strict total order — guaranteed transitive for Rust 1.81+
/// driftsort even when `relay_lookup` omits a stale Mihomo proxy name):
/// 1. Throughput health tier: clean healthy (0) < low-down debouncing (1) < throughput-degraded (2).
/// 2. Healthy live latency tier (`< 60ms` < `60..120ms` < `>= 120ms` < `None`).
/// 3. Active DB-registered relays (`Some`) strictly precede stale/unlisted names (`None`):
///    - `(Some(lr), Some(rr))`: strictly follow `cmp_healthy_relays` (`priority ASC` first; equal
///      priorities with no persisted DB metrics tie-break by current live RTT before `id ASC`).
///    - `(None, None)`: follow `priority_order` (or `samples` order).
/// 4. Tie-break by live RTT ASC, then `proxy_name ASC`.
pub(super) fn compare_backup_relay_samples(
    left: &RelayLiveSample,
    right: &RelayLiveSample,
    relay_lookup: &HashMap<String, &PreAccelRelay>,
    priority_order: &[String],
    samples: &[RelayLiveSample],
) -> std::cmp::Ordering {
    sample_health_tier(left)
        .cmp(&sample_health_tier(right))
        .then_with(|| {
            relay_live_delay_tier(left.live_delay_ms)
                .cmp(&relay_live_delay_tier(right.live_delay_ms))
        })
        .then_with(|| {
            match (
                relay_lookup.get(&left.proxy_name).copied(),
                relay_lookup.get(&right.proxy_name).copied(),
            ) {
                (Some(lr), Some(rr)) => {
                    // Strict total order across equal-priority measured vs unmeasured relays:
                    // 1. `priority ASC`;
                    // 2. Measured relays (with any persisted quality metric) strictly precede
                    //    unmeasured relays (`false < true`);
                    // 3. Within measured relays: delegate to `cmp_healthy_relays` (strict total order);
                    // 4. Within unmeasured relays: tie (`Equal`) so live 204 RTT breaks ties ahead
                    //    of proxy_name without ANY 3-element transitivity cycle!
                    let l_unmeasured = !relay_has_any_persisted_quality_metric(lr);
                    let r_unmeasured = !relay_has_any_persisted_quality_metric(rr);
                    lr.priority
                        .cmp(&rr.priority)
                        .then_with(|| l_unmeasured.cmp(&r_unmeasured))
                        .then_with(|| {
                            if l_unmeasured && r_unmeasured {
                                std::cmp::Ordering::Equal
                            } else {
                                cmp_healthy_relays(lr, rr)
                            }
                        })
                }
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => priority_rank_in_order(&left.proxy_name, priority_order, samples)
                    .cmp(&priority_rank_in_order(
                        &right.proxy_name,
                        priority_order,
                        samples,
                    )),
            }
        })
        .then_with(|| {
            left.live_delay_ms
                .unwrap_or(u64::MAX)
                .cmp(&right.live_delay_ms.unwrap_or(u64::MAX))
        })
        .then_with(|| left.proxy_name.cmp(&right.proxy_name))
}

/// Backup relay comparator with return-inhibition priority: uninhibited relays always sort ahead
/// of relays under active global (`"*"`) or per-exit return inhibition, while inhibited relays
/// remain at the tail so 2-relay pools (or pools where every remaining backup is inhibited) still
/// retain an escape path without deadlocking.
#[cfg(test)]
pub(super) fn compare_backup_relay_samples_with_inhibit(
    left: &RelayLiveSample,
    right: &RelayLiveSample,
    relay_lookup: &HashMap<String, &PreAccelRelay>,
    priority_order: &[String],
    samples: &[RelayLiveSample],
    inhibited_return_relay_names: &HashSet<String>,
) -> std::cmp::Ordering {
    compare_backup_relay_samples_with_inhibit_and_host(
        left,
        right,
        relay_lookup,
        priority_order,
        samples,
        inhibited_return_relay_names,
        None,
    )
}

/// Backup relay comparator adding cross-physical-host preference on top of return-inhibition and
/// health/latency tiers: when failing over away from `departed_host_key` (e.g. a degraded Hangzhou
/// host), healthy uninhibited backups on a DIFFERENT physical host (e.g. Shanghai) strictly rank
/// ahead of same-host secondary protocols so single-city/host outages cut across clouds first.
pub(super) fn compare_backup_relay_samples_with_inhibit_and_host(
    left: &RelayLiveSample,
    right: &RelayLiveSample,
    relay_lookup: &HashMap<String, &PreAccelRelay>,
    priority_order: &[String],
    samples: &[RelayLiveSample],
    inhibited_return_relay_names: &HashSet<String>,
    departed_host_key: Option<&str>,
) -> std::cmp::Ordering {
    let same_host = |proxy_name: &str| -> bool {
        departed_host_key
            .filter(|k| !k.is_empty())
            .is_some_and(|k| {
                relay_lookup
                    .get(proxy_name)
                    .is_some_and(|r| normalize_relay_host_key(&r.server) == k)
            })
    };
    inhibited_return_relay_names
        .contains(&left.proxy_name)
        .cmp(&inhibited_return_relay_names.contains(&right.proxy_name))
        .then_with(|| sample_health_tier(left).cmp(&sample_health_tier(right)))
        .then_with(|| {
            relay_live_delay_tier(left.live_delay_ms)
                .cmp(&relay_live_delay_tier(right.live_delay_ms))
        })
        .then_with(|| same_host(&left.proxy_name).cmp(&same_host(&right.proxy_name)))
        .then_with(|| {
            compare_backup_relay_samples(left, right, relay_lookup, priority_order, samples)
        })
}

#[cfg(test)]
fn pick_preferred_backup<'a>(
    samples: &'a [RelayLiveSample],
    priority_order: &[String],
    exclude_name: Option<&str>,
    max_delay_exclusive_ms: Option<u64>,
    require_not_throughput_degraded: bool,
) -> Option<&'a RelayLiveSample> {
    let empty = HashSet::new();
    pick_preferred_backup_with_inhibit(
        samples,
        priority_order,
        exclude_name,
        max_delay_exclusive_ms,
        require_not_throughput_degraded,
        &empty,
    )
}

fn pick_preferred_backup_with_inhibit<'a>(
    samples: &'a [RelayLiveSample],
    priority_order: &[String],
    exclude_name: Option<&str>,
    max_delay_exclusive_ms: Option<u64>,
    require_not_throughput_degraded: bool,
    inhibited_return_relay_names: &HashSet<String>,
) -> Option<&'a RelayLiveSample> {
    pick_preferred_backup_excluding_two_with_inhibit(
        samples,
        priority_order,
        exclude_name,
        None,
        max_delay_exclusive_ms,
        require_not_throughput_degraded,
        inhibited_return_relay_names,
    )
}

#[allow(clippy::too_many_arguments)]
fn pick_preferred_backup_excluding_two_with_inhibit<'a>(
    samples: &'a [RelayLiveSample],
    priority_order: &[String],
    exclude_a: Option<&str>,
    exclude_b: Option<&str>,
    max_delay_exclusive_ms: Option<u64>,
    require_not_throughput_degraded: bool,
    inhibited_return_relay_names: &HashSet<String>,
) -> Option<&'a RelayLiveSample> {
    let best_matching = |skip_inhibited: bool| {
        samples
            .iter()
            .filter(|s| {
                (!skip_inhibited || !inhibited_return_relay_names.contains(&s.proxy_name))
                    && is_sample_eligible_backup(
                        s,
                        exclude_a,
                        exclude_b,
                        max_delay_exclusive_ms,
                        require_not_throughput_degraded,
                    )
            })
            .min_by(|a, b| {
                sample_health_tier(a)
                    .cmp(&sample_health_tier(b))
                    .then_with(|| {
                        relay_live_delay_tier(a.live_delay_ms)
                            .cmp(&relay_live_delay_tier(b.live_delay_ms))
                    })
                    .then_with(|| {
                        priority_rank_in_order(&a.proxy_name, priority_order, samples)
                            .cmp(&priority_rank_in_order(&b.proxy_name, priority_order, samples))
                    })
                    .then_with(|| {
                        a.live_delay_ms
                            .unwrap_or(u64::MAX)
                            .cmp(&b.live_delay_ms.unwrap_or(u64::MAX))
                    })
                    .then_with(|| a.proxy_name.cmp(&b.proxy_name))
            })
    };
    if !inhibited_return_relay_names.is_empty()
        && let Some(uninhibited) = best_matching(true)
    {
        return Some(uninhibited);
    }
    best_matching(false)
}

/// Last-resort emergency rescue selector used ONLY when the active relay is hard-failed/blackholed,
/// the 120s anti-ping-pong cooldown has elapsed, and zero non-blackholed backups exist (e.g. a
/// 2-relay pool where the standby relay's prior 10m E2E blackhole TTL has not yet expired).
/// Real ticks still require live dual-source E2E verification (`check_switch_destination`) before
/// committing any switch.
fn pick_preferred_blackhole_rescue_with_inhibit<'a>(
    samples: &'a [RelayLiveSample],
    priority_order: &[String],
    exclude_a: Option<&str>,
    inhibited_return_relay_names: &HashSet<String>,
) -> Option<&'a RelayLiveSample> {
    let best_matching = |skip_inhibited: bool| {
        samples
            .iter()
            .filter(|s| {
                (!skip_inhibited || !inhibited_return_relay_names.contains(&s.proxy_name))
                    && is_sample_eligible_backup_with_blackhole_rescue(
                        s,
                        exclude_a,
                        None,
                        None,
                        false,
                        true,
                    )
            })
            .min_by(|a, b| {
                sample_health_tier(a)
                    .cmp(&sample_health_tier(b))
                    .then_with(|| {
                        relay_live_delay_tier(a.live_delay_ms)
                            .cmp(&relay_live_delay_tier(b.live_delay_ms))
                    })
                    .then_with(|| {
                        priority_rank_in_order(&a.proxy_name, priority_order, samples)
                            .cmp(&priority_rank_in_order(&b.proxy_name, priority_order, samples))
                    })
                    .then_with(|| {
                        a.live_delay_ms
                            .unwrap_or(u64::MAX)
                            .cmp(&b.live_delay_ms.unwrap_or(u64::MAX))
                    })
                    .then_with(|| a.proxy_name.cmp(&b.proxy_name))
            })
    };
    if !inhibited_return_relay_names.is_empty()
        && let Some(uninhibited) = best_matching(true)
    {
        return Some(uninhibited);
    }
    best_matching(false)
}

fn pick_fastest_backup<'a>(
    samples: &'a [RelayLiveSample],
    exclude_name: Option<&str>,
    max_delay_exclusive_ms: Option<u64>,
    require_not_throughput_degraded: bool,
) -> Option<&'a RelayLiveSample> {
    pick_fastest_backup_excluding_two(
        samples,
        exclude_name,
        None,
        max_delay_exclusive_ms,
        require_not_throughput_degraded,
    )
}

fn pick_fastest_backup_excluding_two<'a>(
    samples: &'a [RelayLiveSample],
    exclude_a: Option<&str>,
    exclude_b: Option<&str>,
    max_delay_exclusive_ms: Option<u64>,
    require_not_throughput_degraded: bool,
) -> Option<&'a RelayLiveSample> {
    samples
        .iter()
        .filter(|s| {
            is_sample_eligible_backup(
                s,
                exclude_a,
                exclude_b,
                max_delay_exclusive_ms,
                require_not_throughput_degraded,
            )
        })
        .min_by(|a, b| {
            sample_health_tier(a)
                .cmp(&sample_health_tier(b))
                .then_with(|| {
                    a.live_delay_ms
                        .unwrap_or(u64::MAX)
                        .cmp(&b.live_delay_ms.unwrap_or(u64::MAX))
                })
                .then_with(|| a.proxy_name.cmp(&b.proxy_name))
        })
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
fn record_preaccel_guard_check_timestamps(
    guard_state: &mut PreAccelGuardState,
    has_pending_storms: bool,
    has_relay_dial_alerts: bool,
    has_health_recheck_request: bool,
    suspect_e2e_due: bool,
    suspect_e2e_completed: bool,
    e2e_ab_skipped_busy: bool,
    probe_done_at: Instant,
) {
    record_preaccel_guard_check_timestamps_with_wave(
        guard_state,
        has_pending_storms,
        has_relay_dial_alerts,
        has_health_recheck_request,
        suspect_e2e_due,
        suspect_e2e_completed,
        false,
        e2e_ab_skipped_busy,
        probe_done_at,
    );
}

#[allow(clippy::too_many_arguments)]
fn record_preaccel_guard_check_timestamps_with_wave(
    guard_state: &mut PreAccelGuardState,
    has_pending_storms: bool,
    has_relay_dial_alerts: bool,
    has_health_recheck_request: bool,
    suspect_e2e_due: bool,
    suspect_e2e_completed: bool,
    has_due_wave_ticket: bool,
    e2e_ab_skipped_busy: bool,
    probe_done_at: Instant,
) {
    if suspect_e2e_completed {
        guard_state.last_suspect_e2e_check_at = Some(probe_done_at);
    }
    if has_pending_storms {
        guard_state.last_storm_check_at = Some(probe_done_at);
    }
    if has_relay_dial_alerts && !e2e_ab_skipped_busy {
        guard_state.last_relay_dial_check_at = Some(probe_done_at);
    }
    let routine_tick = !has_pending_storms
        && !has_relay_dial_alerts
        && !has_health_recheck_request
        && !suspect_e2e_due
        && !has_due_wave_ticket;
    let routine_overdue = !(has_relay_dial_alerts && e2e_ab_skipped_busy)
        && guard_state.last_check_at.is_none_or(|prev| {
            probe_done_at.saturating_duration_since(prev) >= PREACCEL_GUARD_CHECK_INTERVAL
        });
    if routine_tick || routine_overdue {
        guard_state.last_check_at = Some(probe_done_at);
    }
}

/// Pure cadence gate deciding whether the domestic pre-acceleration guard should run on this tick,
/// keeping routine (45s), storm (10s), live relay-dial (10s), suspect-E2E (180s), and immediate
/// post-benchmark health recheck cadences independently throttled so a non-active relay dial
/// warning never starves a genuine group session storm and widespread L1 timeouts never cause
/// probe storms.
#[allow(clippy::too_many_arguments)]
pub(crate) fn should_run_preaccel_guard_check_with_signals(
    preaccel_enabled: bool,
    auto_failover: bool,
    has_pending_storms: bool,
    has_relay_dial_alerts: bool,
    has_suspect_e2e_request: bool,
    has_health_recheck_request: bool,
    high_throughput: bool,
    degraded_to_direct: bool,
    last_routine_check_at: Option<Instant>,
    last_storm_check_at: Option<Instant>,
    last_relay_dial_check_at: Option<Instant>,
    last_suspect_e2e_check_at: Option<Instant>,
    now: Instant,
) -> bool {
    if !preaccel_enabled || !auto_failover {
        return false;
    }
    if has_health_recheck_request {
        return true;
    }
    if has_pending_storms
        && last_storm_check_at.is_none_or(|prev| {
            now.saturating_duration_since(prev) >= PREACCEL_GUARD_STORM_MIN_INTERVAL
        })
    {
        return true;
    }
    if has_relay_dial_alerts
        && last_relay_dial_check_at.is_none_or(|prev| {
            now.saturating_duration_since(prev) >= PREACCEL_GUARD_STORM_MIN_INTERVAL
        })
    {
        return true;
    }
    if has_suspect_e2e_request && !high_throughput {
        if last_suspect_e2e_check_at.is_none_or(|prev| {
            now.saturating_duration_since(prev) >= PREACCEL_GUARD_SUSPECT_E2E_MIN_INTERVAL
        }) {
            return true;
        }
    }
    if high_throughput && !degraded_to_direct {
        return false;
    }
    last_routine_check_at.is_none_or(|prev| {
        now.saturating_duration_since(prev) >= PREACCEL_GUARD_CHECK_INTERVAL
    })
}

/// Backward-compatible cadence gate delegating to [`should_run_preaccel_guard_check_with_signals`].
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn should_run_preaccel_guard_check_with_relay_dial(
    preaccel_enabled: bool,
    auto_failover: bool,
    has_pending_storms: bool,
    has_relay_dial_alerts: bool,
    high_throughput: bool,
    degraded_to_direct: bool,
    last_routine_check_at: Option<Instant>,
    last_storm_check_at: Option<Instant>,
    last_relay_dial_check_at: Option<Instant>,
    now: Instant,
) -> bool {
    should_run_preaccel_guard_check_with_signals(
        preaccel_enabled,
        auto_failover,
        has_pending_storms,
        has_relay_dial_alerts,
        false,
        false,
        high_throughput,
        degraded_to_direct,
        last_routine_check_at,
        last_storm_check_at,
        last_relay_dial_check_at,
        None,
        now,
    )
}

/// Backward-compatible cadence gate delegating to [`should_run_preaccel_guard_check_with_relay_dial`].
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn should_run_preaccel_guard_check_split(
    preaccel_enabled: bool,
    auto_failover: bool,
    has_pending_storms: bool,
    high_throughput: bool,
    degraded_to_direct: bool,
    last_routine_check_at: Option<Instant>,
    last_storm_check_at: Option<Instant>,
    now: Instant,
) -> bool {
    should_run_preaccel_guard_check_with_relay_dial(
        preaccel_enabled,
        auto_failover,
        has_pending_storms,
        false,
        high_throughput,
        degraded_to_direct,
        last_routine_check_at,
        last_storm_check_at,
        None,
        now,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn should_run_preaccel_guard_check(
    preaccel_enabled: bool,
    auto_failover: bool,
    has_pending_storms: bool,
    high_throughput: bool,
    degraded_to_direct: bool,
    last_check_at: Option<Instant>,
    now: Instant,
) -> bool {
    should_run_preaccel_guard_check_split(
        preaccel_enabled,
        auto_failover,
        has_pending_storms,
        high_throughput,
        degraded_to_direct,
        last_check_at,
        last_check_at,
        now,
    )
}

/// Select the worst-health member inside a multi-cloud `load-balance` group as the effective
/// inspection target so any dead or congested LB member triggers timely failover.
pub(crate) fn pick_worst_lb_member_name(
    lb_member_names: &[String],
    samples: &[RelayLiveSample],
) -> Option<String> {
    let mut worst: Option<(&str, u8, u64)> = None;
    for member in lb_member_names {
        let Some(sample) = samples.iter().find(|s| &s.proxy_name == member) else {
            continue;
        };
        // Higher severity rank wins: 3 = dead/e2e-blackhole, 2 = high-latency, 1 = throughput-degraded, 0 = healthy.
        let (rank, delay) = if sample.e2e_blackhole {
            (3u8, u64::MAX)
        } else {
            match sample.live_delay_ms {
                None => (3u8, u64::MAX),
                Some(ms) if ms >= PREACCEL_GUARD_HIGH_LATENCY_MS => (2u8, ms),
                Some(ms) if sample.throughput_degraded => (1u8, ms),
                Some(ms) => (0u8, ms),
            }
        };
        let is_worse = match worst {
            None => true,
            Some((prev_name, prev_rank, prev_delay)) => {
                (rank, delay, prev_name) > (prev_rank, prev_delay, member.as_str())
            }
        };
        if is_worse {
            worst = Some((member.as_str(), rank, delay));
        }
    }
    worst.map(|(name, _, _)| name.to_string())
}

/// Authoritative reverse lookup from compiled Mihomo proxy name back to persisted `PreAccelRelay`
/// (delegating directly to `catcloud_core::preaccel::generator` so controller URL sanitization
/// always stays in lockstep with compiled `runtime.yaml`).
fn build_compiled_relay_lookup<'a>(
    enabled_relays_sorted: &'a [PreAccelRelay],
) -> HashMap<String, &'a PreAccelRelay> {
    let id_to_name = catcloud_core::preaccel::generator::build_compiled_relay_id_to_proxy_name(
        enabled_relays_sorted,
    );
    let mut out: HashMap<String, &'a PreAccelRelay> =
        HashMap::with_capacity(enabled_relays_sorted.len());
    for relay in enabled_relays_sorted {
        if let Some(compiled_name) = id_to_name.get(&relay.id) {
            out.insert(compiled_name.clone(), relay);
        }
    }
    out
}

fn is_control_proxy_entry(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("DIRECT")
        || trimmed.eq_ignore_ascii_case("REJECT")
        || trimmed.eq_ignore_ascii_case("PASS")
        || is_preaccel_dialer_target(trimmed)
}

fn is_drainable_faulty_relay_target(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed == PREACCEL_DEGRADED_DIRECT_TOKEN || !is_control_proxy_entry(trimmed)
}

/// Collect compiled relay names currently backing per-host affinity groups that are live-healthy
/// (or unprobed this tick and therefore not proven faulty), so global primary-relay switches never
/// sever healthy per-host affinity connections.
pub(crate) fn collect_healthy_affinity_relay_names(
    samples: &[RelayLiveSample],
    affinity_relay_names: &HashSet<String>,
) -> HashSet<String> {
    let mut healthy = HashSet::new();
    for raw_name in affinity_relay_names {
        let name = raw_name.trim();
        if is_control_proxy_entry(name) {
            continue;
        }
        match samples.iter().find(|s| s.proxy_name == name) {
            Some(sample) => {
                if sample
                    .live_delay_ms
                    .is_some_and(|ms| ms < PREACCEL_GUARD_HIGH_LATENCY_MS)
                {
                    healthy.insert(name.to_string());
                }
            }
            // Relay was not sampled in this bounded tick (e.g. beyond `MAX_RELAYS_PROBED_PER_TICK`):
            // conservatively protect it rather than severing unverified affinity sessions.
            None => {
                healthy.insert(name.to_string());
            }
        }
    }
    healthy
}

/// Deterministically select active Mihomo connection IDs traversing `faulty_relay_names` while
/// strictly protecting bare `DIRECT`, control/affinity group names, `keep_relay_name`, AND any
/// live connection routed through a per-host affinity group (`PREACCEL_AFFINITY_GROUP_PREFIX`)
/// over a currently healthy affinity relay.
///
/// When `faulty_relay_names` explicitly includes [`PREACCEL_DEGRADED_DIRECT_TOKEN`], also selects
/// overseas tunnels trapped on degraded `DIRECT` fallback through `PREACCEL_SELECT_GROUP` or
/// `PREACCEL_FALLBACK_GROUP` (`is_preaccel_degraded_direct_chain`) while NEVER matching ordinary
/// domestic `DIRECT` rules.
pub(crate) fn select_guard_zombie_connection_ids(
    connections: &[ActiveConnection],
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
) -> Vec<String> {
    let keep = keep_relay_name
        .map(str::trim)
        .filter(|s| !is_control_proxy_entry(s));
    let drain_degraded_direct = faulty_relay_names
        .iter()
        .any(|name| name.trim() == PREACCEL_DEGRADED_DIRECT_TOKEN);
    let faulty_set: HashSet<&str> = faulty_relay_names
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|name| {
            *name != PREACCEL_DEGRADED_DIRECT_TOKEN
                && !is_control_proxy_entry(name)
                && Some(*name) != keep
        })
        .collect();
    if faulty_set.is_empty() && !drain_degraded_direct {
        return Vec::new();
    }

    let mut seen_ids: HashSet<&str> = HashSet::new();
    let mut ids: Vec<String> = Vec::new();
    for conn in connections {
        let id = conn.id.trim();
        if id.is_empty() {
            continue;
        }
        if let Some(keep_name) = keep
            && conn.chains.iter().any(|c| c.trim() == keep_name)
        {
            continue;
        }
        let uses_affinity_group = conn
            .chains
            .iter()
            .any(|c| c.trim().starts_with(PREACCEL_AFFINITY_GROUP_PREFIX));
        if uses_affinity_group
            && conn
                .chains
                .iter()
                .any(|c| healthy_affinity_relays.contains(c.trim()))
        {
            continue;
        }
        let matches_faulty_relay = !faulty_set.is_empty()
            && conn
                .chains
                .iter()
                .any(|c| faulty_set.contains(c.trim()));
        let matches_degraded_direct =
            drain_degraded_direct && is_preaccel_degraded_direct_chain(&conn.chains);
        if (matches_faulty_relay || matches_degraded_direct) && seen_ids.insert(id) {
            ids.push(id.to_string());
        }
    }
    ids
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DrainGuardOutcome {
    closed: usize,
    /// Number of closed connections attributable to concrete faulty relays (excluding
    /// `PREACCEL_DEGRADED_DIRECT_TOKEN`-only tunnels).
    closed_concrete: usize,
    /// Number of closed global-chain connections (`cross_cloud::global_drain_chain`) belonging
    /// specifically to the current/immediately-departed global faulty relays (`global_scope_relays`),
    /// preventing side-relay or affinity-only cleanups from falsely upgrading to global
    /// `MitigatedFaultyRelay`.
    closed_global_concrete: usize,
    /// True ONLY when at least one concrete faulty relay passed the live routing-version & grace
    /// fence and was inspected/attempted without controller failure.
    authorized_concrete_attempt: bool,
    /// True when any concrete faulty relay experienced controller list/close error or shutdown
    /// interruption and was re-armed for retry.
    had_concrete_error: bool,
    /// True when a `PREACCEL_DEGRADED_DIRECT_TOKEN` teardown experienced controller list/close
    /// error or shutdown interruption (so `pending_degraded_direct_teardown` remains armed).
    had_direct_error: bool,
    /// True when draining was aborted because `expected_ver` became stale or shutdown began
    /// (distinct from legitimate smooth-return grace skips so callers can distinguish version
    /// aborts from clean empty/grace outcomes and re-queue still-current session debt!).
    aborted_by_version_or_shutdown: bool,
    /// True ONLY when `PREACCEL_DEGRADED_DIRECT_TOKEN` positively passed the live controller &
    /// version fence and completed without errors or skips (never false-clearing on version shift).
    settled_degraded_direct: bool,
    /// Concrete faulty relays that passed the fence and settled cleanly without errors/skips
    /// (allowing callers to retire their obsolete departed grace windows).
    settled_concrete_relays: Vec<String>,
}

/// Determine whether a delayed user/CLI pin-clear signal `(req_seq, req_session_id)` is strictly
/// newer than the guard's currently held local automatic ownership `(guard_seq, guard_session)`.
///
/// - Rejects any delayed clear whose monotonic sequence is `<= guard_seq` (same-session or earlier
///   signal arriving after a newer automatic DIRECT/pin commitment);
/// - Rejects any non-zero `req_session_id` strictly older than `guard_session` (cross-session
///   delayed clear after a core restart);
/// - Accepts every genuine newer manual selection (`req_seq > guard_seq` and current/newer session)
///   so user choices immediately take precedence and are never overridden.
fn should_clear_guard_local_ownership(
    req_seq: u64,
    req_session_id: u64,
    guard_ownership_seq: u64,
    guard_ownership_session_id: u64,
) -> bool {
    req_seq > guard_ownership_seq
        && (req_session_id == 0 || req_session_id >= guard_ownership_session_id)
}

/// Select the bounded domestic 204 probe window across large relay pools
/// (`> MAX_RELAYS_PROBED_PER_TICK`) during automatic `DIRECT` recovery, rotating strictly by
/// `domestic_cursor` so every tail candidate beyond slot 8 is guaranteed coverage across ticks.
fn select_direct_recovery_domestic_window(
    all_concrete_relays: &[String],
    in_direct_recovery_sampling: bool,
    domestic_cursor: usize,
) -> Vec<String> {
    if in_direct_recovery_sampling && all_concrete_relays.len() > MAX_RELAYS_PROBED_PER_TICK {
        let n = all_concrete_relays.len();
        let start = domestic_cursor
            .saturating_mul(MAX_RELAYS_PROBED_PER_TICK)
            % n;
        (0..MAX_RELAYS_PROBED_PER_TICK)
            .map(|i| all_concrete_relays[(start + i) % n].clone())
            .collect()
    } else {
        all_concrete_relays
            .iter()
            .take(MAX_RELAYS_PROBED_PER_TICK)
            .cloned()
            .collect()
    }
}

/// Structured single-pass zombie drain outcome carrying a sticky `version_aborted` flag so an
/// in-flight `begin_routing_transition()` that later completes as `RoutingUpdate::Unchanged` (ABA
/// without version increment) can NEVER masquerade as a clean settled drain and drop hard debt.
struct CloseZombiePassOutcome {
    closed: usize,
    closed_concrete: usize,
    closed_global_concrete: usize,
    grace_or_version_skipped: HashSet<String>,
    close_error_unsettled: HashSet<String>,
    authorized_concrete: bool,
    version_aborted: bool,
}

#[allow(clippy::too_many_arguments)]
async fn close_guard_zombie_connections_once(
    st: &AppState,
    effective_faulty: &[String],
    keep: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    already_closed: &mut HashSet<String>,
    global_only: bool,
    hold_grace_guard: Option<(
        crate::commands::TopologyVersion,
        u64,
        &HashMap<String, Option<Instant>>,
    )>,
    global_scope_relays: Option<&HashSet<String>>,
) -> CloseZombiePassOutcome {
    let mut grace_or_version_skipped: HashSet<String> = HashSet::new();
    let mut close_error_unsettled: HashSet<String> = HashSet::new();
    let snapshot = match tokio::time::timeout(Duration::from_secs(3), st.adapter.list_connections())
        .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(err)) => {
            tracing::debug!("failed to list Mihomo connections for preaccel guard drain: {err}");
            for r in effective_faulty {
                close_error_unsettled.insert(r.clone());
            }
            return CloseZombiePassOutcome {
                closed: 0,
                closed_concrete: 0,
                closed_global_concrete: 0,
                grace_or_version_skipped,
                close_error_unsettled,
                authorized_concrete: false,
                version_aborted: false,
            };
        }
        Err(_) => {
            tracing::debug!("timed out listing Mihomo connections for preaccel guard drain");
            for r in effective_faulty {
                close_error_unsettled.insert(r.clone());
            }
            return CloseZombiePassOutcome {
                closed: 0,
                closed_concrete: 0,
                closed_global_concrete: 0,
                grace_or_version_skipped,
                close_error_unsettled,
                authorized_concrete: false,
                version_aborted: false,
            };
        }
    };

    // Re-check routing version & active smooth-return grace records AFTER `list_connections().await`
    // and again before EVERY delete chunk so a smooth return committed while listing connections
    // can NEVER have its healthy draining streams severed.
    // - `Some(None)`: live in-tick definitive hard fault (bypasses grace);
    // - `Some(Some(evidence_at))`: deferred hard-drain evidence (blocked by ANY unconfirmed
    //   reservation or confirmed grace created at/after `evidence_at`!);
    // - `None`: soft/ordinary candidate (blocked by ANY active grace).
    let filter_chunk_faulty = |base: &[String], skipped: &mut HashSet<String>| -> Option<Vec<String>> {
        let Some((expected_ver, expected_tseq, hard_override_cutoffs)) = hold_grace_guard else {
            return Some(base.to_vec());
        };
        if !st.is_routing_version_with_transition_seq(expected_ver, expected_tseq) {
            for r in base {
                skipped.insert(r.clone());
            }
            return None;
        }
        let now = Instant::now();
        let mut allowed = Vec::with_capacity(base.len());
        for name in base {
            let blocked_by_grace = if name.as_str() == PREACCEL_DEGRADED_DIRECT_TOKEN {
                false
            } else {
                match hard_override_cutoffs.get(name.as_str()) {
                    Some(None) => false,
                    Some(Some(evidence_at)) => st.has_concurrent_or_unconfirmed_grace_for_relay(
                        expected_ver.core_session_id,
                        name,
                        *evidence_at,
                        now,
                    ),
                    None => st.is_relay_protected_by_smooth_return_grace(
                        expected_ver.core_session_id,
                        name,
                        now,
                    ),
                }
            };
            if blocked_by_grace {
                skipped.insert(name.clone());
            } else {
                allowed.push(name.clone());
            }
        }
        Some(allowed)
    };

    let Some(live_faulty) = filter_chunk_faulty(effective_faulty, &mut grace_or_version_skipped)
    else {
        return CloseZombiePassOutcome {
            closed: 0,
            closed_concrete: 0,
            closed_global_concrete: 0,
            grace_or_version_skipped,
            close_error_unsettled,
            authorized_concrete: false,
            version_aborted: true,
        };
    };
    if live_faulty.is_empty() {
        return CloseZombiePassOutcome {
            closed: 0,
            closed_concrete: 0,
            closed_global_concrete: 0,
            grace_or_version_skipped,
            close_error_unsettled,
            authorized_concrete: false,
            version_aborted: false,
        };
    }

    let concrete_live_only: Vec<String> = live_faulty
        .iter()
        .filter(|name| name.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN)
        .cloned()
        .collect();
    let concrete_target_ids: HashSet<String> = if concrete_live_only.is_empty() {
        HashSet::new()
    } else {
        select_guard_zombie_connection_ids(
            &snapshot.connections,
            &concrete_live_only,
            keep,
            healthy_affinity_relays,
        )
        .into_iter()
        .collect()
    };
    let global_scope_concrete_target_ids: HashSet<String> = match global_scope_relays {
        Some(scope_set) if !scope_set.is_empty() => {
            let scoped_live: Vec<String> = concrete_live_only
                .iter()
                .filter(|name| scope_set.contains(name.as_str()))
                .cloned()
                .collect();
            if scoped_live.is_empty() {
                HashSet::new()
            } else {
                let global_conns: HashSet<&str> = snapshot
                    .connections
                    .iter()
                    .filter(|conn| cross_cloud::global_drain_chain(&conn.chains))
                    .map(|conn| conn.id.trim())
                    .collect();
                select_guard_zombie_connection_ids(
                    &snapshot.connections,
                    &scoped_live,
                    keep,
                    healthy_affinity_relays,
                )
                .into_iter()
                .filter(|id| global_conns.contains(id.as_str()))
                .collect()
            }
        }
        _ => HashSet::new(),
    };

    let mut target_ids: Vec<String> = select_guard_zombie_connection_ids(
        &snapshot.connections,
        &live_faulty,
        keep,
        healthy_affinity_relays,
    )
    .into_iter()
    .filter(|id| !already_closed.contains(id))
    .collect();
    if global_only {
        let scoped_ids: HashSet<&str> = snapshot.connections.iter()
            .filter(|conn| cross_cloud::global_drain_chain(&conn.chains))
            .map(|conn| conn.id.trim())
            .collect();
        target_ids.retain(|id| scoped_ids.contains(id.as_str()));
    }
    let initial_has_concrete = !concrete_live_only.is_empty();
    if target_ids.is_empty() {
        return CloseZombiePassOutcome {
            closed: 0,
            closed_concrete: 0,
            closed_global_concrete: 0,
            grace_or_version_skipped,
            close_error_unsettled,
            authorized_concrete: initial_has_concrete,
            version_aborted: false,
        };
    }

    st.suppress_planned_closes();
    let mut closed = 0usize;
    let mut closed_concrete = 0usize;
    let mut closed_global_concrete = 0usize;
    let mut authorized_concrete = false;
    let mut had_close_error = false;
    let mut remaining_faulty = live_faulty;
    let mut narrowed_allowed_ids: Option<HashSet<String>> = None;
    let mut version_aborted = false;
    for chunk in target_ids.chunks(8) {
        if st.shutting_down.load(Ordering::SeqCst) {
            version_aborted = true;
            for r in &remaining_faulty {
                close_error_unsettled.insert(r.clone());
            }
            break;
        }
        // Hold a short read guard on `preaccel_hold_drain_barrier` ONLY across filtering + this
        // single <=8 loopback DELETE chunk when `hold_grace_guard` is active.
        let _hold_barrier_guard = if hold_grace_guard.is_some() {
            Some(st.preaccel_hold_drain_barrier.read().await)
        } else {
            None
        };
        if st.shutting_down.load(Ordering::SeqCst) {
            version_aborted = true;
            for r in &remaining_faulty {
                close_error_unsettled.insert(r.clone());
            }
            break;
        }
        let Some(chunk_faulty) =
            filter_chunk_faulty(&remaining_faulty, &mut grace_or_version_skipped)
        else {
            version_aborted = true;
            break;
        };
        if hold_grace_guard.is_some() && chunk_faulty != remaining_faulty {
            remaining_faulty = chunk_faulty;
            if remaining_faulty.is_empty() {
                break;
            }
            narrowed_allowed_ids = Some(
                select_guard_zombie_connection_ids(
                    &snapshot.connections,
                    &remaining_faulty,
                    keep,
                    healthy_affinity_relays,
                )
                .into_iter()
                .collect(),
            );
        }
        let chunk_ids: Vec<String> = if let Some(ref allowed_ids) = narrowed_allowed_ids {
            chunk
                .iter()
                .filter(|id| allowed_ids.contains(id.as_str()))
                .cloned()
                .collect()
        } else {
            chunk.to_vec()
        };
        if chunk_ids.is_empty() {
            continue;
        }
        if chunk_ids.iter().any(|id| concrete_target_ids.contains(id)) {
            authorized_concrete = true;
        }
        let mut join_set = tokio::task::JoinSet::new();
        for id in &chunk_ids {
            let adapter_owned = st.adapter.clone();
            let conn_id = id.clone();
            join_set.spawn(async move {
                let res = adapter_owned
                    .close_connection_with_timeout(&conn_id, Duration::from_millis(2500))
                    .await;
                (conn_id, res)
            });
        }
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((conn_id, Ok(()))) => {
                    let is_concrete_conn = concrete_target_ids.contains(&conn_id);
                    let is_global_scope_conn = global_scope_concrete_target_ids.contains(&conn_id);
                    if already_closed.insert(conn_id) {
                        closed += 1;
                        if is_concrete_conn {
                            closed_concrete += 1;
                        }
                        if is_global_scope_conn {
                            closed_global_concrete += 1;
                        }
                    }
                }
                Ok((conn_id, Err(CatError::NotFound(_)))) => {
                    already_closed.insert(conn_id);
                }
                Ok((conn_id, Err(err))) => {
                    had_close_error = true;
                    tracing::debug!(
                        "failed to close zombie preaccel guard connection `{conn_id}`: {err}"
                    );
                }
                Err(join_err) => {
                    had_close_error = true;
                    tracing::debug!("zombie preaccel guard connection close task failed: {join_err}");
                }
            }
        }
        drop(_hold_barrier_guard);
    }
    if had_close_error {
        for r in &remaining_faulty {
            close_error_unsettled.insert(r.clone());
        }
    } else if !version_aborted
        && !st.shutting_down.load(Ordering::SeqCst)
        && remaining_faulty
            .iter()
            .any(|r| r.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN)
    {
        // Mixed batches (e.g. degraded-DIRECT connections + a 0-connection concrete relay) still
        // legally verified the concrete relay's clean empty sweep when no error/shutdown occurred.
        authorized_concrete = true;
    }
    CloseZombiePassOutcome {
        closed,
        closed_concrete,
        closed_global_concrete,
        grace_or_version_skipped,
        close_error_unsettled,
        authorized_concrete,
        version_aborted,
    }
}

#[allow(clippy::too_many_arguments)]
async fn drain_guard_zombie_connections_for_faulty_relays(
    st: &AppState,
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    context_label: &str,
    always_second_pass: bool,
    global_only: bool,
    departed_global_egresses: &[&str],
    hold_grace_guard: Option<(
        crate::commands::TopologyVersion,
        &HashMap<String, Option<Instant>>,
    )>,
    mut drained_degraded_relays: Option<&mut HashSet<String>>,
    global_scope_relays: Option<&HashSet<String>>,
) -> DrainGuardOutcome {
    let start_transition_seq = if let Some((expected_ver, _)) = hold_grace_guard {
        let Some(seq) = st.routing_transition_seq_if_current(expected_ver) else {
            return DrainGuardOutcome {
                aborted_by_version_or_shutdown: true,
                ..DrainGuardOutcome::default()
            };
        };
        seq
    } else {
        0
    };
    if !st.adapter.has_live_controller().await {
        if let Some(drained_set) = drained_degraded_relays.as_deref_mut() {
            for r in faulty_relay_names {
                drained_set.remove(r.trim());
            }
        }
        let had_concrete = faulty_relay_names
            .iter()
            .any(|r| r.trim() != PREACCEL_DEGRADED_DIRECT_TOKEN && !r.trim().is_empty());
        let had_direct = faulty_relay_names
            .iter()
            .any(|r| r.trim() == PREACCEL_DEGRADED_DIRECT_TOKEN);
        return DrainGuardOutcome {
            had_concrete_error: had_concrete,
            had_direct_error: had_direct,
            ..DrainGuardOutcome::default()
        };
    }
    enum LiveTargetFilter {
        Ready(Vec<String>),
        VersionInvalid,
    }
    let hold_grace_guard_with_tseq =
        hold_grace_guard.map(|(ver, cutoffs)| (ver, start_transition_seq, cutoffs));
    let filter_live_targets =
        |base: &[String], skipped_out: &mut HashSet<String>| -> LiveTargetFilter {
            if let Some((expected_ver, expected_tseq, hard_override_cutoffs)) =
                hold_grace_guard_with_tseq
            {
                if !st.is_routing_version_with_transition_seq(expected_ver, expected_tseq) {
                    for r in base {
                        skipped_out.insert(r.clone());
                    }
                    return LiveTargetFilter::VersionInvalid;
                }
                let now = Instant::now();
                let mut filtered = Vec::with_capacity(base.len());
                for name in base {
                    let blocked_by_grace = if name.as_str() == PREACCEL_DEGRADED_DIRECT_TOKEN {
                        false
                    } else {
                        match hard_override_cutoffs.get(name.as_str()) {
                            Some(None) => false,
                            Some(Some(evidence_at)) => st
                                .has_concurrent_or_unconfirmed_grace_for_relay(
                                    expected_ver.core_session_id,
                                    name,
                                    *evidence_at,
                                    now,
                                ),
                            None => st.is_relay_protected_by_smooth_return_grace(
                                expected_ver.core_session_id,
                                name,
                                now,
                            ),
                        }
                    };
                    if blocked_by_grace {
                        skipped_out.insert(name.clone());
                    } else {
                        filtered.push(name.clone());
                    }
                }
                LiveTargetFilter::Ready(filtered)
            } else {
                LiveTargetFilter::Ready(base.to_vec())
            }
        };
    let keep = keep_relay_name
        .map(str::trim)
        .filter(|s| !is_control_proxy_entry(s));
    let mut seen_names: HashSet<String> = HashSet::new();
    let base_faulty: Vec<String> = faulty_relay_names
        .iter()
        .map(|s| s.trim())
        .filter(|s| is_drainable_faulty_relay_target(s) && Some(*s) != keep)
        .filter(|s| seen_names.insert((*s).to_string()))
        .map(ToString::to_string)
        .collect();
    let mut grace_skipped_all: HashSet<String> = HashSet::new();
    let effective_faulty = match filter_live_targets(&base_faulty, &mut grace_skipped_all) {
        LiveTargetFilter::VersionInvalid => {
            if let Some(drained_set) = drained_degraded_relays.as_deref_mut() {
                for r in &grace_skipped_all {
                    drained_set.remove(r);
                }
            }
            return DrainGuardOutcome {
                aborted_by_version_or_shutdown: true,
                ..DrainGuardOutcome::default()
            };
        }
        LiveTargetFilter::Ready(list) => list,
    };
    if effective_faulty.is_empty() {
        if let Some(drained_set) = drained_degraded_relays.as_deref_mut() {
            for r in &grace_skipped_all {
                drained_set.remove(r);
            }
        }
        return DrainGuardOutcome::default();
    }

    let affected: HashSet<String> = effective_faulty.iter().cloned().collect();
    st.reset_relay_path_storms_with_departed_list(&affected, departed_global_egresses);
    st.suppress_planned_closes();
    let mut already_closed: HashSet<String> = HashSet::new();
    let first_outcome = close_guard_zombie_connections_once(
        st,
        &effective_faulty,
        keep,
        healthy_affinity_relays,
        &mut already_closed,
        global_only,
        hold_grace_guard_with_tseq,
        global_scope_relays,
    )
    .await;
    let first_pass = first_outcome.closed;
    let first_concrete = first_outcome.closed_concrete;
    let first_global_concrete = first_outcome.closed_global_concrete;
    grace_skipped_all.extend(first_outcome.grace_or_version_skipped);
    let mut final_error_unsettled = first_outcome.close_error_unsettled;
    let mut authorized_concrete_attempt = first_outcome.authorized_concrete;
    let mut sticky_version_or_shutdown_abort = first_outcome.version_aborted;
    let mut second_concrete = 0usize;
    let mut second_global_concrete = 0usize;
    let should_run_second_pass = !sticky_version_or_shutdown_abort
        && (first_pass > 0 || always_second_pass || !final_error_unsettled.is_empty());
    let second_pass = if should_run_second_pass {
        if st.shutting_down.load(Ordering::SeqCst) {
            sticky_version_or_shutdown_abort = true;
            for r in &effective_faulty {
                final_error_unsettled.insert(r.clone());
            }
            0
        } else {
            tokio::time::sleep(PREACCEL_GUARD_DRAIN_SECOND_PASS_DELAY).await;
            if st.shutting_down.load(Ordering::SeqCst) {
                sticky_version_or_shutdown_abort = true;
                for r in &effective_faulty {
                    final_error_unsettled.insert(r.clone());
                }
                0
            } else {
                // Strictly monotonic for grace/version skips (never re-entering a protected relay
                // if its grace expires between passes), while permitting pass-1 close errors to
                // retry cleanly in pass 2!
                let pass2_base: Vec<String> = effective_faulty
                    .iter()
                    .filter(|name| !grace_skipped_all.contains(name.as_str()))
                    .cloned()
                    .collect();
                match filter_live_targets(&pass2_base, &mut grace_skipped_all) {
                    LiveTargetFilter::VersionInvalid => {
                        sticky_version_or_shutdown_abort = true;
                        0
                    }
                    LiveTargetFilter::Ready(second_faulty) if !second_faulty.is_empty() => {
                        let second_outcome = close_guard_zombie_connections_once(
                            st,
                            &second_faulty,
                            keep,
                            healthy_affinity_relays,
                            &mut already_closed,
                            global_only,
                            hold_grace_guard_with_tseq,
                            global_scope_relays,
                        )
                        .await;
                        sticky_version_or_shutdown_abort |= second_outcome.version_aborted;
                        grace_skipped_all.extend(second_outcome.grace_or_version_skipped);
                        // Only relays still failing in pass 2 (or not retried) remain unsettled.
                        for retried in &second_faulty {
                            if !second_outcome.close_error_unsettled.contains(retried)
                                && !grace_skipped_all.contains(retried)
                            {
                                final_error_unsettled.remove(retried);
                            }
                        }
                        final_error_unsettled.extend(second_outcome.close_error_unsettled);
                        authorized_concrete_attempt |= second_outcome.authorized_concrete;
                        second_concrete = second_outcome.closed_concrete;
                        second_global_concrete = second_outcome.closed_global_concrete;
                        second_outcome.closed
                    }
                    LiveTargetFilter::Ready(_) => 0,
                }
            }
        }
    } else {
        0
    };
    // End-of-drain sticky version + atomic transition-sequence fence: if shutdown started,
    // routing became invalid at ANY chunk/pass point, OR ANY `begin_routing_transition()`
    // occurred between start and end (even a complete `RoutingUpdate::Unchanged` cycle), NEVER
    // report any target as settled!
    let end_version_invalid = sticky_version_or_shutdown_abort
        || st.shutting_down.load(Ordering::SeqCst)
        || hold_grace_guard.is_some_and(|(expected_ver, _)| {
            !st.is_routing_version_with_transition_seq(expected_ver, start_transition_seq)
        });
    if end_version_invalid {
        for r in &effective_faulty {
            final_error_unsettled.insert(r.clone());
        }
    }
    if let Some(drained_set) = drained_degraded_relays.as_deref_mut() {
        for r in grace_skipped_all.iter().chain(final_error_unsettled.iter()) {
            drained_set.remove(r);
        }
    }
    let closed = first_pass + second_pass;
    let closed_concrete = first_concrete + second_concrete;
    let closed_global_concrete = first_global_concrete + second_global_concrete;
    let had_concrete_error = final_error_unsettled
        .iter()
        .any(|r| r != PREACCEL_DEGRADED_DIRECT_TOKEN);
    let had_direct_error = final_error_unsettled
        .iter()
        .any(|r| r == PREACCEL_DEGRADED_DIRECT_TOKEN);
    let settled_degraded_direct = effective_faulty
        .iter()
        .any(|r| r == PREACCEL_DEGRADED_DIRECT_TOKEN)
        && !grace_skipped_all.contains(PREACCEL_DEGRADED_DIRECT_TOKEN)
        && !final_error_unsettled.contains(PREACCEL_DEGRADED_DIRECT_TOKEN);
    let settled_concrete_relays: Vec<String> = effective_faulty
        .iter()
        .filter(|r| {
            r.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN
                && !grace_skipped_all.contains(r.as_str())
                && !final_error_unsettled.contains(r.as_str())
        })
        .cloned()
        .collect();

    if closed > 0 {
        st.reset_relay_path_storms_with_departed_list(&affected, departed_global_egresses);
        let only_degraded_direct = effective_faulty
            .iter()
            .all(|name| name == PREACCEL_DEGRADED_DIRECT_TOKEN);
        let labels: Vec<&str> = effective_faulty
            .iter()
            .map(|name| format_preaccel_drain_target_label(name))
            .collect();
        if only_degraded_direct {
            st.log_app_event(
                "info",
                "国内提速",
                &format!(
                    "{context_label}（旧通道：{}），已清理临时降级直连残留隧道 {closed} 条",
                    labels.join("、")
                ),
            );
        } else {
            st.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "{context_label}（旧故障中转：{}），已断开旧故障中转残留连接 {closed} 条",
                    labels.join("、")
                ),
            );
        }
    }
    DrainGuardOutcome {
        closed,
        closed_concrete,
        closed_global_concrete,
        authorized_concrete_attempt,
        had_concrete_error,
        had_direct_error,
        aborted_by_version_or_shutdown: end_version_invalid,
        settled_degraded_direct,
        settled_concrete_relays,
    }
}

/// Return `true` when a relay's live probe sample indicates outage (timeout/0ms), confirmed
/// end-to-end blackhole, sustained high-latency degradation (`>= 120ms`), or persisted throughput
/// degradation.
/// Guard against degrading the whole domestic pre-accel pool to `DIRECT` when the active relay's
/// probe was `DomesticProbeOutcome::Unknown` (unconfirmed) OR when zero relays explicitly
/// confirmed failure while `Unknown` results exist.
fn should_block_degrade_to_direct_on_unknown(
    active_relay_name: Option<&str>,
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
) -> bool {
    if unknown_relays.is_empty() {
        return false;
    }
    if confirmed_failed.is_empty() {
        return true;
    }
    // Fail-closed when active relay identity is unreadable (`None`) while `Unknown` probes exist.
    active_relay_name.is_none_or(|name| unknown_relays.contains(name))
}

/// Positive per-relay fault predicate shared by `Hold`, `SwitchToBackup`, and `DegradeToDirect`
/// cleanup/storm-reset lists:
/// - `PREACCEL_DEGRADED_DIRECT_TOKEN` is always eligible (explicit degraded-direct drain);
/// - A concrete relay MUST have positive fault evidence (`confirmed_failed`, `e2e_blackhole`,
///   `throughput_degraded`, sustained high latency `>= 120ms`, OR a sampled `live_delay_ms == None`
///   that is NOT in `unknown_relays`). Unsampled relays and pure-`Unknown` relays are NEVER
///   attributed as faulty cleanup targets!
fn is_relay_confirmed_faulty_for_cleanup(
    name: &str,
    samples: &[RelayLiveSample],
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
) -> bool {
    if name == PREACCEL_DEGRADED_DIRECT_TOKEN {
        return true;
    }
    if confirmed_failed.contains(name) {
        return true;
    }
    samples.iter().any(|s| {
        s.proxy_name == name
            && (s.e2e_blackhole
                || s.throughput_degraded
                || s.live_delay_ms
                    .is_some_and(|ms| ms >= PREACCEL_GUARD_HIGH_LATENCY_MS)
                || (s.live_delay_ms.is_none() && !unknown_relays.contains(name)))
    })
}

/// Guard against degrading the whole domestic pre-accel pool to `DIRECT` when the active concrete
/// relay has NO positive fault evidence (e.g. absent from `samples` due to partial member view or
/// only `Unknown`), OR when active LB members are missing/unexpanded/not exhaustively proven faulty.
fn should_block_degrade_to_direct_without_active_fault(
    active_relay_name: Option<&str>,
    samples: &[RelayLiveSample],
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
) -> bool {
    match active_relay_name
        .map(str::trim)
        .filter(|n| !n.is_empty() && !is_control_proxy_entry(n))
    {
        Some(active) => {
            !is_relay_confirmed_faulty_for_cleanup(active, samples, confirmed_failed, unknown_relays)
        }
        None => {
            // In LB / unnamed-active mode, still require at least one positively confirmed fault
            // in `samples` before declaring the entire pool dead.
            !samples.iter().any(|s| {
                is_relay_confirmed_faulty_for_cleanup(
                    &s.proxy_name,
                    samples,
                    confirmed_failed,
                    unknown_relays,
                )
            })
        }
    }
}

/// Guard against degrading an active LB pool to `DIRECT` when the LB member list is unexpanded/empty
/// OR any active LB member lacks confirmed hard-failure evidence (e.g. unsampled #9+ member, pure
/// `Unknown`, or `Unknown` carrying only a historical soft `throughput_degraded` flag).
fn should_block_degrade_to_direct_for_active_lb(
    active_is_lb: bool,
    lb_members_valid: bool,
    lb_members: &[String],
    samples: &[RelayLiveSample],
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
) -> bool {
    if !active_is_lb {
        return false;
    }
    if !lb_members_valid || lb_members.is_empty() {
        return true;
    }
    lb_members.iter().any(|member| {
        if confirmed_failed.contains(member) {
            return false;
        }
        let Some(sample) = samples.iter().find(|s| s.proxy_name == *member) else {
            return true;
        };
        if sample.e2e_blackhole {
            return false;
        }
        // Only a confirmed live 204 outage (`live_delay_ms == None && !unknown`) proves an LB
        // member cannot carry traffic; `Unknown` (even with soft `throughput_degraded`) MUST block!
        !(sample.live_delay_ms.is_none() && !unknown_relays.contains(member))
    })
}

/// Guard against Subcase 3a force-switching away from an active concrete relay that lacks positive
/// fault evidence matching its branch:
/// - Unsampled active relay (absent from `samples` and not `confirmed_failed`) -> blocked;
/// - Subcase 3a (`live_delay_ms == None`) where the relay is in `unknown_relays` without
///   `confirmed_failed` or `e2e_blackhole` -> blocked even if it carries a historical soft
///   `throughput_degraded` flag (prevents Unknown 204 from bypassing Subcase 3c guardrails);
/// - Live-sampled branches (`3a-e2e` / `3b` / `3c`) and non-active sources (`DIRECT` recovery,
///   `3d-pre`) remain completely unaffected.
fn should_block_switch_to_backup_on_unknown(
    active_relay_name: Option<&str>,
    from_target: &str,
    samples: &[RelayLiveSample],
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
) -> bool {
    if active_relay_name != Some(from_target) {
        return false;
    }
    let Some(sample) = samples.iter().find(|s| s.proxy_name == from_target) else {
        return !confirmed_failed.contains(from_target);
    };
    if sample.live_delay_ms.is_none() {
        return unknown_relays.contains(from_target)
            && !confirmed_failed.contains(from_target)
            && !sample.e2e_blackhole;
    }
    !is_relay_confirmed_faulty_for_cleanup(
        from_target,
        samples,
        confirmed_failed,
        unknown_relays,
    )
}

/// Strip relays whose only missing delay came from `DomesticProbeOutcome::Unknown` or which were
/// not positively sampled as faulty from `Hold` / `SwitchToBackup` / `DegradeToDirect`
/// zombie-drain targets so an `Unknown` or unsampled relay can NEVER trigger `FaultyRelayObserved`
/// / `MitigatedFaultyRelay`, wipe global silent-drop books, or enter per-relay reset/drain lists.
fn filter_unconfirmed_unknown_hold_targets(
    raw_targets: Vec<String>,
    samples: &[RelayLiveSample],
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
    drained_degraded_relays: &mut HashSet<String>,
) -> Vec<String> {
    raw_targets
        .into_iter()
        .filter(|name| {
            let has_confirmed_fault = is_relay_confirmed_faulty_for_cleanup(
                name,
                samples,
                confirmed_failed,
                unknown_relays,
            );
            if !has_confirmed_fault {
                drained_degraded_relays.remove(name);
            }
            has_confirmed_fault
        })
        .collect()
}

pub(crate) fn is_live_sample_faulty(sample: &RelayLiveSample) -> bool {
    sample.live_delay_ms.is_none()
        || sample.e2e_blackhole
        || sample.throughput_degraded
        || sample
            .live_delay_ms
            .is_some_and(|ms| ms >= PREACCEL_GUARD_HIGH_LATENCY_MS)
}

/// Return `true` when `sample` is ONLY mildly throughput-degraded (live domestic 204 RTT is
/// healthy `< 120ms`, NOT an E2E blackhole, and NOT throughput-collapsed `< 1.0 Mbps`).
/// Departing from such a relay routes new dials onto the healthier backup while allowing live
/// healthy streams to drain gracefully under a smooth-return grace window.
pub(crate) fn is_live_sample_soft_throughput_only(sample: &RelayLiveSample) -> bool {
    sample.throughput_degraded
        && !sample.throughput_collapsed
        && !sample.e2e_blackhole
        && sample
            .live_delay_ms
            .is_some_and(|ms| ms < PREACCEL_GUARD_HIGH_LATENCY_MS)
}

/// Partition `SwitchToBackup` drain candidates into `(hard_drain_relays, soft_grace_relays)` using
/// the same positive hard-evidence gate as `ctrl.rs`:
/// - Only `PREACCEL_DEGRADED_DIRECT_TOKEN`, explicit `confirmed_failed`, or a live sample with
///   positive hard-fault evidence (`e2e_blackhole`, `throughput_collapsed`, high latency `>= 120ms`,
///   or a non-`Unknown` timeout) enters `hard_drain_relays`;
/// - Mild, non-collapsed `throughput_degraded` relays — INCLUDING those whose domestic 204 probe
///   returned `Unknown` this tick — enter `soft_grace_relays` (5-minute bounded graceful drain
///   where any subsequent confirmed outage/collapse immediately breaks through).
pub(crate) fn partition_guard_switch_drain_targets(
    faulty_relays: Vec<String>,
    samples: &[RelayLiveSample],
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
    drained_degraded_relays: &mut HashSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut hard_drain = Vec::with_capacity(faulty_relays.len());
    let mut soft_grace = Vec::new();
    for name in faulty_relays {
        if name == PREACCEL_DEGRADED_DIRECT_TOKEN || confirmed_failed.contains(&name) {
            hard_drain.push(name);
            continue;
        }
        let sample_opt = samples.iter().find(|s| s.proxy_name == name);
        let has_positive_hard_evidence = sample_opt.is_some_and(|s| {
            s.e2e_blackhole
                || s.throughput_collapsed
                || s.live_delay_ms
                    .is_some_and(|ms| ms >= PREACCEL_GUARD_HIGH_LATENCY_MS)
                || (s.live_delay_ms.is_none() && !unknown_relays.contains(&name))
        });
        let is_soft_or_unknown_mild = !has_positive_hard_evidence
            && (sample_opt.is_some_and(is_live_sample_soft_throughput_only)
                || (unknown_relays.contains(&name)
                    && sample_opt.is_none_or(|s| !s.throughput_collapsed && !s.e2e_blackhole)));
        if is_soft_or_unknown_mild {
            drained_degraded_relays.remove(&name);
            soft_grace.push(name);
        } else {
            hard_drain.push(name);
        }
    }
    (hard_drain, soft_grace)
}

/// Pure edge-trigger latch deciding whether `run_preaccel_guard_tick` should signal an expedited
/// background domestic relay recovery check (`(emit_now, next_signaled_latch)`):
/// - Never signals while `select_target == "DIRECT"` or guard degraded to `DIRECT` (clears latch).
/// - Signals ONCE when at least one domestic relay is reachable on single-hop 204 AND every
///   reachable relay is currently `throughput_degraded`; stays latched across subsequent 45s ticks
///   until at least one reachable relay recovers (or all relays go offline), preserving
///   `pool_maintenance`'s 3m -> 6m -> 12m -> 30m exponential backoff.
pub(crate) fn should_signal_fast_relay_recovery_edge(
    samples: &[RelayLiveSample],
    select_target: &str,
    degraded_to_direct_by_guard: bool,
    already_signaled: bool,
) -> (bool, bool) {
    if select_target.trim().eq_ignore_ascii_case("DIRECT") || degraded_to_direct_by_guard {
        return (false, false);
    }
    let has_confirmed_degraded = samples
        .iter()
        .any(|s| s.live_delay_ms.is_some() && s.throughput_degraded);
    let all_reachable_degraded = has_confirmed_degraded
        && samples
            .iter()
            .all(|s| s.throughput_degraded || s.low_down_debouncing || s.live_delay_ms.is_none());
    if all_reachable_degraded {
        (!already_signaled, true)
    } else {
        (false, false)
    }
}

/// Pure eligibility gate deciding whether the currently active domestic relay is allowed to enter
/// isolated A/B E2E blackhole verification (`cross_cloud::verify_ordinary`):
/// - Requires the active relay to be alive on single-hop domestic 204 (`live_delay_ms.is_some()`).
/// - Always allows verification when the active relay is not throughput-degraded or already marked
///   `e2e_blackhole`.
/// - When the active relay IS marked `throughput_degraded` (e.g. DB `0.0/0.0`), ONLY skip E2E
///   verification when Subcase 3c is permitted to switch (`subcase_3c_switch_allowed`) AND has a
///   healthy non-degraded `< 60ms` backup AND no live endpoint alert or session storm is firing.
///   When Subcase 3c would `Hold` (all backups degraded/slow or switch cooldown active), NEVER
///   blind-skip E2E blackhole verification!
pub(crate) fn should_allow_active_relay_e2e_verify_with_departed(
    samples: &[RelayLiveSample],
    active_name: &str,
    active_endpoint_hit: bool,
    has_pending_storms: bool,
    subcase_3c_switch_allowed: bool,
    last_departed_relay: Option<&str>,
) -> bool {
    let Some(active) = samples.iter().find(|s| s.proxy_name == active_name) else {
        return false;
    };
    if active.live_delay_ms.is_none() {
        return false;
    }
    if !active.throughput_degraded || active.e2e_blackhole {
        return true;
    }
    if active_endpoint_hit || has_pending_storms {
        return true;
    }
    // Mirror Subcase 3c exact migration eligibility: inside 120s cooldown, Subcase 3c can still
    // migrate immediately when an uninvolved 3rd healthy <60ms backup exists (excluding
    // `last_departed_relay`); only when Subcase 3c would Hold do we keep E2E enabled.
    if subcase_3c_switch_allowed {
        pick_fastest_backup(
            samples,
            Some(active_name),
            Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
            true,
        )
        .is_none()
    } else if last_departed_relay.is_some() {
        pick_fastest_backup_excluding_two(
            samples,
            Some(active_name),
            last_departed_relay,
            Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
            true,
        )
        .is_none()
    } else {
        true
    }
}

#[cfg(test)]
pub(crate) fn should_allow_active_relay_e2e_verify(
    samples: &[RelayLiveSample],
    active_name: &str,
    active_endpoint_hit: bool,
    has_pending_storms: bool,
    subcase_3c_switch_allowed: bool,
) -> bool {
    should_allow_active_relay_e2e_verify_with_departed(
        samples,
        active_name,
        active_endpoint_hit,
        has_pending_storms,
        subcase_3c_switch_allowed,
        None,
    )
}

/// Pure cadence/trigger gate deciding whether to run lightweight overseas E2E verification on an
/// active relay that still flashed green on single-hop domestic 204, additionally honoring a
/// rate-limited `suspect_e2e_due` escalation from `account_guard` widespread L1 timeouts.
pub(crate) fn should_run_active_relay_e2e_check_with_suspect(
    active_relay_endpoint_hit: bool,
    has_pending_storms: bool,
    suspect_e2e_due: bool,
    high_throughput: bool,
    last_e2e_verify_at: Option<Instant>,
    now: Instant,
) -> bool {
    if active_relay_endpoint_hit || has_pending_storms {
        return true;
    }
    if high_throughput {
        return false;
    }
    if suspect_e2e_due {
        return true;
    }
    last_e2e_verify_at.is_none_or(|prev| {
        now.saturating_duration_since(prev) >= PREACCEL_GUARD_E2E_VERIFY_INTERVAL
    })
}

/// Backward-compatible cadence/trigger gate delegating to
/// [`should_run_active_relay_e2e_check_with_suspect`].
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn should_run_active_relay_e2e_check(
    active_relay_endpoint_hit: bool,
    has_pending_storms: bool,
    high_throughput: bool,
    last_e2e_verify_at: Option<Instant>,
    now: Instant,
) -> bool {
    should_run_active_relay_e2e_check_with_suspect(
        active_relay_endpoint_hit,
        has_pending_storms,
        false,
        high_throughput,
        last_e2e_verify_at,
        now,
    )
}

/// Strict A/B adjudication preventing false blame on healthy domestic relays: an active relay is
/// classified as an E2E blackhole ONLY when the SAME overseas reference node fails over the active
/// relay while succeeding over the healthy backup relay.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn classify_relay_e2e_ab_probe(active_e2e_ok: bool, backup_e2e_ok: bool) -> bool {
    !active_e2e_ok && backup_e2e_ok
}

/// Update consecutive high-latency streaks keyed by `(grace.id -> (last_tick_seq, streak))` for
/// relays currently under a 5-minute soft-degraded failover grace window (`is_soft_degraded_failover
/// == true`), returning the set of soft-grace departed relays whose live domestic RTT deteriorated
/// into either an extreme single spike (`>= 500ms`) or sustained high latency (`>= 120ms` across
/// `>= 2` strictly adjacent `current_tick_seq` ticks).
/// Skipped/aborted intermediate ticks (which advance `guard_tick_seq`), missing/Unknown samples, or
/// recycled grace IDs automatically break consecutive adjacency.
pub(crate) fn update_grace_high_latency_streaks(
    streaks: &mut HashMap<u64, (u64, u32)>,
    current_tick_seq: u64,
    samples: &[RelayLiveSample],
    smooth_graces: &[crate::commands::PreAccelSmoothReturnGrace],
) -> HashSet<String> {
    let active_soft_ids: HashSet<u64> = smooth_graces
        .iter()
        .filter(|g| g.is_soft_degraded_failover)
        .map(|g| g.id)
        .collect();
    streaks.retain(|gid, _| active_soft_ids.contains(gid));

    let mut overridden = HashSet::new();
    for grace in smooth_graces.iter().filter(|g| g.is_soft_degraded_failover) {
        let relay_name = grace.departed_relay_name.as_str();
        let Some(sample) = samples.iter().find(|s| s.proxy_name == relay_name) else {
            // Missing sample breaks consecutive adjacency.
            streaks.remove(&grace.id);
            continue;
        };
        let Some(ms) = sample.live_delay_ms else {
            // Unknown/timeout breaks ordinary high-latency streak (confirmed timeout is handled
            // independently by `confirmed_failed`).
            streaks.remove(&grace.id);
            continue;
        };
        if ms >= PREACCEL_GUARD_HIGH_LATENCY_MS {
            let next_streak = match streaks.get(&grace.id).copied() {
                Some((prev_seq, prev_cnt)) if prev_seq.wrapping_add(1) == current_tick_seq => {
                    prev_cnt.saturating_add(1)
                }
                _ => 1,
            };
            streaks.insert(grace.id, (current_tick_seq, next_streak));
            if ms >= PREACCEL_SOFT_GRACE_EXTREME_LATENCY_MS
                || next_streak >= PREACCEL_SOFT_GRACE_SUSTAINED_HIGH_LAT_ROUNDS
            {
                overridden.insert(relay_name.to_string());
            }
        } else {
            streaks.remove(&grace.id);
        }
    }
    overridden
}

/// Single authoritative hard-override predicate shared across smooth/soft-failover grace,
/// 120s anti-ping-pong cooldown, Hold candidate admission, and per-chunk barrier whitelisting:
/// - `PREACCEL_DEGRADED_DIRECT_TOKEN` always overrides;
/// - Explicit `confirmed_failed` domestic outage overrides even if unsampled;
/// - Soft-failover grace sustained/extreme high latency (`soft_grace_high_lat_override`) overrides;
/// - Otherwise requires positive sampled hard evidence: `e2e_blackhole`, `throughput_collapsed`,
///   or a non-`Unknown` timeout (`live_delay_ms.is_none() && !unknown_relays.contains(target)`).
pub(crate) fn is_relay_definitively_broken_for_override(
    target: &str,
    samples: &[RelayLiveSample],
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
    soft_grace_high_lat_override: &HashSet<String>,
) -> bool {
    if target == PREACCEL_DEGRADED_DIRECT_TOKEN {
        return true;
    }
    if confirmed_failed.contains(target) || soft_grace_high_lat_override.contains(target) {
        return true;
    }
    samples.iter().find(|s| s.proxy_name == target).is_some_and(|s| {
        s.e2e_blackhole
            || s.throughput_collapsed
            || (s.live_delay_ms.is_none() && !unknown_relays.contains(target))
    })
}

/// Detect common-mode local WAN uplink bufferbloat across an entire domestic 204 probe batch:
/// returns `true` ONLY when:
/// 1. Heavy uplink burst (`>= 512 KiB/s` within 30s tail) or active high-throughput traffic
///    overlapped the domestic probe window;
/// 2. ZERO domestic relays explicitly failed (`confirmed_failed.is_empty()`) or returned
///    `Unknown` (`unknown_relays.is_empty()`), and ZERO relays were marked `e2e_blackhole`;
/// 3. At least 2 enabled domestic relays were probed, ALL returned `Some(ms)` (none timed out),
///    and EVERY single reachable domestic relay simultaneously exceeded
///    `PREACCEL_GUARD_HIGH_LATENCY_MS` (`>= 120ms`).
///
/// Single-relay degradation, timeouts, or E2E blackholes NEVER satisfy this predicate and remain
/// handled immediately by existing fault recovery.
pub(crate) fn is_domestic_probe_batch_uplink_bufferbloat(
    samples: &[RelayLiveSample],
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
    uplink_contaminated: bool,
) -> bool {
    if !uplink_contaminated
        || !confirmed_failed.is_empty()
        || !unknown_relays.is_empty()
        || samples.len() < 2
    {
        return false;
    }
    samples.iter().all(|s| {
        !s.e2e_blackhole
            && !s.throughput_collapsed
            && s.live_delay_ms
                .is_some_and(|ms| ms >= PREACCEL_GUARD_HIGH_LATENCY_MS)
    })
}

/// Strictly read-only diagnostic breakdown of historical global connections still residing on a
/// concrete non-active domestic pre-acceleration relay (`ObserveOnly`: NEVER authorizes DELETE).
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct InactiveGlobalRelayObservation {
    pub total_matched: usize,
    pub active_bidirectional: usize,
    pub active_upload_only: usize,
    pub quiet_observed: usize,
    pub unknown_or_newborn: usize,
    pub unknown_start: usize,
    pub counter_regressed: usize,
    pub oldest_trusted_age_secs: Option<u64>,
}

/// Read-only classifier for global connections riding concrete non-active domestic relays between
/// two complete `/connections` snapshots. Strictly excludes:
/// - empty/duplicate IDs;
/// - non-global chains (`!cross_cloud::global_drain_chain(&conn.chains)`);
/// - any affinity chain (`PREACCEL_AFFINITY_GROUP_PREFIX`), `DIRECT`, `REJECT`, `PASS`, or
///   degraded-DIRECT token;
/// - active carrier(s) (active concrete relay and all active LB members);
/// - chains matching zero or >1 concrete enabled domestic relays (fail-closed on ambiguity).
///
/// Explicitly checks counter monotonicity (recording regression instead of `saturating_sub`) and
/// parses RFC3339 `start` safely (unparseable/future timestamps increment `unknown_start` without
/// falling back to UNIX epoch). Never returns closable IDs.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn classify_inactive_global_relay_connections(
    before: &[ActiveConnection],
    after: &[ActiveConnection],
    known_concrete_relays: &HashSet<String>,
    active_carriers: &HashSet<String>,
    now_utc: chrono::DateTime<chrono::Utc>,
) -> HashMap<String, InactiveGlobalRelayObservation> {
    let mut before_by_id: HashMap<&str, &ActiveConnection> = HashMap::new();
    let mut dup_before: HashSet<&str> = HashSet::new();
    for conn in before {
        let id = conn.id.trim();
        if id.is_empty() {
            continue;
        }
        if before_by_id.insert(id, conn).is_some() {
            dup_before.insert(id);
        }
    }
    let mut seen_after: HashSet<&str> = HashSet::new();
    let mut dup_after: HashSet<&str> = HashSet::new();
    for conn in after {
        let id = conn.id.trim();
        if !id.is_empty() && !seen_after.insert(id) {
            dup_after.insert(id);
        }
    }

    let mut out: HashMap<String, InactiveGlobalRelayObservation> = HashMap::new();
    for conn in after {
        let id = conn.id.trim();
        if id.is_empty() || dup_after.contains(id) {
            continue;
        }
        if !cross_cloud::global_drain_chain(&conn.chains) {
            continue;
        }
        if conn.chains.iter().any(|c| {
            c.starts_with(PREACCEL_AFFINITY_GROUP_PREFIX)
                || c.eq_ignore_ascii_case("DIRECT")
                || c.eq_ignore_ascii_case("REJECT")
                || c.eq_ignore_ascii_case("PASS")
                || c == PREACCEL_DEGRADED_DIRECT_TOKEN
                || active_carriers.contains(c)
        }) {
            continue;
        }
        let mut matched_relays = conn
            .chains
            .iter()
            .filter(|c| known_concrete_relays.contains(*c) && !active_carriers.contains(*c));
        let Some(relay_name) = matched_relays.next() else {
            continue;
        };
        if matched_relays.next().is_some() {
            continue;
        }
        let obs = out.entry(relay_name.clone()).or_default();
        obs.total_matched += 1;

        match chrono::DateTime::parse_from_rfc3339(conn.start.trim()) {
            Ok(parsed) => {
                let start_utc = parsed.with_timezone(&chrono::Utc);
                if start_utc > now_utc {
                    obs.unknown_start += 1;
                } else {
                    let age_secs = now_utc
                        .signed_duration_since(start_utc)
                        .num_seconds()
                        .max(0) as u64;
                    obs.oldest_trusted_age_secs = Some(
                        obs.oldest_trusted_age_secs
                            .map_or(age_secs, |prev| prev.max(age_secs)),
                    );
                }
            }
            Err(_) => {
                obs.unknown_start += 1;
            }
        }

        if dup_before.contains(id) {
            obs.unknown_or_newborn += 1;
            continue;
        }
        let Some(prev) = before_by_id.get(id) else {
            obs.unknown_or_newborn += 1;
            continue;
        };
        if prev.start != conn.start || prev.chains != conn.chains {
            obs.unknown_or_newborn += 1;
            continue;
        }
        if conn.upload < prev.upload || conn.download < prev.download {
            obs.counter_regressed += 1;
            obs.unknown_or_newborn += 1;
            continue;
        }
        let delta_up = conn.upload - prev.upload;
        let delta_down = conn.download - prev.download;
        if delta_down > 0 {
            obs.active_bidirectional += 1;
        } else if delta_up > 0 {
            obs.active_upload_only += 1;
        } else {
            obs.quiet_observed += 1;
        }
    }
    out
}

/// Filter `Hold`-path drain targets against active smooth-return / soft-failover grace windows
/// using the unified [`is_relay_definitively_broken_for_override`] predicate. Any skipped relay is
/// removed from `drained_degraded_relays` so future deterioration breaks through immediately.
pub(crate) fn filter_hold_drain_targets_for_smooth_return_grace_with_context(
    targets: Vec<String>,
    samples: &[RelayLiveSample],
    drained_degraded_relays: &mut HashSet<String>,
    smooth_graces: &[crate::commands::PreAccelSmoothReturnGrace],
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
    soft_grace_high_lat_override: &HashSet<String>,
) -> Vec<String> {
    if smooth_graces.is_empty() {
        return targets;
    }
    let mut kept = Vec::with_capacity(targets.len());
    for target in targets {
        if smooth_graces.iter().any(|g| g.departed_relay_name == target) {
            let definitively_broken = is_relay_definitively_broken_for_override(
                &target,
                samples,
                confirmed_failed,
                unknown_relays,
                soft_grace_high_lat_override,
            );
            if !definitively_broken {
                drained_degraded_relays.remove(&target);
                continue;
            }
        }
        kept.push(target);
    }
    kept
}

/// Backward-compatible wrapper around
/// [`filter_hold_drain_targets_for_smooth_return_grace_with_context`].
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn filter_hold_drain_targets_for_smooth_return_grace(
    targets: Vec<String>,
    samples: &[RelayLiveSample],
    drained_degraded_relays: &mut HashSet<String>,
    smooth_graces: &[crate::commands::PreAccelSmoothReturnGrace],
) -> Vec<String> {
    let empty = HashSet::new();
    filter_hold_drain_targets_for_smooth_return_grace_with_context(
        targets,
        samples,
        drained_degraded_relays,
        smooth_graces,
        &empty,
        &empty,
        &empty,
    )
}

/// Anti-ping-pong filter for `Hold`-path Mihomo internal fallback zombie drains using the same
/// positive hard-override predicate (`confirmed_failed`, `e2e_blackhole`, `throughput_collapsed`,
/// or `soft_grace_high_lat_override`); any suppressed relay is removed from
/// `drained_degraded_relays` so it is never permanently skipped once cooldown expires or it fails.
pub(crate) fn apply_hold_anti_pingpong_filter_with_hard_context(
    raw_targets: Vec<String>,
    samples: &[RelayLiveSample],
    drained_degraded_relays: &mut HashSet<String>,
    last_hold_drain_at: Option<Instant>,
    now: Instant,
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
    soft_grace_high_lat_override: &HashSet<String>,
) -> Vec<String> {
    let kept = filter_hold_drain_targets_for_anti_pingpong_with_hard_context(
        raw_targets.clone(),
        samples,
        last_hold_drain_at,
        now,
        confirmed_failed,
        unknown_relays,
        soft_grace_high_lat_override,
    );
    let kept_set: HashSet<&str> = kept.iter().map(String::as_str).collect();
    for raw in &raw_targets {
        if !kept_set.contains(raw.as_str()) {
            drained_degraded_relays.remove(raw);
        }
    }
    kept
}

/// Filter candidate `Hold`-path drain targets during the 120s anti-ping-pong window with full
/// hard-override context.
pub(crate) fn filter_hold_drain_targets_for_anti_pingpong_with_hard_context(
    targets: Vec<String>,
    samples: &[RelayLiveSample],
    last_hold_drain_at: Option<Instant>,
    now: Instant,
    confirmed_failed: &HashSet<String>,
    unknown_relays: &HashSet<String>,
    soft_grace_high_lat_override: &HashSet<String>,
) -> Vec<String> {
    let in_cooldown = last_hold_drain_at
        .is_some_and(|prev| now.saturating_duration_since(prev) < PREACCEL_GUARD_SWITCH_COOLDOWN);
    if !in_cooldown {
        return targets;
    }
    targets
        .into_iter()
        .filter(|name| {
            is_relay_definitively_broken_for_override(
                name,
                samples,
                confirmed_failed,
                unknown_relays,
                soft_grace_high_lat_override,
            )
        })
        .collect()
}

/// Backward-compatible anti-ping-pong filter delegating to
/// [`apply_hold_anti_pingpong_filter_with_hard_context`].
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn apply_hold_anti_pingpong_filter_and_reconcile_drained(
    raw_targets: Vec<String>,
    samples: &[RelayLiveSample],
    drained_degraded_relays: &mut HashSet<String>,
    last_hold_drain_at: Option<Instant>,
    now: Instant,
) -> Vec<String> {
    let empty = HashSet::new();
    apply_hold_anti_pingpong_filter_with_hard_context(
        raw_targets,
        samples,
        drained_degraded_relays,
        last_hold_drain_at,
        now,
        &empty,
        &empty,
        &empty,
    )
}

/// Backward-compatible filter candidate `Hold`-path drain targets during the 120s anti-ping-pong
/// window (includes `throughput_collapsed` alongside dead/E2E-blackhole targets).
#[allow(dead_code)]
pub(crate) fn filter_hold_drain_targets_for_anti_pingpong(
    targets: Vec<String>,
    samples: &[RelayLiveSample],
    last_hold_drain_at: Option<Instant>,
    now: Instant,
) -> Vec<String> {
    let empty = HashSet::new();
    filter_hold_drain_targets_for_anti_pingpong_with_hard_context(
        targets,
        samples,
        last_hold_drain_at,
        now,
        &empty,
        &empty,
        &empty,
    )
}

/// Determine which departed faulty/degraded concrete domestic relay names require zombie
/// connection teardown after a watchdog guard tick, returning `(faulty_relays_to_drain, keep_relay)`.
///
/// Key safety invariants:
/// - Smooth recovery (`RestoreAutoFallback`) from a healthy pinned backup relay NEVER drains connections.
/// - Recovering away from temporary degraded `DIRECT` (via `RestoreAutoFallback`, `SwitchToBackup`,
///   or Mihomo-internal fallback self-heal under `Hold`) emits [`PREACCEL_DEGRADED_DIRECT_TOKEN`] so
///   trapped overseas tunnels carrying BOTH `DIRECT` and `PREACCEL_SELECT_GROUP`/`PREACCEL_FALLBACK_GROUP`
///   re-dial through the recovered domestic relay while ordinary domestic `DIRECT` rules stay 100% intact.
/// - Switching away from a healthy relay (e.g. normal fallback recovery) NEVER drains connections.
/// - Detects BOTH guard-initiated failovers (`SwitchToBackup` / `DegradeToDirect`) AND
///   Mihomo-internal `fallback` switches (`last_observed_actual_relay: A -> B` or `A -> DIRECT`)
///   while `PREACCEL_SELECT_GROUP` stays on `PREACCEL_FALLBACK_GROUP`.
/// - During `Hold` sweeps on `PREACCEL_FALLBACK_GROUP`, delegates per-host affinity protection to
///   connection-chain adjudication (`select_guard_zombie_connection_ids`) so stale global zombie
///   connections on a degraded affinity relay are drained while healthy affinity chains stay intact.
/// - During `Hold` in fixed primary / non-fallback mode (`select_target != PREACCEL_FALLBACK_GROUP`),
///   also sweeps timed-out (`live_delay_ms == None`) relays outside `protected_affinity_relays` so
///   zombie connections stuck on dead per-host affinity relays are drained promptly.
pub(crate) fn detect_zombie_relays_to_drain_after_tick_with_affinity(
    prev_observed_actual_relay: Option<&str>,
    drained_degraded_relays: &mut HashSet<String>,
    snapshot: &PreAccelGuardSnapshot,
    decision: &PreAccelGuardDecision,
    lb_members: &[String],
    protected_affinity_relays: &HashSet<String>,
) -> (Vec<String>, Option<String>) {
    detect_zombie_relays_to_drain_after_tick_with_context(
        prev_observed_actual_relay,
        drained_degraded_relays,
        snapshot,
        decision,
        lb_members,
        protected_affinity_relays,
        false,
    )
}

pub(crate) fn detect_zombie_relays_to_drain_after_tick_with_context(
    prev_observed_actual_relay: Option<&str>,
    drained_degraded_relays: &mut HashSet<String>,
    snapshot: &PreAccelGuardSnapshot,
    decision: &PreAccelGuardDecision,
    lb_members: &[String],
    protected_affinity_relays: &HashSet<String>,
    is_guard_pinned: bool,
) -> (Vec<String>, Option<String>) {
    // Any relay currently probing cleanly healthy becomes eligible for future zombie cleanup again.
    for sample in &snapshot.samples {
        if !is_live_sample_faulty(sample) {
            drained_degraded_relays.remove(&sample.proxy_name);
        }
    }
    // Whenever we observe the pre-acceleration selector/fallback degraded to `DIRECT` (no active
    // healthy relay), re-arm degraded-DIRECT tunnel cleanup for the subsequent recovery tick.
    if snapshot.select_target.trim().eq_ignore_ascii_case("DIRECT")
        || snapshot.effective_relay_name.is_none()
    {
        drained_degraded_relays.remove(PREACCEL_DEGRADED_DIRECT_TOKEN);
    }

    let mut targets: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_target = |name: &str| {
        let trimmed = name.trim();
        if is_drainable_faulty_relay_target(trimmed) && seen.insert(trimmed.to_string()) {
            targets.push(trimmed.to_string());
        }
    };

    match decision {
        PreAccelGuardDecision::RestoreAutoFallback {
            from_target,
            recovered_relay,
            ..
        } => {
            let keep = snapshot
                .fallback_group_now
                .as_deref()
                .map(str::trim)
                .filter(|n| !is_control_proxy_entry(n))
                .or_else(|| {
                    let r = recovered_relay.trim();
                    (!is_control_proxy_entry(r)).then_some(r)
                })
                .map(ToString::to_string);
            if from_target.trim().eq_ignore_ascii_case("DIRECT") {
                if keep.is_some() {
                    push_target(PREACCEL_DEGRADED_DIRECT_TOKEN);
                    drained_degraded_relays.insert(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
                    return (targets, keep);
                }
                return (Vec::new(), None);
            }
            // Smooth recovery back to `PREACCEL_FALLBACK_GROUP` from a healthy pinned backup
            // relay (Subcase 3d; faulty pinned backups always exit earlier via Subcase 3a/3b/3c
            // `SwitchToBackup` which drains them with `MitigatedFaultyRelay`) never severs active
            // connections.
            (Vec::new(), None)
        }
        PreAccelGuardDecision::SwitchToBackup {
            from_target,
            to_relay,
            ..
        } => {
            let keep = (!is_control_proxy_entry(to_relay)).then(|| to_relay.clone());
            let from_degraded_direct = from_target.trim().eq_ignore_ascii_case("DIRECT")
                || (from_target.trim() == PREACCEL_FALLBACK_GROUP
                    && snapshot.effective_relay_name.is_none());
            if from_degraded_direct {
                if keep.is_some() {
                    push_target(PREACCEL_DEGRADED_DIRECT_TOKEN);
                    drained_degraded_relays.insert(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
                }
                return (targets, keep);
            }
            if is_control_proxy_entry(from_target) {
                return (Vec::new(), keep);
            }
            // Only drain `from_target` when it is absent from samples or confirmed faulty/degraded;
            // when a priority-demotion pin fires on a transient flash-green probe, pin the outer
            // selector without blindly severing potentially healthy existing flows on `from_target`.
            let from_target_proven_healthy = snapshot
                .samples
                .iter()
                .find(|s| s.proxy_name == *from_target)
                .is_some_and(|s| !is_live_sample_faulty(s));
            if from_target != to_relay && !from_target_proven_healthy {
                push_target(from_target);
            }
            if let Some(prev) = prev_observed_actual_relay
                .map(str::trim)
                .filter(|n| !is_control_proxy_entry(n) && *n != to_relay)
                && snapshot
                    .samples
                    .iter()
                    .find(|s| s.proxy_name == prev)
                    .is_some_and(is_live_sample_faulty)
            {
                push_target(prev);
            }
            for member in lb_members {
                if member != to_relay
                    && snapshot
                        .samples
                        .iter()
                        .find(|s| &s.proxy_name == member)
                        .is_some_and(is_live_sample_faulty)
                {
                    push_target(member);
                }
            }
            for t in &targets {
                drained_degraded_relays.insert(t.clone());
            }
            (targets, keep)
        }
        PreAccelGuardDecision::DegradeToDirect { .. } => {
            drained_degraded_relays.remove(PREACCEL_DEGRADED_DIRECT_TOKEN);
            for sample in &snapshot.samples {
                if is_live_sample_faulty(sample) {
                    push_target(&sample.proxy_name);
                }
            }
            if let Some(eff) = snapshot.effective_relay_name.as_deref() {
                push_target(eff);
            }
            if let Some(prev) = prev_observed_actual_relay {
                push_target(prev);
            }
            for t in &targets {
                drained_degraded_relays.insert(t.clone());
            }
            (targets, None)
        }
        PreAccelGuardDecision::Hold => {
            let curr_actual = snapshot
                .effective_relay_name
                .as_deref()
                .map(str::trim)
                .filter(|n| !is_control_proxy_entry(n));
            let keep = curr_actual.map(ToString::to_string);

            // 1. Detect Mihomo-internal fallback switch away from `prev_observed_actual_relay`:
            //    if the departed relay is currently dead/degraded (and NOT still an active member
            //    of `lb_members`), immediately drain its zombies.
            if let Some(prev) = prev_observed_actual_relay
                .map(str::trim)
                .filter(|n| !is_control_proxy_entry(n))
                && curr_actual != Some(prev)
                && !lb_members.iter().any(|m| m == prev)
                && snapshot
                    .samples
                    .iter()
                    .find(|s| s.proxy_name == prev)
                    .is_some_and(is_live_sample_faulty)
            {
                push_target(prev);
            }

            // 1b. Detect Mihomo-internal fallback recovery (or cold-start sweep) from degraded
            //     `DIRECT` (`prev_observed_actual_relay` was `None` or `"DIRECT"`) back onto a
            //     healthy concrete relay: drain overseas tunnels still trapped on degraded
            //     `DIRECT` inside `PREACCEL_SELECT_GROUP`/`PREACCEL_FALLBACK_GROUP`.
            let prev_was_direct_or_unknown = prev_observed_actual_relay
                .map(str::trim)
                .is_none_or(|n| n.is_empty() || n.eq_ignore_ascii_case("DIRECT"));
            let curr_actual_healthy = curr_actual.is_some_and(|active_name| {
                !snapshot
                    .samples
                    .iter()
                    .find(|s| s.proxy_name == active_name)
                    .is_some_and(is_live_sample_faulty)
            });
            if prev_was_direct_or_unknown
                && curr_actual_healthy
                && !drained_degraded_relays.contains(PREACCEL_DEGRADED_DIRECT_TOKEN)
            {
                push_target(PREACCEL_DEGRADED_DIRECT_TOKEN);
            }

            // 2. First-observation safety net:
            //    - While on `PREACCEL_FALLBACK_GROUP` OR temporarily guard-pinned onto a backup,
            //      include every faulty/degraded non-active relay so connection-chain adjudication
            //      (`select_guard_zombie_connection_ids`) drains stale global zombies (e.g. a
            //      previously flash-green departed primary that later degraded) while strictly
            //      preserving healthy per-host affinity chains on `protected_affinity_relays`.
            //    - In user-fixed single-relay mode (`!is_guard_pinned`), only sweep completely
            //      timed-out (`live_delay_ms == None`) relays outside `protected_affinity_relays`.
            if snapshot.select_target == PREACCEL_FALLBACK_GROUP || is_guard_pinned {
                for sample in &snapshot.samples {
                    let name = sample.proxy_name.as_str();
                    if is_control_proxy_entry(name)
                        || curr_actual == Some(name)
                        || lb_members.iter().any(|m| m == name)
                        || !is_live_sample_faulty(sample)
                        || drained_degraded_relays.contains(name)
                    {
                        continue;
                    }
                    push_target(name);
                }
            } else {
                for sample in &snapshot.samples {
                    let name = sample.proxy_name.as_str();
                    let hard_non_active = sample.live_delay_ms.is_none()
                        || sample.e2e_blackhole
                        || sample.throughput_collapsed;
                    if is_control_proxy_entry(name)
                        || curr_actual == Some(name)
                        || lb_members.iter().any(|m| m == name)
                        || protected_affinity_relays.contains(name)
                        || !hard_non_active
                        || drained_degraded_relays.contains(name)
                    {
                        continue;
                    }
                    push_target(name);
                }
            }

            for t in &targets {
                drained_degraded_relays.insert(t.clone());
            }
            (targets, keep)
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn detect_zombie_relays_to_drain_after_tick(
    prev_observed_actual_relay: Option<&str>,
    drained_degraded_relays: &mut HashSet<String>,
    snapshot: &PreAccelGuardSnapshot,
    decision: &PreAccelGuardDecision,
    lb_members: &[String],
) -> (Vec<String>, Option<String>) {
    let empty_affinity = HashSet::new();
    detect_zombie_relays_to_drain_after_tick_with_affinity(
        prev_observed_actual_relay,
        drained_degraded_relays,
        snapshot,
        decision,
        lb_members,
        &empty_affinity,
    )
}

#[derive(Debug, Clone)]
pub(super) struct ControllerProxyGroupInfo {
    pub(super) now: Option<String>,
    /// True ONLY when `now` is absent, `null`, or a JSON string (distinguishes a valid headless
    /// Mihomo `load-balance` group from a malformed non-string `now` field).
    pub(super) now_valid: bool,
    pub(super) all: Vec<String>,
    /// True ONLY when the controller JSON contained a valid `all` array of non-empty strings.
    pub(super) all_valid: bool,
    pub(super) dialer_proxy: Option<String>,
    /// True ONLY when `dialer-proxy` is absent, `null`, or a JSON string (distinguishes valid
    /// "no global dialer" from a malformed non-string field type).
    pub(super) dialer_proxy_valid: bool,
}

/// Unified semantic-consistency predicate for a Mihomo proxy group response:
/// - `all` must be a valid array of non-empty strings (`all_valid`);
/// - `now` must not be malformed (`now_valid` — permits absent/`null` for headless `load-balance`
///   groups while rejecting non-string types like numbers/objects);
/// - whenever a concrete/named `now` head is advertised, that `now` MUST appear inside `all`
///   (catching self-contradictory snapshots such as `now=C, all=[A]` or `now=A, all=[]`).
pub(super) fn group_members_semantically_consistent(info: &ControllerProxyGroupInfo) -> bool {
    info.all_valid
        && info.now_valid
        && info
            .now
            .as_deref()
            .is_none_or(|head| info.all.iter().any(|member| member == head))
}

fn parse_controller_proxy_group_body(body: &serde_json::Value) -> Option<ControllerProxyGroupInfo> {
    let obj = body.as_object()?;
    let (now, now_valid) = match obj.get("now") {
        None | Some(serde_json::Value::Null) => (None, true),
        Some(serde_json::Value::String(raw)) => {
            let trimmed = raw.trim();
            let val = (!trimmed.is_empty()).then(|| trimmed.to_string());
            (val, true)
        }
        Some(_) => (None, false),
    };
    let (all, all_valid) = match obj.get("all").and_then(serde_json::Value::as_array) {
        Some(arr) => {
            let mut parsed = Vec::with_capacity(arr.len());
            let mut valid = true;
            for item in arr {
                match item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(s) => parsed.push(s.to_string()),
                    None => {
                        valid = false;
                    }
                }
            }
            (parsed, valid)
        }
        None => (Vec::new(), false),
    };
    let (dialer_proxy, dialer_proxy_valid) = match obj.get("dialer-proxy") {
        None | Some(serde_json::Value::Null) => (None, true),
        Some(serde_json::Value::String(raw)) => {
            let trimmed = raw.trim();
            let val = (!trimmed.is_empty()).then(|| trimmed.to_string());
            (val, true)
        }
        Some(_) => (None, false),
    };
    Some(ControllerProxyGroupInfo {
        now,
        now_valid,
        all,
        all_valid,
        dialer_proxy,
        dialer_proxy_valid,
    })
}

/// Returns `true` when the destination auto-pool (`PREACCEL_FALLBACK_GROUP` and any referenced
/// nested `PREACCEL_LB_GROUP`) does NOT provide a structurally valid AND semantically self-consistent
/// member list (unreadable, malformed element/`now` types, empty member list, or advertising a
/// current head `now` missing from its own `all` array). Note: Mihomo `load-balance` groups
/// legitimately have no single `now` (`now == None && now_valid == true`), which is accepted when
/// `all` is valid and lists at least one concrete relay; malformed non-string `now` (`now_valid ==
/// false`) or self-contradictory `now ∉ all` is rejected fail-closed.
fn fallback_pool_coverage_incomplete(
    fallback_info: Option<&ControllerProxyGroupInfo>,
    lb_info: Option<&ControllerProxyGroupInfo>,
) -> bool {
    let Some(fb) = fallback_info else {
        return true;
    };
    if !group_members_semantically_consistent(fb) || fb.all.is_empty() {
        return true;
    }
    let mentions_lb = fb.now.as_deref() == Some(PREACCEL_LB_GROUP)
        || fb.all.iter().any(|member| member == PREACCEL_LB_GROUP);
    if mentions_lb {
        let Some(lb) = lb_info else {
            return true;
        };
        if !group_members_semantically_consistent(lb) {
            return true;
        }
        if !lb.all.iter().any(|member| !is_control_proxy_entry(member)) {
            return true;
        }
    }
    false
}

/// Maximum stale affinity-group `DIRECT` fallback connections closed in a single guard tick.
pub(crate) const AFFINITY_DEGRADED_DIRECT_DRAIN_CAP: usize = 64;
/// Minimum age (seconds) prior to `observed_at_utc` required for an affinity-group `DIRECT`
/// connection to qualify for zombie teardown, guarding against TOCTOU / ABA kills of fresh flows.
pub(crate) const AFFINITY_DEGRADED_DIRECT_MIN_AGE_SECS: i64 = 2;

/// Extract sorted, deduplicated compiled per-host affinity group names
/// (`PREACCEL_AFFINITY_GROUP_PREFIX`) from a `CompiledRoutingTopology`.
pub(crate) fn collect_compiled_affinity_group_names(
    topo: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
) -> Vec<String> {
    let mut affinity_groups: Vec<String> = topo
        .bindings
        .values()
        .filter_map(|binding| match binding {
            CompiledDialerBinding::AffinityPreAccel(group_name) => {
                let trimmed = group_name.trim();
                if trimmed.starts_with(PREACCEL_AFFINITY_GROUP_PREFIX) {
                    Some(trimmed.to_string())
                } else {
                    None
                }
            }
            _ => None,
        })
        .collect();
    affinity_groups.sort();
    affinity_groups.dedup();
    affinity_groups
}

/// Append a guaranteed concrete relay (active, LB, grace-departed, or affinity-group relay) into
/// `relay_names` even when `all_concrete_relays.len() > MAX_RELAYS_PROBED_PER_TICK`, deduplicating
/// and strictly filtering to known non-control concrete relays.
pub(crate) fn append_guaranteed_probe_relay(
    relay_names: &mut Vec<String>,
    all_concrete_relays: &[String],
    candidate: &str,
) {
    let trimmed = candidate.trim();
    if !is_control_proxy_entry(trimmed)
        && all_concrete_relays.iter().any(|n| n == trimmed)
        && !relay_names.iter().any(|n| n == trimmed)
    {
        relay_names.push(trimmed.to_string());
    }
}

/// Record the observed concrete relay for a compiled per-host affinity fallback group without
/// erasing the last concrete relay when the group transiently degrades to `DIRECT` (or another
/// control entry). Returns `Some(prev_relay)` ONLY when transitioning between two distinct concrete
/// relays (`A -> B` or `A -> DIRECT -> B`), allowing callers to reset transient path storms on
/// `(group_name, prev_relay)`.
pub(crate) fn record_affinity_group_observed_relay(
    last_observed: &mut HashMap<String, String>,
    group_name: &str,
    current_now: Option<&str>,
) -> Option<String> {
    let curr_relay = current_now
        .map(str::trim)
        .filter(|s| !is_control_proxy_entry(s))?;
    let departed = last_observed
        .get(group_name)
        .map(String::as_str)
        .filter(|prev| !is_control_proxy_entry(prev) && *prev != curr_relay)
        .map(ToString::to_string);
    last_observed.insert(group_name.to_string(), curr_relay.to_string());
    departed
}

/// Determine **fail-closed** whether a concrete relay currently selected by an affinity fallback
/// group is enabled, NOT collapsed/blackholed, AND explicitly verified live in the current tick's
/// `samples` (`live_delay_ms.is_some() && !throughput_collapsed && !e2e_blackhole`) so lingering
/// `DIRECT` fallback tunnels on that exact group can safely be drained.
///
/// Missing from `samples` (e.g. a relay beyond the 8-slot probe window not yet sampled this tick)
/// strictly returns `false` fail-closed rather than risking a false teardown of fallback `DIRECT`.
pub(crate) fn is_affinity_relay_enabled_and_not_dead(
    relay_name: &str,
    relay_lookup: &HashMap<String, &PreAccelRelay>,
    samples: &[RelayLiveSample],
    guard_state: &PreAccelGuardState,
    now: Instant,
) -> bool {
    let trimmed = relay_name.trim();
    if is_control_proxy_entry(trimmed) {
        return false;
    }
    let Some(&relay) = relay_lookup.get(trimmed) else {
        return false;
    };
    if !relay.enabled || is_relay_throughput_collapsed(relay) {
        return false;
    }
    if relay
        .last_probe_ms
        .is_some_and(|ms| !ms.is_finite() || ms <= 0.0)
    {
        return false;
    }
    if guard_state.is_relay_e2e_blackholed(trimmed, now) {
        return false;
    }
    let Some(sample) = samples.iter().find(|s| s.proxy_name == trimmed) else {
        return false;
    };
    sample.live_delay_ms.is_some() && !sample.throughput_collapsed && !sample.e2e_blackhole
}

/// Precisely select lingering `DIRECT` fallback connections trapped on specific recovered per-host
/// affinity groups (`recovered_groups_observed_at: group_name -> observed_at_utc`).
///
/// Safety invariants:
/// - Matches ONLY connections where `is_affinity_group_degraded_direct_chain(&conn.chains, G)` is
///   true (never bare domestic `DIRECT`, never global `PREACCEL_SELECT_GROUP`/`PREACCEL_FALLBACK_GROUP`,
///   never another affinity group still degraded on `DIRECT`, and never live flows already running
///   over a healthy cross-cloud backup relay).
/// - Requires a valid RFC3339 `conn.start` timestamp strictly older than `observed_at_utc - 2s`
///   (fail-closed on missing/malformed timestamps) to prevent TOCTOU/ABA kills of newly opened flows.
/// - Enforces `max_per_round` cap (default 64).
pub(crate) fn select_affinity_degraded_direct_zombie_connection_ids(
    connections: &[ActiveConnection],
    recovered_groups_observed_at: &HashMap<String, chrono::DateTime<chrono::Utc>>,
    max_per_round: usize,
) -> Vec<(String, String)> {
    if connections.is_empty() || recovered_groups_observed_at.is_empty() || max_per_round == 0 {
        return Vec::new();
    }
    let mut ordered_groups: Vec<(&str, chrono::DateTime<chrono::Utc>)> = recovered_groups_observed_at
        .iter()
        .filter(|(group, _)| group.trim().starts_with(PREACCEL_AFFINITY_GROUP_PREFIX))
        .map(|(group, observed_at)| (group.as_str(), *observed_at))
        .collect();
    ordered_groups.sort_by(|a, b| a.0.cmp(b.0));
    if ordered_groups.is_empty() {
        return Vec::new();
    }

    let min_age = chrono::Duration::seconds(AFFINITY_DEGRADED_DIRECT_MIN_AGE_SECS);
    let mut seen_ids: HashSet<&str> = HashSet::new();
    let mut selected: Vec<(String, String)> = Vec::new();
    for conn in connections {
        if selected.len() >= max_per_round {
            break;
        }
        let id = conn.id.trim();
        if id.is_empty() || seen_ids.contains(id) {
            continue;
        }
        let start_raw = conn.start.trim();
        if start_raw.is_empty() {
            continue;
        }
        let Ok(parsed_start) = chrono::DateTime::parse_from_rfc3339(start_raw) else {
            continue;
        };
        let conn_start_utc = parsed_start.with_timezone(&chrono::Utc);
        for (group_name, observed_at_utc) in &ordered_groups {
            if is_affinity_group_degraded_direct_chain(&conn.chains, group_name)
                && conn_start_utc < *observed_at_utc - min_age
            {
                seen_ids.insert(id);
                selected.push((id.to_string(), (*group_name).to_string()));
                break;
            }
        }
    }
    selected
}

async fn verify_group_selection(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    controller_port: u16,
    secret: &str,
    group_name: &str,
    expected_relay: &str,
) -> bool {
    let Some(info) = fetch_controller_proxy_group(
        http_client,
        ctrl_host,
        controller_port,
        secret,
        group_name,
    )
    .await
    else {
        return false;
    };
    group_members_semantically_consistent(&info)
        && info.now.as_deref().map(str::trim) == Some(expected_relay.trim())
}

/// Independent per-affinity-group observation & stale `DIRECT` tunnel teardown pass:
/// 1. Queries every compiled `CompiledDialerBinding::AffinityPreAccel(G)` group via Mihomo Controller;
/// 2. Whenever `G.now` switches between concrete relays `A -> B`, calls
///    `st.reset_affinity_group_path_storms(G, A)` so transient failover errors never poison the group;
/// 3. Whenever `G.now` is a concrete enabled non-dead relay, inspects `/connections` for old
///    `DIRECT` fallback tunnels (`start < observed_at_utc - 2s`), re-verifies `G.now == expected`
///    and `st.is_routing_version(version)` right before closing, and tears down up to 64 stale
///    connections in batches of 8 while NEVER touching bare `DIRECT` or healthy backup-relay flows.
#[allow(clippy::too_many_arguments)]
async fn observe_and_drain_affinity_group_degraded_direct_zombies(
    st: &AppState,
    version: crate::commands::TopologyVersion,
    http_client: &reqwest::Client,
    ctrl_host: &str,
    controller_port: u16,
    secret: &str,
    relay_lookup: &HashMap<String, &PreAccelRelay>,
    samples: &[RelayLiveSample],
    guard_state: &mut PreAccelGuardState,
    eval_now: Instant,
) -> usize {
    if st.shutting_down.load(Ordering::SeqCst) {
        return 0;
    }
    let (cur_version, topo) = st.routing_snapshot();
    if cur_version != version {
        return 0;
    }
    let affinity_groups = collect_compiled_affinity_group_names(&topo);
    let active_group_set: HashSet<&str> = affinity_groups.iter().map(String::as_str).collect();
    guard_state
        .last_observed_affinity_group_relays
        .retain(|group, _| active_group_set.contains(group.as_str()));
    if affinity_groups.is_empty() {
        return 0;
    }

    let mut recovered_groups: HashMap<String, (String, chrono::DateTime<chrono::Utc>)> =
        HashMap::new();
    for group_name in &affinity_groups {
        if st.shutting_down.load(Ordering::SeqCst) || !st.is_routing_version(version) {
            return 0;
        }
        let Some(info) = fetch_controller_proxy_group(
            http_client,
            ctrl_host,
            controller_port,
            secret,
            group_name,
        )
        .await
        else {
            continue;
        };
        if !group_members_semantically_consistent(&info) {
            continue;
        }
        let curr_concrete = info
            .now
            .as_deref()
            .map(str::trim)
            .filter(|s| !is_control_proxy_entry(s));
        if let Some(curr_relay) = curr_concrete {
            if let Some(prev_relay) = record_affinity_group_observed_relay(
                &mut guard_state.last_observed_affinity_group_relays,
                group_name,
                Some(curr_relay),
            ) {
                st.reset_affinity_group_path_storms(group_name, &prev_relay);
            }
            if is_affinity_relay_enabled_and_not_dead(
                curr_relay,
                relay_lookup,
                samples,
                guard_state,
                eval_now,
            ) {
                recovered_groups.insert(
                    group_name.clone(),
                    (curr_relay.to_string(), chrono::Utc::now()),
                );
            }
        }
        // Intentionally retain `last_observed_affinity_group_relays[group_name]` when `info.now`
        // transiently degrades to `"DIRECT"` (or another control entry) so `A -> DIRECT -> B`
        // recovery still observes `prev_relay == Some(A)` and resets `(group_name, A)` path storms.
        // Stale affinity groups are pruned exclusively by `.retain(...)` above when removed from
        // the compiled routing topology.
    }

    if recovered_groups.is_empty()
        || st.shutting_down.load(Ordering::SeqCst)
        || !st.is_routing_version(version)
    {
        return 0;
    }

    let snapshot = match tokio::time::timeout(
        Duration::from_secs(3),
        st.adapter.list_connections(),
    )
    .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(err)) => {
            tracing::debug!(
                "failed to list Mihomo connections for affinity degraded-DIRECT zombie drain: {err}"
            );
            return 0;
        }
        Err(_) => {
            tracing::debug!(
                "timed out listing Mihomo connections for affinity degraded-DIRECT zombie drain"
            );
            return 0;
        }
    };

    let observed_at_by_group: HashMap<String, chrono::DateTime<chrono::Utc>> = recovered_groups
        .iter()
        .map(|(g, (_, ts))| (g.clone(), *ts))
        .collect();
    let candidate_conns = select_affinity_degraded_direct_zombie_connection_ids(
        &snapshot.connections,
        &observed_at_by_group,
        AFFINITY_DEGRADED_DIRECT_DRAIN_CAP,
    );
    if candidate_conns.is_empty() {
        return 0;
    }

    // Re-verify every affected affinity group's live selection + routing version right before
    // tearing down connections to prevent TOCTOU/ABA races if a relay flapped back to DIRECT.
    let mut involved_groups: Vec<String> = candidate_conns
        .iter()
        .map(|(_, g)| g.clone())
        .collect();
    involved_groups.sort();
    involved_groups.dedup();
    let mut verified_groups: HashSet<String> = HashSet::new();
    for group_name in &involved_groups {
        if st.shutting_down.load(Ordering::SeqCst) || !st.is_routing_version(version) {
            return 0;
        }
        if let Some((expected_relay, _)) = recovered_groups.get(group_name)
            && verify_group_selection(
                http_client,
                ctrl_host,
                controller_port,
                secret,
                group_name,
                expected_relay,
            )
            .await
        {
            verified_groups.insert(group_name.clone());
        }
    }
    if verified_groups.is_empty()
        || st.shutting_down.load(Ordering::SeqCst)
        || !st.is_routing_version(version)
    {
        return 0;
    }

    let verified_ids: Vec<String> = candidate_conns
        .into_iter()
        .filter(|(_, g)| verified_groups.contains(g))
        .map(|(id, _)| id)
        .collect();
    if verified_ids.is_empty() {
        return 0;
    }

    st.suppress_planned_closes();
    let mut closed = 0usize;
    for chunk in verified_ids.chunks(8) {
        if st.shutting_down.load(Ordering::SeqCst) || !st.is_routing_version(version) {
            break;
        }
        let mut join_set = tokio::task::JoinSet::new();
        for id in chunk {
            let adapter_owned = st.adapter.clone();
            let conn_id = id.clone();
            join_set.spawn(async move {
                let res = adapter_owned
                    .close_connection_with_timeout(&conn_id, Duration::from_millis(2500))
                    .await;
                (conn_id, res)
            });
        }
        while let Some(joined) = join_set.join_next().await {
            if let Ok((_, Ok(()))) = joined {
                closed += 1;
            }
        }
    }

    if closed > 0 {
        let mut drained_group_labels: Vec<String> = verified_groups.into_iter().collect();
        drained_group_labels.sort();
        st.log_app_event(
            "info",
            "国内提速",
            &format!(
                "亲和容灾组（{}）已恢复健康中转，精准清理临时降级直连僵尸长连接 {} 条",
                drained_group_labels.join("、"),
                closed
            ),
        );
    }
    closed
}

async fn fetch_controller_proxy_group(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    group_name: &str,
) -> Option<ControllerProxyGroupInfo> {
    let encoded = commands::percent_encode_path_segment(group_name);
    let url = format!("http://{ctrl_host}:{port}/proxies/{encoded}");
    let mut req = http_client.get(&url).timeout(Duration::from_secs(3));
    if !secret.trim().is_empty() {
        req = req.bearer_auth(secret);
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<serde_json::Value>().await.ok()?;
    parse_controller_proxy_group_body(&body)
}

async fn select_guard_target_confirmed(
    st: &AppState,
    controller: cross_cloud::Controller<'_>,
    target: &str,
    origin_ownership_seq: u64,
) -> Result<(), CatError> {
    let _ = select_guard_target_confirmed_with_inhibit_and_quarantines(
        st,
        controller,
        target,
        None,
        Vec::new(),
        origin_ownership_seq,
    )
    .await?;
    Ok(())
}

async fn select_guard_target_confirmed_for_restore(
    st: &AppState,
    controller: cross_cloud::Controller<'_>,
    target: &str,
    prior_direct: super::chain_runtime::RestorePriorDirectKind,
    owed_direct_teardown: bool,
    origin_ownership_seq: u64,
) -> Result<crate::commands::TopologyVersion, CatError> {
    let (_, confirmed_version) = select_guard_target_confirmed_with_plan(
        st,
        controller,
        target,
        super::chain_runtime::PendingSelectorPlan {
            attempt_id: 0,
            origin: super::chain_runtime::PendingSelectorOrigin::GuardRestore,
            origin_ownership_seq,
            inhibitions: Vec::new(),
            pending_quarantines: Vec::new(),
            owned_graces: Vec::new(),
            hard_drain_entries: Vec::new(),
            restore_prior_direct: prior_direct,
            owed_direct_teardown: owed_direct_teardown
                || matches!(
                    prior_direct,
                    super::chain_runtime::RestorePriorDirectKind::GuardOuterDirect
                ),
            drain_retry_count: 0,
            created_at: Some(Instant::now()),
        },
    )
    .await?;
    Ok(confirmed_version)
}

/// Maximum age between a pending return inhibition's `recorded_at` and the frozen confirmation
/// observation timestamp (`reconcile_observed_at` or immediate confirmation instant), reusing the
/// single source of truth `PENDING_SELECTOR_INHIBIT_WINDOW` shared with `chain_runtime` plan
/// handoff (240s, covering the 180s unreadable pending-selector retry budget plus margin).
pub(super) use super::chain_runtime::PENDING_SELECTOR_INHIBIT_WINDOW as PREACCEL_PENDING_INHIBIT_CONFIRM_WINDOW;

/// Summary of one deduplicated inhibition entry committed during immediate or delayed confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CommittedPendingInhibit {
    pub is_global: bool,
    pub relay_label: String,
    pub strikes: u32,
    pub duration: Duration,
}

impl CommittedPendingInhibit {
    /// Unified human-readable clause shared by immediate confirmation (`SwitchToBackup`,
    /// `cross_cloud::run_forced_tick`) and delayed reconciliation (`reconcile_selector`).
    pub(super) fn summary_clause(&self) -> String {
        let mins = self.duration.as_secs() / 60;
        if self.is_global {
            format!(
                "已对高延迟中转「{}」启用 {} 分钟回切抑制（第 {} 次）",
                self.relay_label, mins, self.strikes
            )
        } else {
            format!(
                "已对中转「{}」在当前出口启用 {} 分钟回切抑制（第 {} 次）",
                self.relay_label, mins, self.strikes
            )
        }
    }
}

/// Format all committed inhibitions into a unified log suffix (empty when none committed),
/// prefixing each clause with `separator` (e.g. `"；"` or `"，"`).
pub(super) fn format_committed_inhibit_clauses(
    committed: &[CommittedPendingInhibit],
    separator: &str,
) -> String {
    let mut out = String::new();
    for item in committed {
        out.push_str(separator);
        out.push_str(&item.summary_clause());
    }
    out
}

/// Unified return-inhibition settlement helper shared by immediate confirmation (`SwitchToBackup`,
/// `cross_cloud::run_forced_tick`) and delayed reconciliation (`reconcile_selector`):
/// - Matches ONLY inhibitions whose original `expected_target == observed_target`;
/// - Evaluates staleness strictly against the frozen `observed_at` instant (NEVER post-drain
///   `Instant::now()`), with a 240s window covering the 180s unreadable-plan retry budget;
/// - Skips any inhibition whose `departed_relay_name` is still present in `active_carrier_set`;
/// - Deduplicates `(entry_key, relay_dial_key)` within the same settlement pass (covering exact
///   `(entry_key, relay_dial_keys)` duplicates and partial key overlaps) so a single confirmation
///   never double-escalates strikes.
pub(super) fn commit_pending_selector_inhibitions(
    st: &AppState,
    inhibitions: &[super::chain_runtime::PendingSelectorInhibit],
    observed_target: &str,
    active_carrier_set: &HashSet<&str>,
    observed_at: Instant,
) -> Vec<CommittedPendingInhibit> {
    let mut seen_entry_dial_keys: HashSet<(&str, &str)> = HashSet::new();
    let mut committed: Vec<CommittedPendingInhibit> = Vec::new();
    for inh in inhibitions {
        if inh.expected_target != observed_target {
            continue;
        }
        if observed_at.saturating_duration_since(inh.recorded_at)
            > PREACCEL_PENDING_INHIBIT_CONFIRM_WINDOW
        {
            continue;
        }
        let departed = inh.departed_relay_name.trim();
        if !departed.is_empty() && active_carrier_set.contains(departed) {
            continue;
        }
        let is_global = inh.entry_key == commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY;
        let mut first_record: Option<(String, u32, Duration)> = None;
        for dk in &inh.relay_dial_keys {
            if !seen_entry_dial_keys.insert((inh.entry_key.as_str(), dk.as_str())) {
                continue;
            }
            let (strikes, dur) =
                st.record_preaccel_exit_relay_inhibit(&inh.entry_key, dk, inh.recorded_at);
            if first_record.is_none() {
                let relay_label = if departed.is_empty() {
                    dk.clone()
                } else {
                    departed.to_string()
                };
                first_record = Some((relay_label, strikes, dur));
            }
        }
        if let Some((relay_label, strikes, duration)) = first_record {
            committed.push(CommittedPendingInhibit {
                is_global,
                relay_label,
                strikes,
                duration,
            });
        }
    }
    committed
}

/// Resolve the set of compiled relay proxy names currently under active return inhibition
/// (global `"*"` high-latency inhibition plus active-exit per-exit inhibition).
///
/// Acquires each lock briefly and strictly sequentially (never nested) so callers outside any
/// DB/config lock can invoke it safely without introducing lock-order cycles.
///
/// When `fail_closed_if_per_exit_unresolvable` is `true` (used while pinned on a backup to avoid
/// rebounding onto an exit-blackholed relay if DB lock or topology is transiently unavailable) and
/// active per-exit inhibitions exist, returns all relay names in `relay_lookup`. Otherwise, falls
/// back to honoring all active global (`"*"`) inhibitions without flattening backup ordering.
pub(super) fn resolve_inhibited_return_relay_names(
    st: &AppState,
    version: commands::TopologyVersion,
    relay_lookup: &HashMap<String, &PreAccelRelay>,
    now: Instant,
    fail_closed_if_per_exit_unresolvable: bool,
) -> HashSet<String> {
    if !st.has_any_active_preaccel_exit_relay_inhibit(now) {
        return HashSet::new();
    }
    let db_snap = st.storage.try_lock().ok().and_then(|db| {
        let nodes = db.list_nodes().ok()?;
        let groups = db.list_multi_groups().ok()?;
        Some((nodes, groups))
    });
    let live_cfg = st.snapshot_config();
    let (snap_ver, topology) = st.routing_snapshot();
    if snap_ver == version
        && !topology.bindings.is_empty()
        && let Some((nodes, groups)) = db_snap
    {
        let partitioned_entries = commands::resolve_partitioned_preaccel_entry_host_keys(
            &live_cfg, &nodes, &groups, &topology,
        );
        let partitioned_inhibits =
            st.snapshot_partitioned_inhibited_relay_dial_keys(&partitioned_entries, now);
        if !partitioned_inhibits.independent_only_per_exit.is_empty() {
            tracing::debug!(
                independent_only_count = partitioned_inhibits.independent_only_per_exit.len(),
                primary_count = partitioned_inhibits.primary_per_exit.len(),
                relay_wide_count = partitioned_inhibits.relay_wide.len(),
                "isolated non-primary independent-group per-exit relay return inhibitions from primary route"
            );
        }
        let inhibited_dks = partitioned_inhibits.effective_for_primary_return();
        relay_lookup
            .iter()
            .filter(|(_, r)| inhibited_dks.contains(&PreAccelGuardState::relay_dial_key(r)))
            .map(|(name, _)| name.clone())
            .collect()
    } else if fail_closed_if_per_exit_unresolvable
        && st.has_any_active_per_exit_preaccel_relay_inhibit(now)
    {
        // Fail-closed while pinned if DB lock is transiently busy or topology just shifted
        // and exit-specific inhibitions exist: hold the healthy pinned backup for one more
        // 45s tick rather than risking a rebound onto an exit-blackholed relay.
        relay_lookup.keys().cloned().collect()
    } else {
        // Even when unpinned, escaping DIRECT, ranking E2E backups, or transiently unable to
        // resolve active exit `entry_keys`, still honor all active global (`"*"`) high-latency
        // return inhibitions without blocking escape or flattening backup ordering on a DB miss.
        let empty_entries = HashSet::new();
        let inhibited_dks = st.snapshot_inhibited_relay_dial_keys_for_entries(&empty_entries, now);
        relay_lookup
            .iter()
            .filter(|(_, r)| inhibited_dks.contains(&PreAccelGuardState::relay_dial_key(r)))
            .map(|(name, _)| name.clone())
            .collect()
    }
}

async fn select_guard_target_confirmed_with_inhibit_and_quarantines(
    st: &AppState,
    controller: cross_cloud::Controller<'_>,
    target: &str,
    pending_inhibit: Option<super::chain_runtime::PendingSelectorInhibit>,
    pending_quarantines: Vec<super::chain_runtime::PendingSelectorQuarantine>,
    origin_ownership_seq: u64,
) -> Result<
    (
        Vec<super::chain_runtime::PendingSelectorInhibit>,
        Vec<super::chain_runtime::PendingSelectorQuarantine>,
    ),
    CatError,
> {
    let (plan, _) = select_guard_target_confirmed_with_plan(
        st,
        controller,
        target,
        super::chain_runtime::PendingSelectorPlan {
            attempt_id: 0,
            origin: super::chain_runtime::PendingSelectorOrigin::GuardSwitch,
            origin_ownership_seq,
            inhibitions: pending_inhibit.into_iter().collect(),
            pending_quarantines,
            owned_graces: Vec::new(),
            hard_drain_entries: Vec::new(),
            restore_prior_direct: super::chain_runtime::RestorePriorDirectKind::None,
            owed_direct_teardown: false,
            drain_retry_count: 0,
            created_at: Some(Instant::now()),
        },
    )
    .await?;
    Ok(plan
        .map(|p| {
            (
                p.inhibitions
                    .into_iter()
                    .filter(|inh| inh.expected_target == target)
                    .collect(),
                p.pending_quarantines
                    .into_iter()
                    .filter(|pq| pq.expected_target == target)
                    .collect(),
            )
        })
        .unwrap_or_default())
}

async fn select_guard_target_confirmed_with_plan(
    st: &AppState,
    controller: cross_cloud::Controller<'_>,
    target: &str,
    plan: super::chain_runtime::PendingSelectorPlan,
) -> Result<(Option<super::chain_runtime::PendingSelectorPlan>, crate::commands::TopologyVersion), CatError> {
    let session = st.routing_snapshot().0.core_session_id;
    if st.chain_runtime.pending_selector(session).is_some() {
        // Definitive pre-PUT rejection: immediately revoke owned provisional grace IDs.
        for g in &plan.owned_graces {
            st.remove_preaccel_smooth_return_grace(g.grace_id);
        }
        return Err(CatError::Process("国内提速入口上次切换仍待核对".into()));
    }
    let (attempt_id, superseded_graces) = st
        .chain_runtime
        .mark_selector_write_with_plan(session, target, plan);
    for stale_gid in superseded_graces {
        st.remove_preaccel_smooth_return_grace(stale_gid);
    }
    if attempt_id == 0 {
        return Err(CatError::Process(
            "国内提速入口切换计划已被新会话或手动选择覆盖，已取消写入".into(),
        ));
    }
    st.bump_route_selection();
    let version = st.routing_snapshot().0;
    // Note: if PUT or readback fails ambiguously, `plan` (including `owned_graces`,
    // `hard_drain_entries`, `inhibitions`, and `owed_direct_teardown`) stays attached to
    // `pending_selector` so `reconcile_selector` settles them against the real observed route.
    st.adapter.select_group_proxy(PREACCEL_SELECT_GROUP, target).await?;
    if !controller.confirms_selection(target).await || !st.is_routing_version(version) {
        return Err(CatError::Process("国内提速入口切换尚未确认".into()));
    }
    Ok((
        st.chain_runtime
            .resolve_selector_attempt(session, target, attempt_id),
        version,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PostRestoreInnerState {
    SingleRelay(String),
    LoadBalance(Vec<String>),
    ConfirmedDirect,
    Unreadable,
}

async fn read_post_restore_inner_state(
    controller: cross_cloud::Controller<'_>,
    timeout_budget: Duration,
) -> PostRestoreInnerState {
    tokio::time::timeout(timeout_budget, async {
        let fb = controller.get(PREACCEL_FALLBACK_GROUP).await?;
        if !group_members_semantically_consistent(&fb) {
            return None;
        }
        let now_name = fb.now?;
        if now_name == PREACCEL_LB_GROUP {
            let lb = controller.get(PREACCEL_LB_GROUP).await?;
            if !group_members_semantically_consistent(&lb) {
                return None;
            }
            let members: Vec<String> = lb
                .all
                .into_iter()
                .filter(|m| !is_control_proxy_entry(m))
                .collect();
            if members.is_empty() {
                return None;
            }
            Some(PostRestoreInnerState::LoadBalance(members))
        } else if now_name.eq_ignore_ascii_case("DIRECT") {
            Some(PostRestoreInnerState::ConfirmedDirect)
        } else if !is_control_proxy_entry(&now_name) {
            Some(PostRestoreInnerState::SingleRelay(now_name))
        } else {
            None
        }
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(PostRestoreInnerState::Unreadable)
}

/// Apply any pending explicit user/CLI `clear_pin` signal to this single-threaded guard state
/// (clearing local pin/DIRECT/blackhole ownership and bounded older shared DIRECT debt, and
/// advancing `guard_state.ownership_seq` monotonically).
///
/// Called both at the top of each guard tick AND inside `config_transition_lock.try_lock()`
/// immediately before evaluating async external handoffs (`emergency_pinned_backup` /
/// `PendingSelectorPlan`), strictly separating:
/// - "this guard thread had not yet drained an earlier manual clear M" (resolved cleanly in-lock
///   without discarding valid post-M handoffs!)
/// vs
/// - "the handoff/plan itself was created BEFORE manual clear M" (`last_manual_clear_pin_seq() >
///   origin_ownership_seq`, which MUST discard/revoke the stale handoff/plan!).
fn apply_pending_clear_pin_to_guard(st: &AppState, guard_state: &mut PreAccelGuardState) {
    if let Some((clear_pin_seq, clear_pin_session_id)) = st.take_preaccel_guard_clear_pin()
        && should_clear_guard_local_ownership(
            clear_pin_seq,
            clear_pin_session_id,
            guard_state.ownership_seq,
            guard_state.ownership_session_id,
        )
    {
        st.chain_runtime
            .clear_owed_degraded_direct_teardown_up_to_seq(clear_pin_session_id, clear_pin_seq);
        guard_state.pinned_backup_by_guard = None;
        guard_state.e2e_blackholed_relays.clear();
        guard_state.last_departed_relay = None;
        guard_state.last_switch_at = None;
        guard_state.degraded_to_direct_by_guard = false;
        guard_state.pending_degraded_direct_teardown = false;
        guard_state.last_observed_active_carriers.clear();
        guard_state.direct_recovery_domestic_cursor = 0;
        guard_state.direct_recovery_e2e_cursor = 0;
        guard_state.consecutive_recovery_rounds = 0;
        guard_state.consecutive_high_latency_rounds = 0;
        guard_state.ownership_seq = clear_pin_seq;
        guard_state.ownership_session_id =
            guard_state.ownership_session_id.max(clear_pin_session_id);
    }
}

/// Narrow degraded-DIRECT teardown helper shared by immediate `RestoreAutoFallback`,
/// `reconcile_selector` (for ANY origin leaving DIRECT), and bounded post-recovery retries.
/// Clears `guard_state.pending_degraded_direct_teardown` ONLY when `settled_degraded_direct` is
/// true, and retires shared DIRECT teardown debt ONLY up to the exact `owed_direct_seq_before`
/// captured before draining so a concurrent newer control-plane DIRECT debt is NEVER wiped!
async fn settle_owed_degraded_direct_teardown(
    st: &AppState,
    version: crate::commands::TopologyVersion,
    guard_state: &mut PreAccelGuardState,
    keep_relay: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    context_label: &str,
) {
    let owed_direct_seq_before = st
        .chain_runtime
        .peek_owed_degraded_direct_teardown_seq(version.core_session_id);
    let direct_targets = vec![PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()];
    guard_state
        .drained_degraded_relays
        .insert(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
    let pre_affected: HashSet<String> = direct_targets.iter().cloned().collect();
    st.reset_relay_path_storms_with_departed_list(&pre_affected, &["DIRECT"]);
    let empty_overrides: HashMap<String, Option<Instant>> = HashMap::new();
    let drain_res = drain_guard_zombie_connections_for_faulty_relays(
        st,
        &direct_targets,
        keep_relay,
        healthy_affinity_relays,
        context_label,
        true,
        true,
        &["DIRECT"],
        Some((version, &empty_overrides)),
        Some(&mut guard_state.drained_degraded_relays),
        None,
    )
    .await;
    if drain_res.settled_degraded_direct && st.is_routing_version(version) {
        guard_state.pending_degraded_direct_teardown = false;
        if let Some(settled_seq) = owed_direct_seq_before {
            st.chain_runtime
                .clear_owed_degraded_direct_teardown_if_at_most(
                    version.core_session_id,
                    settled_seq,
                );
        }
    } else {
        guard_state.pending_degraded_direct_teardown = true;
        st.chain_runtime
            .mark_owed_degraded_direct_teardown_with_seq(
                version.core_session_id,
                st.next_preaccel_guard_ownership_seq(),
            );
    }
}

/// Shared four-state inner-carrier settlement used by BOTH immediate `RestoreAutoFallback` AND
/// delayed `reconcile_selector` so outer handoff, inner departure from DIRECT, degraded-DIRECT
/// teardown completion, and restoration timestamps/flags stay 100% equivalent across both paths!
#[allow(clippy::too_many_arguments)]
async fn settle_restore_fallback_inner_state(
    st: &AppState,
    version: crate::commands::TopologyVersion,
    guard_state: &mut PreAccelGuardState,
    inner_state: PostRestoreInnerState,
    prior_direct: super::chain_runtime::RestorePriorDirectKind,
    plan_owed_direct_teardown: bool,
    prev_last_switch_at: Option<Instant>,
    prev_last_switch_was_restore: bool,
    healthy_affinity_relays: &HashSet<String>,
    observed_at: Instant,
    retry_count: u8,
    origin_ownership_seq: u64,
) -> PreAccelGuardTickOutcome {
    let owed_direct_teardown = plan_owed_direct_teardown
        || matches!(
            prior_direct,
            super::chain_runtime::RestorePriorDirectKind::GuardOuterDirect
        )
        || guard_state.pending_degraded_direct_teardown
        || st
            .chain_runtime
            .has_owed_degraded_direct_teardown(version.core_session_id);
    guard_state.degraded_to_direct_by_guard = false;
    guard_state.pinned_backup_by_guard = None;
    match inner_state {
        PostRestoreInnerState::SingleRelay(actual_head) => {
            guard_state.last_observed_actual_relay = Some(actual_head.clone());
            guard_state.last_observed_active_carriers =
                [actual_head.clone()].into_iter().collect();
            guard_state.direct_recovery_domestic_cursor = 0;
            guard_state.direct_recovery_e2e_cursor = 0;
            guard_state.last_switch_at = Some(Instant::now());
            guard_state.last_switch_was_restore = true;
            guard_state.consecutive_recovery_rounds = 0;
            guard_state.consecutive_high_latency_rounds = 0;
            st.chain_runtime
                .sync_active_relay_selection_only(actual_head.clone(), false);
            if owed_direct_teardown {
                settle_owed_degraded_direct_teardown(
                    st,
                    version,
                    guard_state,
                    Some(&actual_head),
                    healthy_affinity_relays,
                    &format!(
                        "国内提速中转已恢复（{actual_head}）并切回「{PREACCEL_FALLBACK_GROUP}」"
                    ),
                )
                .await;
            }
            st.record_preaccel_auto_switch_at();
            st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                version.core_session_id,
                &[actual_head],
                observed_at,
            );
            PreAccelGuardTickOutcome::SmoothRestored
        }
        PostRestoreInnerState::LoadBalance(live_lb_members) => {
            guard_state.last_observed_actual_relay = None;
            guard_state.last_observed_active_carriers =
                live_lb_members.iter().cloned().collect();
            guard_state.direct_recovery_domestic_cursor = 0;
            guard_state.direct_recovery_e2e_cursor = 0;
            guard_state.last_switch_at = Some(Instant::now());
            guard_state.last_switch_was_restore = true;
            guard_state.consecutive_recovery_rounds = 0;
            guard_state.consecutive_high_latency_rounds = 0;
            st.chain_runtime.sync_non_relay_selection(false);
            if owed_direct_teardown {
                settle_owed_degraded_direct_teardown(
                    st,
                    version,
                    guard_state,
                    None,
                    healthy_affinity_relays,
                    &format!("国内提速多云均衡池已恢复并切回「{PREACCEL_FALLBACK_GROUP}」"),
                )
                .await;
            }
            st.record_preaccel_auto_switch_at();
            st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                version.core_session_id,
                &live_lb_members,
                observed_at,
            );
            PreAccelGuardTickOutcome::SmoothRestored
        }
        PostRestoreInnerState::ConfirmedDirect => {
            // Outer selector returned to `PREACCEL_FALLBACK_GROUP`, yet inner fallback is STILL
            // on `DIRECT`: roll back premature restore timestamp/flag, keep degraded_direct=true,
            // remember owed DIRECT teardown, and NEVER kill active DIRECT tunnels!
            guard_state.last_observed_actual_relay = None;
            guard_state.last_observed_active_carriers.clear();
            guard_state.last_switch_at = prev_last_switch_at;
            guard_state.last_switch_was_restore = prev_last_switch_was_restore;
            if owed_direct_teardown {
                guard_state.pending_degraded_direct_teardown = true;
                st.chain_runtime
                    .mark_owed_degraded_direct_teardown_with_seq(
                        version.core_session_id,
                        st.next_preaccel_guard_ownership_seq(),
                    );
            }
            st.chain_runtime.sync_non_relay_selection(true);
            PreAccelGuardTickOutcome::Noop
        }
        PostRestoreInnerState::Unreadable => {
            // Inner carrier unreadable/inconsistent: do NOT commit restore timestamp/flag, do NOT
            // drain DIRECT tunnels, and re-queue bounded pending verification for `reconcile_selector`!
            guard_state.last_observed_actual_relay = None;
            guard_state.last_observed_active_carriers.clear();
            guard_state.last_switch_at = prev_last_switch_at;
            guard_state.last_switch_was_restore = prev_last_switch_was_restore;
            if owed_direct_teardown {
                guard_state.pending_degraded_direct_teardown = true;
                st.chain_runtime
                    .mark_owed_degraded_direct_teardown_with_seq(
                        version.core_session_id,
                        st.next_preaccel_guard_ownership_seq(),
                    );
                st.chain_runtime.sync_non_relay_selection(true);
            }
            if retry_count < 3 {
                let _ = st.chain_runtime.requeue_selector_plan_if_empty(
                    version.core_session_id,
                    PREACCEL_FALLBACK_GROUP,
                    super::chain_runtime::PendingSelectorPlan {
                        attempt_id: 0,
                        origin: super::chain_runtime::PendingSelectorOrigin::GuardRestore,
                        origin_ownership_seq,
                        inhibitions: Vec::new(),
                        pending_quarantines: Vec::new(),
                        owned_graces: Vec::new(),
                        hard_drain_entries: Vec::new(),
                        restore_prior_direct: prior_direct,
                        owed_direct_teardown,
                        drain_retry_count: retry_count.saturating_add(1),
                        created_at: Some(Instant::now()),
                    },
                );
            }
            PreAccelGuardTickOutcome::Noop
        }
    }
}

/// Shared deferred hard-drain settlement used by BOTH `reconcile_selector` AND the independent
/// non-blocking debt slot:
/// - Fail-CLOSED when either `list_preaccel_relays(true)` or `list_host_relay_affinities()` fails
///   (never collapses an affinity DB error into an empty protection set);
/// - Conservatively protects ALL configured per-host affinity relays AND drains `global_only = true`
///   so global entry departure cleanup NEVER severs healthy per-host affinity streams;
/// - Uses per-entry `Some(entry.observed_at)` grace override cutoffs so newer reservations or newer
///   confirmed graces strictly block stale deferred hard candidates;
/// - Retires confirmed graces strictly AFTER `drain_res` settles (per-entry `entry.observed_at`),
///   and moves unsettled failures into the independent `deferred_hard_drain_debt` slot instead of
///   re-occupying `unconfirmed_selection`!
async fn drain_deferred_hard_entries_debt(
    st: &AppState,
    version: crate::commands::TopologyVersion,
    guard: &mut PreAccelGuardState,
    entries: &[super::chain_runtime::PendingHardDrainEntry],
    retry_count: u8,
    active_carrier_set: &HashSet<&str>,
    keep_single: Option<&str>,
) -> (bool, HashSet<String>) {
    if entries.is_empty() {
        return (false, HashSet::new());
    }
    let live_db_snap = st.storage.lock().ok().and_then(|db| {
        let mut relays = db.list_preaccel_relays(true).ok()?;
        let affinities = db.list_host_relay_affinities().ok()?;
        relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let aff_ids: HashSet<String> = affinities
            .into_values()
            .flat_map(|aff| aff.relay_ids.into_iter())
            .collect();
        Some((relays, aff_ids))
    });
    let Some((db_relays_list, aff_ids)) = live_db_snap else {
        // Strict fail-closed: DB or affinity knowledge incomplete — defer to independent debt slot!
        let retry: Vec<_> = entries
            .iter()
            .filter(|e| {
                !is_control_proxy_entry(&e.relay_name)
                    && !active_carrier_set.contains(e.relay_name.as_str())
                    && e.observed_at.elapsed() <= Duration::from_secs(180)
            })
            .cloned()
            .collect();
        st.chain_runtime.enqueue_deferred_hard_drain_debt(
            version.core_session_id,
            retry,
            retry_count.saturating_add(1),
        );
        return (false, HashSet::new());
    };
    let live_guidance = st
        .chain_runtime
        .live_preaccel_relay_guidance(Duration::from_secs(600));
    let id_to_name = commands::build_compiled_preaccel_relay_id_to_name(&db_relays_list);
    // Conservatively protect ALL configured affinity relays (matching `collect_healthy_affinity_relay_names`
    // for unsampled affinity relays); combined with `global_only = true`, deferred global departure
    // cleanup never touches per-host affinity streams.
    let mut conservative_affinity_relays: HashSet<String> = HashSet::new();
    let mut relay_by_compiled_name: HashMap<String, PreAccelRelay> = HashMap::new();
    for r in &db_relays_list {
        let cname = id_to_name
            .get(&r.id)
            .cloned()
            .unwrap_or_else(|| r.name.trim().to_string());
        if aff_ids.contains(&r.id) {
            conservative_affinity_relays.insert(cname.clone());
        }
        relay_by_compiled_name.insert(cname, r.clone());
    }
    let mut authorized_entries: Vec<&super::chain_runtime::PendingHardDrainEntry> = Vec::new();
    for entry in entries {
        if is_control_proxy_entry(&entry.relay_name)
            || active_carrier_set.contains(entry.relay_name.as_str())
            || entry.observed_at.elapsed() > Duration::from_secs(180)
        {
            continue;
        }
        let Some(live_relay) = relay_by_compiled_name.get(&entry.relay_name) else {
            continue;
        };
        if let Some(ref expected_fp) = entry.dial_fingerprint
            && commands::preaccel_relay_endpoint_fingerprint(live_relay) != *expected_fp
        {
            // Relay endpoint was edited to a new generation: never kill streams on new fp.
            continue;
        }
        let still_hard_faulty = live_guidance.as_ref().is_some_and(|g| {
            g.hard_unhealthy_relay_names.contains(&entry.relay_name)
                || g.high_latency_relay_names.contains(&entry.relay_name)
        }) || catcloud_core::preaccel::generator::is_relay_hard_degraded_in_pool(
            live_relay,
            &db_relays_list,
        ) || is_relay_throughput_collapsed(live_relay);
        if still_hard_faulty {
            authorized_entries.push(entry);
        }
    }
    if authorized_entries.is_empty() {
        return (false, conservative_affinity_relays);
    }
    let authorized_names: Vec<String> = authorized_entries
        .iter()
        .map(|e| e.relay_name.clone())
        .collect();
    let hard_override_cutoffs: HashMap<String, Option<Instant>> = authorized_entries
        .iter()
        .map(|e| (e.relay_name.clone(), Some(e.observed_at)))
        .collect();
    let departed_global_owned: Vec<String> = authorized_entries
        .iter()
        .filter(|e| e.was_active_before)
        .map(|e| e.relay_name.clone())
        .collect();
    let dep_refs: Vec<&str> = departed_global_owned.iter().map(String::as_str).collect();
    let dep_scope_set: HashSet<String> = departed_global_owned.iter().cloned().collect();
    // Do NOT delete confirmed graces BEFORE `drain_res` settles! Any concurrent reservation or
    // newer confirmed grace (`started_at >= entry.observed_at`) blocks the stale deferred drain
    // inside `hold_grace_guard`, and settled relays retire strictly older graces AFTER completion.
    let drain_res = drain_guard_zombie_connections_for_faulty_relays(
        st,
        &authorized_names,
        keep_single,
        &conservative_affinity_relays,
        "看门狗延迟对账确认旧硬故障中转已离场",
        false,
        true,
        &dep_refs,
        Some((version, &hard_override_cutoffs)),
        Some(&mut guard.drained_degraded_relays),
        Some(&dep_scope_set),
    )
    .await;
    let settled_set: HashSet<&str> = drain_res
        .settled_concrete_relays
        .iter()
        .map(String::as_str)
        .collect();
    if st.is_routing_version(version) && !settled_set.is_empty() {
        for entry in &authorized_entries {
            if settled_set.contains(entry.relay_name.as_str()) {
                st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                    version.core_session_id,
                    &[entry.relay_name.clone()],
                    entry.observed_at,
                );
            }
        }
    }
    // Re-queue unsettled entries whenever controller/close errored OR an intra-session routing
    // change aborted drain before closing (NEVER dropping debt when the session is still alive,
    // and NEVER overwriting a newer core session's slot if the session itself rotated!).
    if (drain_res.had_concrete_error || drain_res.aborted_by_version_or_shutdown)
        && st.last_known_core_session_id() == version.core_session_id
    {
        let retry_entries: Vec<_> = authorized_entries
            .into_iter()
            .filter(|e| !settled_set.contains(e.relay_name.as_str()))
            .cloned()
            .collect();
        st.chain_runtime.enqueue_deferred_hard_drain_debt(
            version.core_session_id,
            retry_entries,
            retry_count.saturating_add(1),
        );
    }
    (
        !drain_res.settled_concrete_relays.is_empty(),
        conservative_affinity_relays,
    )
}

/// Unified release policy for BOTH unreadable outer-selector AND unreadable inner-fallback
/// expiration paths inside `reconcile_selector`:
/// - First drains any pending `clear_pin` onto `guard` so local guard state catches up cleanly
///   without mistaking an unapplied manual clear for superseding a POST-manual plan;
/// - Checks STRICTLY whether the plan itself predates the latest manual clear
///   (`last_manual_clear_pin_seq() > expired_plan.origin_ownership_seq`);
/// - When superseded, revokes ONLY the plan's owned grace reservations and NEVER resurrects
///   DIRECT teardown debt, `sync_non_relay_selection(true)`, or deferred hard-drain debt!
fn release_expired_unreadable_pending_plan(
    st: &AppState,
    core_session_id: u64,
    guard: &mut PreAccelGuardState,
    expired_plan: super::chain_runtime::PendingSelectorPlan,
    sync_non_relay_direct_if_owed: bool,
) {
    apply_pending_clear_pin_to_guard(st, guard);
    let expired_superseded = st.last_manual_clear_pin_seq() > expired_plan.origin_ownership_seq;
    if expired_superseded {
        for g in &expired_plan.owned_graces {
            st.remove_preaccel_smooth_return_grace(g.grace_id);
        }
        return;
    }
    for g in &expired_plan.owned_graces {
        let _ = st.confirm_preaccel_smooth_return_grace(g.grace_id, None);
    }
    if expired_plan.owed_direct_teardown
        || matches!(
            expired_plan.restore_prior_direct,
            super::chain_runtime::RestorePriorDirectKind::GuardOuterDirect
        )
    {
        guard.pending_degraded_direct_teardown = true;
        st.chain_runtime
            .mark_owed_degraded_direct_teardown_with_seq(
                core_session_id,
                st.next_preaccel_guard_ownership_seq(),
            );
        if sync_non_relay_direct_if_owed {
            st.chain_runtime.sync_non_relay_selection(true);
        }
    }
    st.chain_runtime.enqueue_deferred_hard_drain_debt(
        core_session_id,
        expired_plan.hard_drain_entries,
        0,
    );
}

/// Reconcile a pending selector write in `unconfirmed_selection`.
/// Returns `true` when the pending selector slot is now clear (settled OR released after hitting
/// bounded unreadable retry/TTL limits), allowing normal health checks / DIRECT escape to proceed.
async fn reconcile_selector(
    st: &AppState,
    controller: cross_cloud::Controller<'_>,
    guard: &mut PreAccelGuardState,
    expected: &str,
) -> bool {
    let Ok(_lock) = st.config_transition_lock.try_lock() else {
        return false;
    };
    apply_pending_clear_pin_to_guard(st, guard);
    let version = st.routing_snapshot().0;
    if st
        .chain_runtime
        .pending_selector(version.core_session_id)
        .as_deref()
        != Some(expected)
    {
        return true;
    }
    let prev_last_switch_at = guard.last_switch_at;
    let prev_last_switch_was_restore = guard.last_switch_was_restore;
    let outer_name = tokio::time::timeout(Duration::from_millis(500), async {
        let selected = controller.get(PREACCEL_SELECT_GROUP).await?;
        if !group_members_semantically_consistent(&selected) {
            return None;
        }
        selected.now
    })
    .await
    .ok()
    .flatten();
    let Some(name) = outer_name else {
        if let Some(expired_plan) = st.chain_runtime.advance_unreadable_pending_selector_attempt(
            version.core_session_id,
            expected,
            3,
            Duration::from_secs(180),
        ) {
            release_expired_unreadable_pending_plan(
                st,
                version.core_session_id,
                guard,
                expired_plan,
                false,
            );
            return true;
        }
        return false;
    };
    if !st.is_routing_version(version) {
        return false;
    }
    let inner_state_if_fallback = if name == PREACCEL_FALLBACK_GROUP {
        Some(read_post_restore_inner_state(controller, Duration::from_millis(600)).await)
    } else if is_preaccel_lb_group_name(&name) {
        let lb_res = tokio::time::timeout(
            Duration::from_millis(600),
            controller.get(&name),
        )
        .await
        .ok()
        .flatten();
        Some(match lb_res.filter(group_members_semantically_consistent) {
            Some(info) => {
                let members: Vec<String> = info
                    .all
                    .into_iter()
                    .filter(|m| !is_control_proxy_entry(m))
                    .collect();
                if members.is_empty() {
                    PostRestoreInnerState::Unreadable
                } else {
                    PostRestoreInnerState::LoadBalance(members)
                }
            }
            None => PostRestoreInnerState::Unreadable,
        })
    } else {
        None
    };
    if !st.is_routing_version(version) {
        return false;
    }

    // Bounded unreadable inner fallback handling across BOTH pure `GuardRestore` AND mixed plans
    // (`CtrlReload` / `GuardSwitch`): uses the exact same manual-supersede-guarded expiration
    // helper as unreadable outer readbacks!
    if matches!(
        inner_state_if_fallback,
        Some(PostRestoreInnerState::Unreadable)
    ) {
        if let Some(expired_plan) = st.chain_runtime.advance_unreadable_pending_selector_attempt(
            version.core_session_id,
            expected,
            3,
            Duration::from_secs(180),
        ) {
            release_expired_unreadable_pending_plan(
                st,
                version.core_session_id,
                guard,
                expired_plan,
                true,
            );
            return true;
        }
        return false;
    }

    // Freeze the observation timestamp right when the controller readbacks yield a valid live
    // observation (before plan resolution and any async drain), aligning with immediate confirmation.
    let reconcile_observed_at = Instant::now();

    let (actual, lb_active_members, effective_direct) = match &inner_state_if_fallback {
        Some(PostRestoreInnerState::SingleRelay(head)) => (Some(head.clone()), Vec::new(), false),
        Some(PostRestoreInnerState::LoadBalance(members)) => (None, members.clone(), false),
        Some(PostRestoreInnerState::ConfirmedDirect) => (None, Vec::new(), true),
        Some(PostRestoreInnerState::Unreadable) => return false,
        None => {
            let eff_dir = name.eq_ignore_ascii_case("DIRECT");
            let single = (!is_control_proxy_entry(&name)).then(|| name.clone());
            (single, Vec::new(), eff_dir)
        }
    };
    let outer_is_guard_direct = name.eq_ignore_ascii_case("DIRECT");
    let pinned_single = !is_control_proxy_entry(&name);
    let pinned_guard_target =
        pinned_single || (is_preaccel_lb_group_name(&name) && name != PREACCEL_LB_GROUP);
    let mut active_carriers: Vec<String> = Vec::new();
    if let Some(ref single) = actual {
        active_carriers.push(single.clone());
    }
    for m in &lb_active_members {
        if !active_carriers.contains(m) {
            active_carriers.push(m.clone());
        }
    }
    let active_carrier_set: HashSet<&str> = active_carriers.iter().map(String::as_str).collect();
    let landing_label = if let Some(ref single) = actual {
        single.as_str()
    } else if !lb_active_members.is_empty() {
        PREACCEL_LB_GROUP
    } else if effective_direct {
        "DIRECT"
    } else {
        name.as_str()
    };
    let resolved_plan = st
        .chain_runtime
        .resolve_selector_with_plan(version.core_session_id, expected);

    // Sync any newly arrived `clear_pin` onto local guard state first, then judge STRICTLY whether
    // THIS plan itself was superseded by a newer explicit user/CLI selection
    // (`last_manual_clear_pin_seq() > plan_origin_seq`). A valid post-manual plan created at
    // `origin_ownership_seq >= last_manual_clear_pin_seq()` MUST NEVER be discarded merely because
    // this watchdog thread had not yet drained the earlier manual clear at tick entry!
    apply_pending_clear_pin_to_guard(st, guard);
    let plan_origin_seq = resolved_plan
        .as_ref()
        .map(|p| p.origin_ownership_seq)
        .unwrap_or(0);
    let manual_superseded = st.last_manual_clear_pin_seq() > plan_origin_seq;
    if manual_superseded {
        if let Some(ref plan) = resolved_plan {
            for g in &plan.owned_graces {
                st.remove_preaccel_smooth_return_grace(g.grace_id);
            }
        }
        guard.last_observed_actual_relay = actual.clone();
        guard.last_observed_active_carriers = if let Some(ref relay_name) = actual {
            [relay_name.clone()].into_iter().collect()
        } else if !lb_active_members.is_empty() {
            lb_active_members.iter().cloned().collect()
        } else {
            HashSet::new()
        };
        if !effective_direct && !guard.last_observed_active_carriers.is_empty() {
            guard.direct_recovery_domestic_cursor = 0;
            guard.direct_recovery_e2e_cursor = 0;
        }
        if let Some(ref relay_name) = actual {
            st.chain_runtime
                .sync_active_relay_selection_only(relay_name.clone(), pinned_single);
        } else {
            st.chain_runtime.sync_non_relay_selection(effective_direct);
        }
        return true;
    }

    // Unified grace settlement across BOTH `name == expected` AND alternative legal landings
    // (`name != expected`) ONLY when not superseded by a newer manual selection.
    let mut confirmed_any_departure = false;
    if let Some(ref plan) = resolved_plan {
        for g in &plan.owned_graces {
            if !active_carrier_set.contains(g.departed_relay_name.as_str()) {
                let protected = st
                    .confirm_preaccel_smooth_return_grace(g.grace_id, Some(landing_label))
                    || if g.is_soft_degraded_failover {
                        st.record_preaccel_soft_failover_grace(
                            version.core_session_id,
                            g.departed_relay_name.clone(),
                            landing_label.to_string(),
                        )
                        .is_some()
                    } else {
                        st.record_preaccel_smooth_return_grace(
                            version.core_session_id,
                            g.departed_relay_name.clone(),
                            landing_label.to_string(),
                        )
                        .is_some()
                    };
                if protected {
                    confirmed_any_departure = true;
                }
            } else {
                st.remove_preaccel_smooth_return_grace(g.grace_id);
            }
        }
    }

    let plan_origin = resolved_plan
        .as_ref()
        .map(|p| p.origin)
        .unwrap_or(super::chain_runtime::PendingSelectorOrigin::GuardSwitch);

    // ONLY full-pool outer guard degradation (`GuardSwitch` with `name == "DIRECT" == expected`)
    // clears all graces; an inner `PREACCEL_FALLBACK_GROUP -> DIRECT` landing, any control-plane
    // reload/unowned settlement, OR an unexpected external DIRECT landing MUST NOT wipe unrelated
    // confirmed graces!
    if outer_is_guard_direct
        && name == expected
        && plan_origin == super::chain_runtime::PendingSelectorOrigin::GuardSwitch
    {
        st.clear_preaccel_smooth_return_grace();
    } else if !active_carriers.is_empty() {
        st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
            version.core_session_id,
            &active_carriers,
            reconcile_observed_at,
        );
    }

    // Re-authorize and settle deferred hard-drain entries via the shared fail-closed debt helper
    // (unsettled errors move into the independent `deferred_hard_drain_debt` slot, NEVER back into
    // `unconfirmed_selection`!).
    let mut healthy_affinity_relays: HashSet<String> = HashSet::new();
    if let Some(ref plan) = resolved_plan
        && !plan.hard_drain_entries.is_empty()
    {
        let (settled_any, aff_set) = drain_deferred_hard_entries_debt(
            st,
            version,
            guard,
            &plan.hard_drain_entries,
            0,
            &active_carrier_set,
            actual.as_deref(),
        )
        .await;
        if settled_any {
            confirmed_any_departure = true;
        }
        healthy_affinity_relays = aff_set;
    }

    let plan_prior_direct = resolved_plan
        .as_ref()
        .map(|p| p.restore_prior_direct)
        .unwrap_or(super::chain_runtime::RestorePriorDirectKind::None);
    let plan_owed_direct = resolved_plan.as_ref().is_some_and(|p| {
        p.owed_direct_teardown
            || matches!(
                p.restore_prior_direct,
                super::chain_runtime::RestorePriorDirectKind::GuardOuterDirect
            )
    });
    let plan_retry_count = resolved_plan.as_ref().map(|p| p.drain_retry_count).unwrap_or(0);

    // Record ONLY inhibitions whose ORIGINAL `expected_target` matches observed `name`, whose age
    // at frozen `reconcile_observed_at` (NEVER post-drain wall time) is within the 240s window,
    // AND whose `departed_relay_name` is genuinely absent from `active_carrier_set`!
    let committed_inhibits = if let Some(ref plan) = resolved_plan {
        guard.commit_pending_fault_quarantines(
            &plan.pending_quarantines,
            &name,
            &active_carrier_set,
            reconcile_observed_at,
        );
        commit_pending_selector_inhibitions(
            st,
            &plan.inhibitions,
            &name,
            &active_carrier_set,
            reconcile_observed_at,
        )
    } else {
        Vec::new()
    };
    if !committed_inhibits.is_empty() {
        let detail = format!(
            "看门狗延迟对账确认已切至「{name}」{}",
            format_committed_inhibit_clauses(&committed_inhibits, "；")
        );
        st.log_app_event("info", "国内提速", &detail);
    }

    // Unified four-state GuardRestore reconciliation (shares exact inner-state commit + DIRECT
    // teardown semantics with immediate `RestoreAutoFallback`!).
    if plan_origin == super::chain_runtime::PendingSelectorOrigin::GuardRestore
        && let Some(inner_state) = inner_state_if_fallback
    {
        let _ = settle_restore_fallback_inner_state(
            st,
            version,
            guard,
            inner_state,
            plan_prior_direct,
            plan_owed_direct,
            prev_last_switch_at,
            prev_last_switch_was_restore,
            &healthy_affinity_relays,
            reconcile_observed_at,
            plan_retry_count,
            plan_origin_seq,
        )
        .await;
    } else {
        if name == expected {
            match plan_origin {
                super::chain_runtime::PendingSelectorOrigin::GuardSwitch => {
                    guard.degraded_to_direct_by_guard = outer_is_guard_direct;
                    guard.pinned_backup_by_guard = pinned_guard_target.then(|| name.clone());
                    guard.last_switch_at = Some(Instant::now());
                    guard.last_switch_was_restore = false;
                    guard.consecutive_recovery_rounds = 0;
                    guard.consecutive_high_latency_rounds = 0;
                    st.record_preaccel_auto_switch_at();
                    if outer_is_guard_direct || pinned_guard_target {
                        guard.ownership_seq = st.next_preaccel_guard_ownership_seq();
                        guard.ownership_session_id = version.core_session_id;
                    }
                }
                super::chain_runtime::PendingSelectorOrigin::CtrlReload => {
                    // Control plane NEVER actively degrades the outer selector to `DIRECT`; it may
                    // ONLY claim `pinned_backup_by_guard` when an emergency PUT genuinely landed
                    // on its expected concrete backup relay or leave-one-out avoid LB subpool
                    // (`pinned_guard_target`)!
                    guard.degraded_to_direct_by_guard = false;
                    guard.pinned_backup_by_guard = pinned_guard_target.then(|| name.clone());
                    if confirmed_any_departure {
                        st.record_preaccel_auto_switch_at();
                    }
                    if pinned_guard_target {
                        guard.ownership_seq = st.next_preaccel_guard_ownership_seq();
                        guard.ownership_session_id = version.core_session_id;
                    }
                }
                super::chain_runtime::PendingSelectorOrigin::GuardRestore => {
                    guard.degraded_to_direct_by_guard = false;
                    guard.pinned_backup_by_guard = None;
                    guard.last_switch_at = prev_last_switch_at;
                    guard.last_switch_was_restore = prev_last_switch_was_restore;
                }
                super::chain_runtime::PendingSelectorOrigin::CtrlUnownedSettlement => {
                    // Unowned external landing settlement (`LandedOther`): NEVER claim automatic
                    // DIRECT or pin ownership and NEVER mint a higher `ownership_seq`!
                    guard.degraded_to_direct_by_guard = false;
                    guard.pinned_backup_by_guard = None;
                }
            }
        } else {
            // Actual live selector diverged from the deferred plan's `expected` target (e.g.
            // external/manual `DIRECT` or a different relay): NEVER claim automatic DIRECT or pin
            // ownership or mint a higher `ownership_seq` for a landing this plan did not own!
            guard.degraded_to_direct_by_guard = false;
            guard.pinned_backup_by_guard = None;
        }
        guard.last_observed_actual_relay = actual.clone();
        guard.last_observed_active_carriers = if let Some(ref relay_name) = actual {
            [relay_name.clone()].into_iter().collect()
        } else if !lb_active_members.is_empty() {
            lb_active_members.iter().cloned().collect()
        } else {
            HashSet::new()
        };
        if !effective_direct && !guard.last_observed_active_carriers.is_empty() {
            guard.direct_recovery_domestic_cursor = 0;
            guard.direct_recovery_e2e_cursor = 0;
        }
        if let Some(ref relay_name) = actual {
            st.chain_runtime
                .sync_active_relay_selection_only(relay_name.clone(), pinned_single);
        } else {
            st.chain_runtime
                .sync_non_relay_selection(effective_direct);
        }
        // Uniform degraded-DIRECT teardown settlement across ALL origins (`GuardSwitch`,
        // `CtrlReload`, merged `GuardRestore -> CtrlReload`, pinned direct escape, etc.):
        // - Still on DIRECT (or no active non-DIRECT carrier): preserve debt without draining;
        // - Confirmed departed onto live concrete relay or LB: execute narrow global DIRECT
        //   teardown and clear `pending_degraded_direct_teardown` ONLY if positively settled!
        if plan_owed_direct
            || guard.pending_degraded_direct_teardown
            || st
                .chain_runtime
                .has_owed_degraded_direct_teardown(version.core_session_id)
        {
            if effective_direct || active_carriers.is_empty() {
                guard.pending_degraded_direct_teardown = true;
                st.chain_runtime
                    .mark_owed_degraded_direct_teardown_with_seq(
                        version.core_session_id,
                        st.next_preaccel_guard_ownership_seq(),
                    );
            } else {
                settle_owed_degraded_direct_teardown(
                    st,
                    version,
                    guard,
                    actual.as_deref(),
                    &healthy_affinity_relays,
                    &format!("看门狗延迟对账确认已离场降级直连至「{landing_label}」"),
                )
                .await;
            }
        }
    }

    st.bump_route_selection();
    st.chain_runtime
        .pending_selector(version.core_session_id)
        .is_none()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DomesticProbeOutcome {
    Healthy(u64),
    ConfirmedFailure,
    Unknown,
}

impl DomesticProbeOutcome {
    fn healthy_ms(self) -> Option<u64> {
        match self {
            Self::Healthy(ms) => Some(ms),
            Self::ConfirmedFailure | Self::Unknown => None,
        }
    }
}

async fn probe_relay_domestic_outcome(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    relay_proxy_name: &str,
    probe_url: &str,
    timeout_ms: u64,
) -> DomesticProbeOutcome {
    let encoded_proxy = commands::percent_encode_path_segment(relay_proxy_name);
    let encoded_url = commands::percent_encode_path_segment(probe_url);
    let expected_status = expected_probe_status_for_url(probe_url);
    let url = format!(
        "http://{ctrl_host}:{port}/proxies/{encoded_proxy}/delay?url={encoded_url}&timeout={timeout_ms}&expected={expected_status}"
    );
    let mut req = http_client
        .get(&url)
        .timeout(Duration::from_millis(timeout_ms.saturating_add(1500)));
    if !secret.trim().is_empty() {
        req = req.bearer_auth(secret);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => match resp.json::<serde_json::Value>().await {
            Ok(v) => match v.get("delay").and_then(serde_json::Value::as_u64) {
                Some(delay) if delay > 0 => DomesticProbeOutcome::Healthy(delay),
                Some(_) => DomesticProbeOutcome::ConfirmedFailure,
                None => DomesticProbeOutcome::Unknown,
            },
            Err(_) => DomesticProbeOutcome::Unknown,
        },
        Ok(resp)
            if matches!(
                resp.status().as_u16(),
                408 | 500 | 502 | 503 | 504
            ) =>
        {
            DomesticProbeOutcome::ConfirmedFailure
        }
        Ok(_) | Err(_) => DomesticProbeOutcome::Unknown,
    }
}

fn resolve_domestic_fallback_probe_url<'a>(
    cfg: &'a AppConfig,
    primary_url: &str,
) -> Option<&'a str> {
    let candidate = if validate_domestic_probe_url(&cfg.preaccel.fallback_probe_url).is_ok() {
        cfg.preaccel.fallback_probe_url.trim()
    } else {
        DEFAULT_DOMESTIC_204_FALLBACK
    };
    if candidate.is_empty() || candidate.eq_ignore_ascii_case(primary_url.trim()) {
        None
    } else {
        Some(candidate)
    }
}

/// Dual-origin domestic 204 health probe: hits `primary_url` first (zero extra latency when
/// healthy); ONLY when `primary_url` reports `ConfirmedFailure` and a distinct `fallback_url`
/// (e.g. `connect.rom.miui.com/generate_204`) is configured, runs one immediate cross-check so a
/// single domestic 204 provider outage (e.g. Huawei hicloud 502) can NEVER cause false mass failover.
async fn probe_relay_domestic_outcome_with_fallback(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    relay_proxy_name: &str,
    primary_url: &str,
    fallback_url: Option<&str>,
    timeout_ms: u64,
) -> DomesticProbeOutcome {
    let primary = probe_relay_domestic_outcome(
        http_client,
        ctrl_host,
        port,
        secret,
        relay_proxy_name,
        primary_url,
        timeout_ms,
    )
    .await;
    if !matches!(primary, DomesticProbeOutcome::ConfirmedFailure) {
        return primary;
    }
    let Some(fb) = fallback_url.filter(|u| !u.trim().is_empty()) else {
        return primary;
    };
    probe_relay_domestic_outcome(
        http_client,
        ctrl_host,
        port,
        secret,
        relay_proxy_name,
        fb,
        timeout_ms,
    )
    .await
}

async fn probe_relay_domestic_delay_ms(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    relay_proxy_name: &str,
    probe_url: &str,
    timeout_ms: u64,
) -> Option<u64> {
    probe_relay_domestic_outcome(
        http_client,
        ctrl_host,
        port,
        secret,
        relay_proxy_name,
        probe_url,
        timeout_ms,
    )
    .await
    .healthy_ms()
}

/// Synchronize the enabled domestic pre-acceleration relay `host:port` endpoints from SQLite into
/// `AppState`'s real-time Mihomo log observer (zero blind window right after cold start or CRUD).
pub(crate) fn sync_enabled_relay_endpoints_from_db(st: &AppState) {
    let relays: Vec<PreAccelRelay> = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_preaccel_relays(true).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|r| !r.server.trim().is_empty() && r.port > 0)
        .collect();
    let endpoints: HashSet<String> = relays
        .iter()
        .map(|r| normalize_relay_endpoint(&r.server, r.port))
        .collect();
    st.sync_known_relay_endpoints(endpoints);
}

/// Resolve both literal `host:port` and (for domain-based relays) bounded DNS-resolved `ip:port`
/// endpoints so Mihomo's `dial tcp <resolved_ip>:443: i/o timeout` logs match domain relays too.
async fn collect_relay_endpoints_with_dns(relays: &[PreAccelRelay]) -> (HashSet<String>, HashMap<String, Vec<String>>) {
    let mut all_eps: HashSet<String> = HashSet::new();
    let mut by_relay_id: HashMap<String, Vec<String>> = HashMap::with_capacity(relays.len());
    for relay in relays {
        let srv = relay.server.trim();
        if srv.is_empty() || relay.port == 0 {
            continue;
        }
        let mut eps = Vec::new();
        let literal = normalize_relay_endpoint(srv, relay.port);
        all_eps.insert(literal.clone());
        eps.push(literal);

        let bare = srv.trim_start_matches('[').trim_end_matches(']');
        if bare.parse::<std::net::IpAddr>().is_err() {
            if let Ok(Ok(addrs)) = tokio::time::timeout(
                Duration::from_millis(600),
                tokio::net::lookup_host((bare, relay.port)),
            )
            .await
            {
                for addr in addrs.take(4) {
                    let ip_ep = normalize_relay_endpoint(&addr.ip().to_string(), addr.port());
                    all_eps.insert(ip_ep.clone());
                    if !eps.contains(&ip_ep) {
                        eps.push(ip_ep);
                    }
                }
            }
        }
        by_relay_id.insert(relay.id.clone(), eps);
    }
    (all_eps, by_relay_id)
}

/// Low-overhead runtime domestic pre-acceleration health check executed inside the strategy
/// watchdog loop. Guarantees that any dispatched single-flight `RelayWaveTicket` ALWAYS receives a
/// synchronous `WaveReviewReceipt` on every return path (eliminating in-flight deadlocks).
#[allow(clippy::too_many_arguments)]
pub(super) async fn maybe_run_preaccel_guard_tick_with_wave(
    app_h: &tauri::AppHandle,
    st: &AppState,
    cfg: &AppConfig,
    http_client: &reqwest::Client,
    ctrl_host: &str,
    controller_port: u16,
    secret: &str,
    has_pending_storms: bool,
    force_cross_cloud: bool,
    requested: Option<&super::chain_runtime::CrossCloudTarget>,
    relay_dial_alerts: &HashMap<String, RelayDialAlert>,
    suspect_e2e_entry: Option<crate::commands::PendingPreAccelSuspectE2e>,
    due_wave_ticket: Option<&super::relay_wave_book::RelayWaveTicket>,
    health_recheck_epoch: Option<u64>,
    high_throughput: bool,
    guard_state: &mut PreAccelGuardState,
) -> PreAccelGuardTickReport {
    let mut wave_review: Option<super::relay_wave_book::WaveReviewReceipt> = None;
    let mut wave_probe_started = false;
    let mut forced_cloud_review_verified_healthy = false;
    let mut forced_repeat_review_proof = super::chain_runtime::RepeatReviewProof::None;
    let tick_start_version = st.routing_snapshot().0;
    let outcome = maybe_run_preaccel_guard_tick_inner(
        app_h,
        st,
        cfg,
        http_client,
        ctrl_host,
        controller_port,
        secret,
        has_pending_storms,
        force_cross_cloud,
        requested,
        relay_dial_alerts,
        suspect_e2e_entry,
        due_wave_ticket,
        health_recheck_epoch,
        high_throughput,
        guard_state,
        &mut wave_review,
        &mut wave_probe_started,
        &mut forced_cloud_review_verified_healthy,
        &mut forced_repeat_review_proof,
    )
    .await;
    if matches!(
        outcome,
        PreAccelGuardTickOutcome::MitigatedFaultyRelay
            | PreAccelGuardTickOutcome::FaultyRelayObserved
            | PreAccelGuardTickOutcome::SmoothRestored
    ) || guard_state.cross_cloud_retry_pending
        || guard_state.degraded_to_direct_by_guard
        || !st.is_routing_version(tick_start_version)
    {
        forced_cloud_review_verified_healthy = false;
        forced_repeat_review_proof = super::chain_runtime::RepeatReviewProof::None;
    }
    if let Some(ticket) = due_wave_ticket
        && wave_review.is_none()
    {
        use super::relay_wave_book::{WaveReviewObservation, WaveReviewReceipt};
        let fallback_obs = match outcome {
            PreAccelGuardTickOutcome::MitigatedFaultyRelay
            | PreAccelGuardTickOutcome::FaultyRelayObserved => WaveReviewObservation::RelayFault {
                active_relay_name: guard_state
                    .last_observed_actual_relay
                    .clone()
                    .unwrap_or_else(|| "mitigated-relay".to_string()),
            },
            _ if !cfg.preaccel.enabled || !cfg.preaccel.auto_failover => {
                WaveReviewObservation::Untested {
                    reason: "preaccel_disabled",
                }
            }
            _ => WaveReviewObservation::Busy {
                probe_started: wave_probe_started,
            },
        };
        wave_review = Some(WaveReviewReceipt {
            ticket_seq: ticket.ticket_seq,
            at: Instant::now(),
            observation: fallback_obs,
        });
    }
    PreAccelGuardTickReport {
        outcome,
        wave_review,
        forced_cloud_review_verified_healthy,
        forced_repeat_review_proof,
    }
}

#[allow(clippy::too_many_arguments)]
async fn maybe_run_preaccel_guard_tick_inner(
    app_h: &tauri::AppHandle,
    st: &AppState,
    cfg: &AppConfig,
    http_client: &reqwest::Client,
    ctrl_host: &str,
    controller_port: u16,
    secret: &str,
    has_pending_storms: bool,
    force_cross_cloud: bool,
    requested: Option<&super::chain_runtime::CrossCloudTarget>,
    relay_dial_alerts: &HashMap<String, RelayDialAlert>,
    suspect_e2e_entry: Option<crate::commands::PendingPreAccelSuspectE2e>,
    due_wave_ticket: Option<&super::relay_wave_book::RelayWaveTicket>,
    health_recheck_epoch: Option<u64>,
    high_throughput: bool,
    guard_state: &mut PreAccelGuardState,
    wave_review_out: &mut Option<super::relay_wave_book::WaveReviewReceipt>,
    wave_probe_started_out: &mut bool,
    forced_verified_healthy_out: &mut bool,
    forced_repeat_proof_out: &mut super::chain_runtime::RepeatReviewProof,
) -> PreAccelGuardTickOutcome {
    let has_health_recheck_request = health_recheck_epoch.is_some();
    guard_state.cross_cloud_retry_pending = false;
    apply_pending_clear_pin_to_guard(st, guard_state);
    if !cfg.preaccel.enabled || !cfg.preaccel.auto_failover {
        guard_state.reset();
        return PreAccelGuardTickOutcome::Noop;
    }

    let has_suspect_e2e_request = suspect_e2e_entry.is_some();
    let has_relay_dial_alerts = !relay_dial_alerts.is_empty();

    let now = Instant::now();
    // Acquire non-blocking `config_transition_lock.try_lock()` BEFORE inspecting the emergency
    // backup-pin handoff slot, sync any unapplied `clear_pin` onto local `guard_state` first,
    // judge supersession STRICTLY by `last_manual_clear_pin_seq() > em_origin_seq` (so a valid
    // post-manual emergency handoff with `em_origin_seq >= M` is NEVER falsely deleted just
    // because tick entry saw an empty clear slot!), and clear strictly by unique `handoff_id`!
    if let Ok(_cfg_guard_em) = st.config_transition_lock.try_lock() {
        apply_pending_clear_pin_to_guard(st, guard_state);
        let em_session_id = st.routing_snapshot().0.core_session_id;
        if let Some((handoff_id, em_origin_seq, backup_proxy, departed_proxy)) = st
            .chain_runtime
            .peek_emergency_pinned_backup_with_seq(em_session_id)
        {
            let superseded_by_manual = st.last_manual_clear_pin_seq() > em_origin_seq;
            if superseded_by_manual {
                st.chain_runtime
                    .clear_emergency_pinned_backup_by_id(em_session_id, handoff_id);
            } else {
                match st
                    .adapter
                    .get_group_selected_proxy(PREACCEL_SELECT_GROUP)
                    .await
                {
                    Ok(Some(selected)) if selected == backup_proxy => {
                        apply_pending_clear_pin_to_guard(st, guard_state);
                        if st.last_manual_clear_pin_seq() <= em_origin_seq {
                            guard_state.pinned_backup_by_guard = Some(backup_proxy.clone());
                            if is_control_proxy_entry(&backup_proxy) {
                                guard_state.last_observed_actual_relay = None;
                                guard_state.last_observed_active_carriers.clear();
                            } else {
                                guard_state.last_observed_actual_relay =
                                    Some(backup_proxy.clone());
                                guard_state.last_observed_active_carriers =
                                    [backup_proxy.clone()].into_iter().collect();
                            }
                            guard_state.direct_recovery_domestic_cursor = 0;
                            guard_state.direct_recovery_e2e_cursor = 0;
                            guard_state.last_departed_relay =
                                (!departed_proxy.trim().is_empty()).then_some(departed_proxy);
                            guard_state.last_switch_at = Some(now);
                            guard_state.last_switch_was_restore = false;
                            guard_state.degraded_to_direct_by_guard = false;
                            guard_state.consecutive_recovery_rounds = 0;
                            guard_state.consecutive_high_latency_rounds = 0;
                            guard_state.ownership_seq = st.next_preaccel_guard_ownership_seq();
                            guard_state.ownership_session_id = em_session_id;
                        }
                        st.chain_runtime
                            .clear_emergency_pinned_backup_by_id(em_session_id, handoff_id);
                    }
                    Ok(Some(_)) => {
                        // Controller definitively points elsewhere now; retire this exact handoff.
                        st.chain_runtime
                            .clear_emergency_pinned_backup_by_id(em_session_id, handoff_id);
                    }
                    Ok(None) | Err(_) => {
                        // Transient controller timeout/unconfirmed readback: retain the handoff slot
                        // so the next tick can still take ownership and restore auto-recovery.
                    }
                }
            }
        }
    }
    let current_session_id = st.routing_snapshot().0.core_session_id;
    let has_due_wave_ticket = due_wave_ticket.is_some();
    let wave_ticket_due = has_due_wave_ticket && !high_throughput;
    let urgent_multi_exit_requested = suspect_e2e_entry
        .as_ref()
        .is_some_and(|pending| pending.urgent_multi_exit);
    let urgent_multi_exit_due = urgent_multi_exit_requested
        && guard_state.last_urgent_e2e_check_at.is_none_or(|prev| {
            now.saturating_duration_since(prev) >= PREACCEL_GUARD_URGENT_E2E_MIN_INTERVAL
        });
    let suspect_e2e_starved = urgent_multi_exit_due
        || suspect_e2e_entry
            .as_ref()
            .is_some_and(|pending| suspect_e2e_may_bypass_high_throughput(pending.requested_at, now));
    let suspect_e2e_due = urgent_multi_exit_due
        || (has_suspect_e2e_request
            && (!high_throughput || suspect_e2e_starved)
            && guard_state.last_suspect_e2e_check_at.is_none_or(|prev| {
                now.saturating_duration_since(prev) >= PREACCEL_GUARD_SUSPECT_E2E_MIN_INTERVAL
            }));
    let ordinary_due = wave_ticket_due
        || urgent_multi_exit_due
        || (suspect_e2e_due && suspect_e2e_starved)
        || should_run_preaccel_guard_check_with_signals(
            cfg.preaccel.enabled,
            cfg.preaccel.auto_failover,
            has_pending_storms,
            has_relay_dial_alerts,
            has_suspect_e2e_request,
            has_health_recheck_request,
            high_throughput,
            guard_state.degraded_to_direct_by_guard
                || guard_state.pending_degraded_direct_teardown
                || st
                    .chain_runtime
                    .has_owed_degraded_direct_teardown(current_session_id)
                || st.chain_runtime.last_known_degraded_direct(),
            guard_state.last_check_at,
            guard_state.last_storm_check_at,
            guard_state.last_relay_dial_check_at,
            guard_state.last_suspect_e2e_check_at,
            now,
        );
    let fast_review = force_cross_cloud || has_relay_dial_alerts;
    let controller = cross_cloud::Controller {
        client: http_client,
        host: ctrl_host,
        port: controller_port,
        secret,
    };
    let requeue_transient_signals = || {
        if let Some(ep) = health_recheck_epoch {
            st.requeue_preaccel_health_recheck_for_epoch_silent(ep);
        }
        if let Some(ref pending) = suspect_e2e_entry {
            st.requeue_preaccel_suspect_e2e_entry_with_backoff(
                pending.clone(),
                Duration::from_secs(10),
            );
        }
    };
    let cur_session_for_reconcile = st.routing_snapshot().0.core_session_id;
    if let Some(target) = st.chain_runtime.pending_selector(cur_session_for_reconcile) {
        let slot_released = reconcile_selector(st, controller, guard_state, &target).await;
        if !slot_released || !ordinary_due {
            guard_state.cross_cloud_retry_pending = fast_review;
            requeue_transient_signals();
            return PreAccelGuardTickOutcome::Noop;
        }
    }
    // Non-blocking drain pass for independent bounded deferred hard-drain retry debt (never blocks
    // normal health checks or DIRECT recovery, and never occupies `unconfirmed_selection`!).
    // Capture `debt_version` once and skip transitional `core_session_id == 0` snapshots so an
    // active session's debt is NEVER dropped during core restart/rebind transitions.
    let debt_version = st.routing_snapshot().0;
    if debt_version.core_session_id != 0
        && let Some((debt_entries, debt_retry)) = st
            .chain_runtime
            .take_deferred_hard_drain_debt(debt_version.core_session_id)
    {
        let outer_now = tokio::time::timeout(Duration::from_millis(500), async {
            let selected = controller.get(PREACCEL_SELECT_GROUP).await?;
            if !group_members_semantically_consistent(&selected) {
                return None;
            }
            selected.now
        })
        .await
        .ok()
        .flatten();
        if let Some(outer_name) = outer_now
            && st.is_routing_version(debt_version)
        {
            let mut active_vec: Vec<String> = Vec::new();
            let mut keep_single: Option<String> = None;
            let carriers_readable = if outer_name == PREACCEL_FALLBACK_GROUP {
                match read_post_restore_inner_state(controller, Duration::from_millis(500)).await {
                    PostRestoreInnerState::SingleRelay(head) => {
                        keep_single = Some(head.clone());
                        active_vec.push(head);
                        true
                    }
                    PostRestoreInnerState::LoadBalance(members) => {
                        active_vec = members;
                        true
                    }
                    PostRestoreInnerState::ConfirmedDirect => true,
                    PostRestoreInnerState::Unreadable => false,
                }
            } else if is_preaccel_lb_group_name(&outer_name) {
                match tokio::time::timeout(
                    Duration::from_millis(500),
                    controller.get(&outer_name),
                )
                .await
                .ok()
                .flatten()
                .filter(group_members_semantically_consistent)
                {
                    Some(info) => {
                        active_vec = info
                            .all
                            .into_iter()
                            .filter(|m| !is_control_proxy_entry(m))
                            .collect();
                        !active_vec.is_empty()
                    }
                    None => false,
                }
            } else {
                if !is_control_proxy_entry(&outer_name) {
                    keep_single = Some(outer_name.clone());
                    active_vec.push(outer_name);
                }
                true
            };
            if carriers_readable && st.is_routing_version(debt_version) {
                let active_set: HashSet<&str> = active_vec.iter().map(String::as_str).collect();
                let _ = drain_deferred_hard_entries_debt(
                    st,
                    debt_version,
                    guard_state,
                    &debt_entries,
                    debt_retry,
                    &active_set,
                    keep_single.as_deref(),
                )
                .await;
            } else {
                st.chain_runtime.enqueue_deferred_hard_drain_debt(
                    debt_version.core_session_id,
                    debt_entries,
                    debt_retry.saturating_add(1),
                );
            }
        } else {
            st.chain_runtime.enqueue_deferred_hard_drain_debt(
                debt_version.core_session_id,
                debt_entries,
                debt_retry.saturating_add(1),
            );
        }
    }
    if !cross_cloud::should_enter(fast_review, ordinary_due) {
        if let Some(ref pending) = suspect_e2e_entry {
            st.requeue_preaccel_suspect_e2e_entry_silent(pending.clone());
        }
        return PreAccelGuardTickOutcome::Noop;
    }
    if fast_review && !guard_state.degraded_to_direct_by_guard {
        let forced_report = cross_cloud::run_forced_tick(
            app_h,
            st,
            cfg,
            controller,
            relay_dial_alerts,
            requested,
            guard_state,
        )
        .await;
        let forced_outcome = forced_report.outcome;
        *forced_verified_healthy_out = forced_report.verified_healthy_for_request;
        *forced_repeat_proof_out = forced_report.repeat_review_proof;
        // If forced cross-cloud review definitively concluded without switching or pending retry
        // while an ordinary check is due, fall through so domestic 204 / DegradeToDirect is never
        // starved during all-relay outages.
        if forced_outcome != PreAccelGuardTickOutcome::Noop
            || guard_state.cross_cloud_retry_pending
            || !ordinary_due
        {
            if guard_state.cross_cloud_retry_pending && ordinary_due {
                requeue_transient_signals();
            } else if !ordinary_due
                && let Some(ref pending) = suspect_e2e_entry
            {
                st.requeue_preaccel_suspect_e2e_entry_silent(pending.clone());
            }
            return forced_outcome;
        }
    }
    if !ordinary_due {
        if let Some(ref pending) = suspect_e2e_entry {
            st.requeue_preaccel_suspect_e2e_entry_silent(pending.clone());
        }
        return PreAccelGuardTickOutcome::Noop;
    }
    // If an expedited suspect-E2E request arrived while deferred by high throughput or the 180s
    // rate limit (yet ordinary 45s checking is due), preserve the request intact until eligible.
    if !suspect_e2e_due
        && let Some(ref pending) = suspect_e2e_entry
    {
        st.requeue_preaccel_suspect_e2e_entry_silent(pending.clone());
    }
    let version = st.routing_snapshot().0;
    // Advance the ordinary-tick counter up front so any early abort (incomplete group view,
    // concurrent probe, etc.) breaks soft-grace consecutive high-latency streak adjacency.
    guard_state.guard_tick_seq = guard_state.guard_tick_seq.wrapping_add(1).max(1);

    // Linearized DB + debounce + fingerprint-verified soft-hold snapshot inside `storage.lock()`
    // (matching `pool_maintenance.rs`'s `storage -> streaks / soft_hold` lock order).
    // Strictly distinguish `Some(empty)` (zero configured affinities) from `None` (SQLite read
    // failure -> affinity protection domain UNKNOWN, so immediate zombie drains MUST narrow to
    // proven global chains `global_only = true` and NEVER touch affinity chains!).
    let (
        mut enabled_relays,
        affinity_relay_ids_opt,
        debouncing_relay_ids,
        soft_hold_relay_ids,
    ): (
        Vec<PreAccelRelay>,
        Option<HashSet<String>>,
        HashSet<String>,
        HashSet<String>,
    ) = st
        .storage
        .lock()
        .ok()
        .map(|db| {
            let relays = db.list_preaccel_relays(true).unwrap_or_default();
            let aff_ids_opt: Option<HashSet<String>> = db
                .list_host_relay_affinities()
                .ok()
                .map(|map| {
                    map.into_values()
                        .flat_map(|aff| aff.relay_ids.into_iter())
                        .collect()
                });
            let debouncing = st.snapshot_active_low_down_debounce_relay_ids();
            let soft_hold = st.snapshot_relay_batch_soft_hold_ids_for_relays(
                &relays,
                crate::commands::RELAY_BATCH_SOFT_HOLD_TTL,
            );
            (relays, aff_ids_opt, debouncing, soft_hold)
        })
        .unwrap_or_else(|| (Vec::new(), None, HashSet::new(), HashSet::new()));
    let affinity_protection_known = affinity_relay_ids_opt.is_some();
    let affinity_relay_ids = affinity_relay_ids_opt.unwrap_or_default();
    if enabled_relays.is_empty() {
        st.sync_known_relay_endpoints(HashSet::new());
        return PreAccelGuardTickOutcome::Noop;
    }
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let (resolved_endpoints, relay_endpoints_by_id) =
        collect_relay_endpoints_with_dns(&enabled_relays).await;
    st.sync_known_relay_endpoints(resolved_endpoints);

    // Timestamp strictly BEFORE reading controller carrier selection so `Hold` only retires
    // confirmed historical graces strictly predating this observation (`started_at < route_observed_at`).
    let route_observed_at = Instant::now();
    let Some(select_info) = fetch_controller_proxy_group(
        http_client,
        ctrl_host,
        controller_port,
        secret,
        PREACCEL_SELECT_GROUP,
    )
    .await
    else {
        requeue_transient_signals();
        return PreAccelGuardTickOutcome::Noop;
    };
    if !group_members_semantically_consistent(&select_info) {
        requeue_transient_signals();
        return PreAccelGuardTickOutcome::Noop;
    }
    let Some(select_target) = select_info.now else {
        requeue_transient_signals();
        return PreAccelGuardTickOutcome::Noop;
    };

    let fallback_info = fetch_controller_proxy_group(
        http_client,
        ctrl_host,
        controller_port,
        secret,
        PREACCEL_FALLBACK_GROUP,
    )
    .await;
    let fallback_members_complete = fallback_info
        .as_ref()
        .is_some_and(group_members_semantically_consistent);
    if select_target == PREACCEL_FALLBACK_GROUP && !fallback_members_complete {
        requeue_transient_signals();
        return PreAccelGuardTickOutcome::Noop;
    }
    let fallback_now_raw = fallback_info.as_ref().and_then(|info| info.now.clone());
    let fallback_order: Vec<String> = fallback_info
        .as_ref()
        .filter(|info| group_members_semantically_consistent(info))
        .map(|info| {
            info.all
                .iter()
                .filter(|name| !is_control_proxy_entry(name))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let fallback_is_lb = fallback_now_raw.as_deref() == Some(PREACCEL_LB_GROUP);
    let fallback_contains_lb = fallback_info
        .as_ref()
        .filter(|info| group_members_semantically_consistent(info))
        .is_some_and(|info| info.all.iter().any(|name| name == PREACCEL_LB_GROUP));

    let active_is_avoid_lb =
        is_preaccel_lb_group_name(&select_target) && select_target != PREACCEL_LB_GROUP;
    let active_is_lb = (select_target == PREACCEL_FALLBACK_GROUP && fallback_is_lb)
        || active_is_avoid_lb;
    let lb_info = if fallback_is_lb || fallback_contains_lb {
        fetch_controller_proxy_group(
            http_client,
            ctrl_host,
            controller_port,
            secret,
            PREACCEL_LB_GROUP,
        )
        .await
    } else {
        None
    };
    let avoid_lb_info = if active_is_avoid_lb {
        fetch_controller_proxy_group(
            http_client,
            ctrl_host,
            controller_port,
            secret,
            &select_target,
        )
        .await
    } else {
        None
    };
    let (lb_members, lb_members_valid): (Vec<String>, bool) =
        if fallback_is_lb || fallback_contains_lb {
            // Require full semantic consistency (`all_valid && now_valid && (now ∈ all if named)`)
            // so a self-contradictory active LB (`now=C, all=[A]`) or malformed `now` type can
            // NEVER pass subset-only failure evidence into `DegradeToDirect`!
            let valid = lb_info
                .as_ref()
                .is_some_and(group_members_semantically_consistent);
            // Only abort the whole tick on unreadable/malformed/contradictory LB when LB is
            // ACTIVELY carrying traffic (`select_target == PREACCEL_FALLBACK_GROUP && fallback_is_lb`);
            // when a pinned/single relay is active, keep emergency switch-to-backup unblocked while
            // marking `fallback_lb_unexpanded = true` to fail-closed on unpin!
            if select_target == PREACCEL_FALLBACK_GROUP && fallback_is_lb && !valid {
                requeue_transient_signals();
                return PreAccelGuardTickOutcome::Noop;
            }
            let members = lb_info
                .as_ref()
                .filter(|info| group_members_semantically_consistent(info))
                .map(|info| {
                    info.all
                        .iter()
                        .filter(|name| !is_control_proxy_entry(name))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            (members, valid)
        } else {
            (Vec::new(), true)
        };
    let (active_lb_pool_members, active_lb_pool_valid): (Vec<String>, bool) =
        if active_is_avoid_lb {
            let valid = avoid_lb_info
                .as_ref()
                .is_some_and(group_members_semantically_consistent);
            if !valid {
                requeue_transient_signals();
                return PreAccelGuardTickOutcome::Noop;
            }
            let members = avoid_lb_info
                .as_ref()
                .filter(|info| group_members_semantically_consistent(info))
                .map(|info| {
                    info.all
                        .iter()
                        .filter(|name| !is_control_proxy_entry(name))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            (members, valid)
        } else {
            (lb_members.clone(), lb_members_valid)
        };
    // Destination auto-pool coverage is incomplete whenever `PREACCEL_FALLBACK_GROUP`'s member
    // list could not be validly read, omits its own advertised `now` head (e.g. `now=A, all=[]`),
    // OR references LB whose member list is unreadable, malformed, omits its own `now`, or empty.
    let fallback_lb_unexpanded =
        fallback_pool_coverage_incomplete(fallback_info.as_ref(), lb_info.as_ref());

    let select_all_members: Vec<String> = select_info.all.clone();
    let all_concrete_relays: Vec<String> = select_info
        .all
        .into_iter()
        .filter(|name| !is_control_proxy_entry(name))
        .collect();
    // Distinguish automatic DIRECT recovery (live outer guard-degraded DIRECT or live inner
    // Fallback stuck on DIRECT) from BOTH explicit manual DIRECT AND already-recovered live
    // concrete carriers (e.g. after L2 failover restored `PREACCEL_FALLBACK_GROUP -> R0` before
    // `evaluate()` cleared stale `degraded_to_direct_by_guard`).
    let in_direct_recovery_sampling = (select_target.eq_ignore_ascii_case("DIRECT")
        && guard_state.degraded_to_direct_by_guard)
        || (select_target == PREACCEL_FALLBACK_GROUP
            && fallback_now_raw
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case("DIRECT")));
    let direct_recovery_window_truncated =
        in_direct_recovery_sampling && all_concrete_relays.len() > MAX_RELAYS_PROBED_PER_TICK;
    let mut relay_names: Vec<String> = select_direct_recovery_domestic_window(
        &all_concrete_relays,
        in_direct_recovery_sampling,
        guard_state.direct_recovery_domestic_cursor,
    );
    // Always include active/LB/previously-observed/grace/affinity-group concrete relays even when
    // the pool has >8 relays so an active relay at position #9+ is never falsely treated as timed
    // out or missing a live sample for fail-closed affinity degraded-DIRECT recovery.
    append_guaranteed_probe_relay(&mut relay_names, &all_concrete_relays, &select_target);
    if let Some(fb_raw) = fallback_now_raw.as_deref() {
        append_guaranteed_probe_relay(&mut relay_names, &all_concrete_relays, fb_raw);
    }
    for lb_member in &lb_members {
        append_guaranteed_probe_relay(&mut relay_names, &all_concrete_relays, lb_member);
    }
    for active_lb_member in &active_lb_pool_members {
        append_guaranteed_probe_relay(&mut relay_names, &all_concrete_relays, active_lb_member);
    }
    if let Some(prev_actual) = guard_state.last_observed_actual_relay.as_deref() {
        append_guaranteed_probe_relay(&mut relay_names, &all_concrete_relays, prev_actual);
    }
    // Always include every active grace-departed relay in the domestic probe set (even beyond
    // `MAX_RELAYS_PROBED_PER_TICK`) so a softly departed relay deteriorating into outage / high
    // latency / collapse can NEVER become permanently invisible to hard override.
    let pre_probe_graces =
        st.snapshot_active_preaccel_smooth_return_graces(version.core_session_id, Instant::now());
    for grace in &pre_probe_graces {
        append_guaranteed_probe_relay(
            &mut relay_names,
            &all_concrete_relays,
            &grace.departed_relay_name,
        );
    }
    // Always include previously observed AND currently active compiled per-host affinity group
    // relays so pools with >8 relays still obtain a real live domestic sample for fail-closed
    // affinity degraded-DIRECT zombie draining.
    for observed_aff_relay in guard_state.last_observed_affinity_group_relays.values() {
        append_guaranteed_probe_relay(&mut relay_names, &all_concrete_relays, observed_aff_relay);
    }
    let (aff_ver, aff_topo) = st.routing_snapshot();
    if aff_ver == version {
        let compiled_aff_groups = collect_compiled_affinity_group_names(&aff_topo);
        for aff_group in &compiled_aff_groups {
            if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
                requeue_transient_signals();
                return PreAccelGuardTickOutcome::Noop;
            }
            if let Some(aff_info) = fetch_controller_proxy_group(
                http_client,
                ctrl_host,
                controller_port,
                secret,
                aff_group,
            )
            .await
                && group_members_semantically_consistent(&aff_info)
                && let Some(aff_now) = aff_info.now.as_deref()
            {
                append_guaranteed_probe_relay(&mut relay_names, &all_concrete_relays, aff_now);
            }
        }
    }
    if relay_names.is_empty() {
        return PreAccelGuardTickOutcome::Noop;
    }

    let probe_url = if validate_domestic_probe_url(&cfg.preaccel.probe_url).is_ok() {
        cfg.preaccel.probe_url.trim()
    } else {
        DEFAULT_DOMESTIC_204_PRIMARY
    };
    let fallback_probe_url = resolve_domestic_fallback_probe_url(cfg, probe_url);

    let domestic_probe_start_ms = chrono::Utc::now().timestamp_millis();
    let relay_lookup = build_compiled_relay_lookup(&enabled_relays);
    let mut samples: Vec<RelayLiveSample> = Vec::with_capacity(relay_names.len());
    let mut confirmed_failed_domestic_relays: HashSet<String> = HashSet::new();
    let mut unknown_domestic_relays: HashSet<String> = HashSet::new();
    for chunk in relay_names.chunks(4) {
        if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
            requeue_transient_signals();
            return PreAccelGuardTickOutcome::Noop;
        }
        let mut batch = tokio::task::JoinSet::new();
        for (idx, proxy_name) in chunk.iter().cloned().enumerate() {
            let client = http_client.clone();
            let host = ctrl_host.to_string();
            let sec = secret.to_string();
            let url = probe_url.to_string();
            let fb_url = fallback_probe_url.map(str::to_string);
            batch.spawn(async move {
                let outcome = probe_relay_domestic_outcome_with_fallback(
                    &client,
                    &host,
                    controller_port,
                    &sec,
                    &proxy_name,
                    &url,
                    fb_url.as_deref(),
                    PREACCEL_GUARD_PROBE_TIMEOUT_MS,
                )
                .await;
                (idx, proxy_name, outcome)
            });
        }
        let mut results: Vec<(usize, String, DomesticProbeOutcome)> = Vec::with_capacity(chunk.len());
        while let Some(joined) = batch.join_next().await {
            if let Ok(item) = joined {
                results.push(item);
            }
        }
        results.sort_by_key(|(idx, _, _)| *idx);
        for (_, proxy_name, outcome) in results {
            let live_delay_ms = outcome.healthy_ms();
            match outcome {
                DomesticProbeOutcome::ConfirmedFailure => {
                    confirmed_failed_domestic_relays.insert(proxy_name.clone());
                }
                DomesticProbeOutcome::Unknown => {
                    unknown_domestic_relays.insert(proxy_name.clone());
                }
                DomesticProbeOutcome::Healthy(_) => {}
            }
            let matched = relay_lookup.get(&proxy_name).copied();
            samples.push(RelayLiveSample {
                proxy_name,
                live_delay_ms,
                throughput_degraded: matched.is_some_and(is_relay_throughput_degraded),
                throughput_collapsed: matched.is_some_and(is_relay_throughput_collapsed),
                low_down_debouncing: matched
                    .is_some_and(|r| debouncing_relay_ids.contains(&r.id)),
                e2e_blackhole: false,
            });
        }
    }

    if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
        requeue_transient_signals();
        return PreAccelGuardTickOutcome::Noop;
    }

    // Retry-before-penalize for the currently active domestic relay: if a single 204 probe timed
    // out (e.g. one-off late-evening packet jitter), confirm once after 800ms before cutting over
    // and force-closing all live streams riding on it. Zero extra latency when healthy.
    let provisional_fallback_now = match fallback_now_raw.as_deref() {
        Some(PREACCEL_LB_GROUP) => pick_worst_lb_member_name(&lb_members, &samples),
        Some(other) if !is_control_proxy_entry(other) => Some(other.to_string()),
        _ => None,
    };
    let provisional_active_name = if select_target.eq_ignore_ascii_case("DIRECT") {
        None
    } else if select_target == PREACCEL_FALLBACK_GROUP {
        provisional_fallback_now.clone()
    } else if active_is_avoid_lb {
        pick_worst_lb_member_name(&active_lb_pool_members, &samples)
    } else {
        Some(select_target.clone())
    };
    if let Some(active_name) = provisional_active_name.as_deref()
        && let Some(active_sample) = samples.iter_mut().find(|s| s.proxy_name == active_name)
        && active_sample.live_delay_ms.is_none()
    {
        tokio::time::sleep(PREACCEL_GUARD_ACTIVE_RETRY_DELAY).await;
        if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
            requeue_transient_signals();
            return PreAccelGuardTickOutcome::Noop;
        }
        match probe_relay_domestic_outcome_with_fallback(
            http_client,
            ctrl_host,
            controller_port,
            secret,
            active_name,
            probe_url,
            fallback_probe_url,
            PREACCEL_GUARD_PROBE_TIMEOUT_MS,
        )
        .await
        {
            DomesticProbeOutcome::Healthy(retry_ms) => {
                tracing::info!(
                    relay = %active_name,
                    retry_ms,
                    "active domestic preaccel relay recovered on 800ms retry-before-penalize check"
                );
                active_sample.live_delay_ms = Some(retry_ms);
                confirmed_failed_domestic_relays.remove(active_name);
                unknown_domestic_relays.remove(active_name);
            }
            DomesticProbeOutcome::ConfirmedFailure => {
                // Keep in `confirmed_failed_domestic_relays` ONLY if the initial probe also
                // explicitly confirmed failure (2/2 confirmed failure). If the initial probe was
                // `Unknown` (1/2 unknown + 1/2 failed), keep it in `unknown_domestic_relays` so
                // neither DegradeToDirect nor Hold promotes unconfirmed evidence to global fault.
                if confirmed_failed_domestic_relays.contains(active_name) {
                    unknown_domestic_relays.remove(active_name);
                }
            }
            DomesticProbeOutcome::Unknown => {
                confirmed_failed_domestic_relays.remove(active_name);
                unknown_domestic_relays.insert(active_name.to_string());
            }
        }
    }

    // Reverse confirmation during active session storms: if Mihomo internal `fallback` just
    // demoted a strictly higher-priority relay (`prev_actual`) while a storm is firing, yet the
    // single-shot 204 on `prev_actual` briefly flashed green, run one 500ms confirmation probe so
    // half-dead zombie streams on `prev_actual` are caught and drained instead of lingering.
    if has_pending_storms
        && !fallback_is_lb
        && select_target == PREACCEL_FALLBACK_GROUP
        && let Some(active_name) = provisional_active_name.as_deref()
        && let Some(prev_name) = guard_state
            .last_observed_actual_relay
            .as_deref()
            .map(str::trim)
            .filter(|p| !is_control_proxy_entry(p) && *p != active_name)
    {
        let prev_idx = if !fallback_order.is_empty() {
            fallback_order.iter().position(|n| n == prev_name)
        } else {
            samples.iter().position(|s| s.proxy_name == prev_name)
        };
        let active_idx = if !fallback_order.is_empty() {
            fallback_order.iter().position(|n| n == active_name)
        } else {
            samples.iter().position(|s| s.proxy_name == active_name)
        };
        if let (Some(p), Some(a)) = (prev_idx, active_idx)
            && p < a
            && let Some(prev_sample) = samples.iter_mut().find(|s| s.proxy_name == prev_name)
            && !is_live_sample_faulty(prev_sample)
        {
            tokio::time::sleep(PREACCEL_GUARD_DEMOTED_REPROBE_DELAY).await;
            if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
                requeue_transient_signals();
                return PreAccelGuardTickOutcome::Noop;
            }
            match probe_relay_domestic_outcome_with_fallback(
                http_client,
                ctrl_host,
                controller_port,
                secret,
                prev_name,
                probe_url,
                fallback_probe_url,
                PREACCEL_GUARD_PROBE_TIMEOUT_MS,
            )
            .await
            {
                DomesticProbeOutcome::Healthy(ms) => {
                    if ms >= PREACCEL_GUARD_HIGH_LATENCY_MS {
                        prev_sample.live_delay_ms = Some(ms);
                    }
                }
                DomesticProbeOutcome::ConfirmedFailure => {
                    prev_sample.live_delay_ms = None;
                    confirmed_failed_domestic_relays.insert(prev_name.to_string());
                    unknown_domestic_relays.remove(prev_name);
                }
                DomesticProbeOutcome::Unknown => {
                    // Never collapse `Unknown` into `live_delay_ms = None` on an otherwise
                    // healthy demoted relay; record it as unconfirmed so Hold cannot falsely
                    // escalate to `FaultyRelayObserved`.
                    unknown_domestic_relays.insert(prev_name.to_string());
                }
            }
        }
    }

    // Backfill cross-tick E2E blackhole quarantine flags onto current samples ONLY when the
    // relay's stable `id@7-column-dial-fingerprint` still matches the quarantined identity,
    // pruning both expired entries and any relay whose dial config changed via hot edit.
    let pre_e2e_now = Instant::now();
    let current_dial_keys: HashMap<&str, String> = relay_lookup
        .iter()
        .map(|(name, relay)| (name.as_str(), PreAccelGuardState::relay_dial_key(relay)))
        .collect();
    let current_throughput_versions: HashMap<String, u64> = relay_lookup
        .values()
        .map(|relay| {
            (
                relay.id.clone(),
                st.snapshot_relay_health_row_version(&relay.id).0,
            )
        })
        .collect();
    let current_debouncing_ids = st.snapshot_active_low_down_debounce_relay_ids();
    guard_state.prune_e2e_blackholes_with_recovery(
        pre_e2e_now,
        &current_dial_keys,
        &relay_lookup,
        &current_throughput_versions,
        &current_debouncing_ids,
    );
    guard_state.prune_fault_quarantines_with_recovery(
        pre_e2e_now,
        &current_dial_keys,
        &relay_lookup,
        &current_throughput_versions,
        &current_debouncing_ids,
    );
    for s in &mut samples {
        if guard_state.is_relay_e2e_blackholed(&s.proxy_name, pre_e2e_now) {
            s.e2e_blackhole = true;
        }
    }

    let mut e2e_ab_skipped_busy = false;
    let mut suspect_e2e_completed = false;
    let mut urgent_e2e_completed = false;
    let mut pending_suspect_e2e_hold_log: Option<String> = None;
    let mut pending_ordinary_inhibit: Option<(String, Vec<String>, Instant)> = None;
    let mut pending_wave_relay_fault: Option<super::relay_wave_book::WaveReviewReceipt> = None;
    let mut e2e_verified_backup = None;
    let mut lb_partial_failed_members: Vec<String> = Vec::new();
    let mut lb_override_avoid_target: Option<String> = None;
    let mut lb_e2e_handled_this_tick = false;
    let mut e2e_config_guard = None;
    let degraded_direct_effective = select_target.eq_ignore_ascii_case("DIRECT")
        || (select_target == PREACCEL_FALLBACK_GROUP
            && fallback_now_raw
                .as_deref()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("DIRECT")));
    if degraded_direct_effective
        && let Some(ticket) = due_wave_ticket
    {
        *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
            ticket_seq: ticket.ticket_seq,
            at: Instant::now(),
            observation: super::relay_wave_book::WaveReviewObservation::Untested {
                reason: "degraded_to_direct",
            },
        });
    }
    // Event-driven full-member concurrent E2E verification for active multi-cloud LB pools
    // (`⚖️ 预加速多云均衡` or a leave-one-out avoid subpool): NEVER runs periodic idle sweeps
    // through overseas airport exits (protecting commercial AliveIP limits); ONLY triggers on real
    // failure/timeout evidence (dial alert / session storm / 12s urgent multi-exit timeout /
    // suspect escalation) and probes EVERY domestically reachable LB member in parallel so a
    // lower-RTT E2E blackhole cloud can NEVER hide behind a higher-RTT healthy sibling.
    if active_is_lb && active_lb_pool_members.len() >= 2 {
        let lb_any_endpoint_hit = active_lb_pool_members.iter().any(|name| {
            relay_lookup
                .get(name.as_str())
                .and_then(|r| relay_endpoints_by_id.get(&r.id))
                .is_some_and(|eps| eps.iter().any(|ep| relay_dial_alerts.contains_key(ep)))
        });
        let lb_e2e_due = lb_any_endpoint_hit
            || has_pending_storms
            || urgent_multi_exit_due
            || suspect_e2e_due;
        let lb_candidates: Vec<cross_cloud::Candidate<'_>> = active_lb_pool_members
            .iter()
            .filter_map(|name| {
                let sample = samples.iter().find(|s| s.proxy_name == *name)?;
                if sample.live_delay_ms.is_none() || sample.e2e_blackhole {
                    return None;
                }
                let relay = *relay_lookup.get(name.as_str())?;
                Some(cross_cloud::Candidate {
                    name: name.as_str(),
                    relay,
                })
            })
            .collect();
        if lb_e2e_due && lb_candidates.len() >= 2 {
            let urgent_or_storm = lb_any_endpoint_hit
                || has_pending_storms
                || urgent_multi_exit_due
                || (suspect_e2e_due && suspect_e2e_starved);
            if !urgent_or_storm && super::policy::is_watchdog_high_throughput(st) {
                if suspect_e2e_due
                    && let Some(ref pending) = suspect_e2e_entry
                {
                    st.requeue_preaccel_suspect_e2e_entry_with_backoff(
                        pending.clone(),
                        Duration::from_secs(15),
                    );
                }
            } else {
                lb_e2e_handled_this_tick = true;
                let sampled_lb_identities: HashMap<
                    String,
                    (String, catcloud_core::storage::PreAccelRelayDialIdentity, bool),
                > = lb_candidates
                    .iter()
                    .map(|cand| {
                        (
                            cand.name.to_string(),
                            (
                                cand.relay.id.clone(),
                                catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(
                                    cand.relay,
                                ),
                                is_relay_throughput_collapsed(cand.relay),
                            ),
                        )
                    })
                    .collect();
                let lb_outcome = cross_cloud::verify_lb_members_e2e(
                    st,
                    cfg,
                    controller,
                    guard_state,
                    &select_target,
                    fallback_now_raw.as_deref(),
                    &lb_candidates,
                    active_lb_pool_members.len(),
                    lb_any_endpoint_hit || has_pending_storms || urgent_multi_exit_due,
                )
                .await;
                if st.is_routing_version(version) {
                    match lb_outcome {
                        cross_cloud::LbVerifyOutcome::AllHealthy => {
                            let done_at = Instant::now();
                            guard_state.last_e2e_verify_at = Some(done_at);
                            suspect_e2e_completed = suspect_e2e_due;
                            urgent_e2e_completed = urgent_multi_exit_due;
                            if suspect_e2e_due {
                                pending_suspect_e2e_hold_log = Some(format!(
                                    "多云均衡全成员端到端复核完成：池内 {} 路国内中转均通畅，继续保持多云常态均衡",
                                    lb_candidates.len()
                                ));
                            }
                        }
                        cross_cloud::LbVerifyOutcome::Inconclusive => {
                            // Do NOT consume the 12s urgent channel on inconclusive probes; re-queue
                            // pending suspect ticket with bounded backoff so genuine outages re-check.
                            if suspect_e2e_due
                                && let Some(ref pending) = suspect_e2e_entry
                            {
                                st.requeue_preaccel_suspect_e2e_entry_with_backoff(
                                    pending.clone(),
                                    Duration::from_secs(15),
                                );
                            }
                        }
                        cross_cloud::LbVerifyOutcome::Busy => {
                            e2e_ab_skipped_busy = lb_any_endpoint_hit;
                            if suspect_e2e_due
                                && let Some(ref pending) = suspect_e2e_entry
                            {
                                st.requeue_preaccel_suspect_e2e_entry_with_backoff(
                                    pending.clone(),
                                    Duration::from_secs(15),
                                );
                            }
                        }
                        cross_cloud::LbVerifyOutcome::PartialBlackhole {
                            failed_members,
                            healthy_best_name,
                            healthy_members,
                            reference_node_name,
                            reference_entry_key,
                        } => {
                            let Ok(config_guard) = st.config_transition_lock.try_lock() else {
                                requeue_transient_signals();
                                return PreAccelGuardTickOutcome::Noop;
                            };
                            if !st.is_routing_version(version) {
                                requeue_transient_signals();
                                return PreAccelGuardTickOutcome::Noop;
                            }
                            let (healthy_ok, persisted_failed) = if let Ok(db) = st.storage.lock() {
                                let best_ok = sampled_lb_identities
                                    .get(&healthy_best_name)
                                    .is_some_and(|(bid, expected, was_collapsed)| {
                                        db.get_preaccel_relay(bid).ok().flatten().is_some_and(|cur| {
                                            cur.enabled
                                                && catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                                                    == *expected
                                                && (*was_collapsed
                                                    || !is_relay_throughput_collapsed(&cur))
                                        })
                                    });
                                if !best_ok {
                                    (false, Vec::new())
                                } else {
                                    let mut ok_failed = Vec::new();
                                    for fname in &failed_members {
                                        if let Some((fid, expected, _)) =
                                            sampled_lb_identities.get(fname)
                                        {
                                            let rtt = samples
                                                .iter()
                                                .find(|s| s.proxy_name == *fname)
                                                .and_then(|s| s.live_delay_ms)
                                                .map(|ms| ms as f64);
                                            if matches!(
                                                db.replace_preaccel_e2e_speed_metrics_if_endpoint_matches(
                                                    fid,
                                                    expected,
                                                    rtt,
                                                    Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
                                                    Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
                                                    Some(Some(reference_node_name.as_str())),
                                                ),
                                                Ok(true)
                                            ) {
                                                st.reset_relay_low_down_streak(fid);
                                                st.bump_relay_health_row_version(
                                                    fid,
                                                    true,
                                                    rtt.is_some(),
                                                );
                                                st.reset_preaccel_high_priority_healthy_streak(fid);
                                                st.remove_relay_from_batch_soft_hold_if_endpoint_matches(
                                                    fid,
                                                    &expected.fingerprint(),
                                                );
                                                ok_failed.push(fname.clone());
                                            }
                                        }
                                    }
                                    (true, ok_failed)
                                }
                            } else {
                                (false, Vec::new())
                            };
                            if !healthy_ok || persisted_failed.is_empty() {
                                drop(config_guard);
                            } else {
                                e2e_config_guard = Some(config_guard);
                                let verified_at = Instant::now();
                                guard_state.last_e2e_verify_at = Some(verified_at);
                                suspect_e2e_completed = suspect_e2e_due;
                                urgent_e2e_completed = urgent_multi_exit_due;
                                let mut inhibit_dks: Vec<String> = Vec::new();
                                for fname in &persisted_failed {
                                    if let Some(sample) =
                                        samples.iter_mut().find(|s| s.proxy_name == *fname)
                                    {
                                        sample.e2e_blackhole = true;
                                        sample.throughput_degraded = true;
                                        sample.throughput_collapsed = true;
                                    }
                                    if let Some((fid, ident, _)) =
                                        sampled_lb_identities.get(fname)
                                    {
                                        let dk = format!("{fid}@{}", ident.fingerprint());
                                        let tv = st.snapshot_relay_health_row_version(fid).0;
                                        guard_state
                                            .mark_relay_e2e_blackhole_with_throughput_version(
                                                fname.clone(),
                                                Some(dk.clone()),
                                                tv,
                                                verified_at,
                                            );
                                        if !inhibit_dks.contains(&dk) {
                                            inhibit_dks.push(dk);
                                        }
                                    }
                                }
                                commands::emit_relays_updated(app_h);
                                if let Some(entry_key) = reference_entry_key
                                    && !inhibit_dks.is_empty()
                                {
                                    pending_ordinary_inhibit =
                                        Some((entry_key, inhibit_dks, verified_at));
                                }
                                // Upgrade to Leave-One-Out avoid subpool ONLY when transitioning
                                // from the full main LB pool (`!active_is_avoid_lb`) and EVERY
                                // remaining member of `lb_members` besides `bad` was positively
                                // confirmed healthy in `healthy_members` and is NOT quarantined or
                                // blackholed — NEVER jump from `avoid(A)` to `avoid(B)` (which
                                // would resurrect quarantined cloud A)!
                                if !active_is_avoid_lb
                                    && persisted_failed.len() == 1
                                    && lb_members.len() >= 3
                                {
                                    let bad = &persisted_failed[0];
                                    let healthy_set: HashSet<&str> =
                                        healthy_members.iter().map(String::as_str).collect();
                                    let remaining: Vec<&String> =
                                        lb_members.iter().filter(|m| *m != bad).collect();
                                    let all_remaining_verified_clean = remaining.len() >= 2
                                        && remaining.iter().all(|m| {
                                            healthy_set.contains(m.as_str())
                                                && !guard_state.is_relay_fault_quarantined(
                                                    m.as_str(),
                                                    verified_at,
                                                )
                                                && !guard_state.is_relay_e2e_blackholed(
                                                    m.as_str(),
                                                    verified_at,
                                                )
                                        });
                                    let avoid_name = preaccel_lb_avoid_group_name(bad);
                                    if all_remaining_verified_clean
                                        && select_all_members.iter().any(|m| m == &avoid_name)
                                    {
                                        lb_override_avoid_target = Some(avoid_name);
                                    }
                                }
                                lb_partial_failed_members = persisted_failed;
                                e2e_verified_backup = Some(healthy_best_name);
                            }
                        }
                    }
                }
            }
        }
    }

    if !lb_e2e_handled_this_tick
        && let Some(active_name) = provisional_active_name.as_deref()
        && let Some(&active_relay) = relay_lookup.get(active_name)
    {
        let active_endpoint_hit = relay_endpoints_by_id
            .get(&active_relay.id)
            .is_some_and(|endpoints| {
                endpoints
                    .iter()
                    .any(|endpoint| relay_dial_alerts.contains_key(endpoint))
            });
        let active_throughput_degraded = samples
            .iter()
            .find(|sample| sample.proxy_name == active_name)
            .is_some_and(|sample| sample.throughput_degraded);
        let active_throughput_collapsed = samples
            .iter()
            .find(|sample| sample.proxy_name == active_name)
            .is_some_and(|sample| sample.throughput_collapsed || sample.e2e_blackhole);
        let active_soft_held =
            soft_hold_relay_ids.contains(&active_relay.id) && !active_throughput_collapsed;
        let e2e_now = Instant::now();
        let subcase_3c_switch_allowed = !active_soft_held
            && (guard_state.is_cooldown_elapsed(e2e_now) || guard_state.last_switch_was_restore);
        // When `active_soft_held` suppresses Subcase 3c, also mask `last_departed_relay` here so
        // `should_allow_active_relay_e2e_verify_with_departed` never mistakes `false` for an
        // in-cooldown 3rd-backup migration and accidentally skips 6m/suspect E2E blackhole checks.
        let e2e_departed_filter = if active_soft_held {
            None
        } else {
            guard_state.last_departed_relay.as_deref()
        };
        let active_sample = samples
            .iter()
            .find(|sample| sample.proxy_name == active_name);
        let active_domestic_ok = active_sample.is_some_and(|s| s.live_delay_ms.is_some());
        let active_already_blackholed = active_sample.is_some_and(|s| s.e2e_blackhole);
        let any_other_domestic_ok = samples
            .iter()
            .any(|s| s.proxy_name != active_name && s.live_delay_ms.is_some());
        // Strict carrier-identity + non-LB guard: if Mihomo internal `PREACCEL_FALLBACK_GROUP`
        // drifted to a different concrete relay (or entered LB) since the wave was sampled, retire
        // the stale ticket immediately as `Untested("relay_carrier_drifted")` instead of probing
        // or blaming a different relay.
        let wave_carrier_matches = due_wave_ticket.is_some_and(|ticket| {
            !fallback_is_lb
                && cross_cloud::wave_route_fingerprint_matches_relay(
                    &ticket.key.route_fingerprint,
                    active_relay,
                    active_name,
                )
        });
        let run_wave_ticket_verify =
            wave_ticket_due && wave_carrier_matches && active_domestic_ok && !active_already_blackholed;
        if let Some(ticket) = due_wave_ticket
            && wave_ticket_due
            && !run_wave_ticket_verify
        {
            if !wave_carrier_matches {
                *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                    ticket_seq: ticket.ticket_seq,
                    at: Instant::now(),
                    observation: super::relay_wave_book::WaveReviewObservation::Untested {
                        reason: "relay_carrier_drifted",
                    },
                });
            } else if active_already_blackholed
                || (confirmed_failed_domestic_relays.contains(active_name) && any_other_domestic_ok)
            {
                // Defer publishing `RelayFault` until lock/version/route confirmation passes below.
                pending_wave_relay_fault = Some(super::relay_wave_book::WaveReviewReceipt {
                    ticket_seq: ticket.ticket_seq,
                    at: Instant::now(),
                    observation: super::relay_wave_book::WaveReviewObservation::RelayFault {
                        active_relay_name: active_name.to_string(),
                    },
                });
            } else {
                // Missing sample, unknown transport/decode probe outcome, or all-relay outage:
                // report retryable `Busy` instead of upgrading unknown results to `RelayFault`.
                *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                    ticket_seq: ticket.ticket_seq,
                    at: Instant::now(),
                    observation: super::relay_wave_book::WaveReviewObservation::Busy {
                        probe_started: false,
                    },
                });
            }
        }
        let ordinary_e2e_eligible = should_allow_active_relay_e2e_verify_with_departed(
            &samples,
            active_name,
            active_endpoint_hit,
            has_pending_storms,
            subcase_3c_switch_allowed,
            e2e_departed_filter,
        ) && should_run_active_relay_e2e_check_with_suspect(
            active_endpoint_hit,
            has_pending_storms,
            suspect_e2e_due,
            high_throughput && !(suspect_e2e_due && suspect_e2e_starved),
            guard_state.last_e2e_verify_at,
            e2e_now,
        );
        if run_wave_ticket_verify || ordinary_e2e_eligible {
            let e2e_inhibited_relay_names = resolve_inhibited_return_relay_names(
                st,
                version,
                &relay_lookup,
                e2e_now,
                false,
            );
            let mut ranked = samples.iter().filter(|sample| {
                sample.proxy_name != active_name && sample.live_delay_ms.is_some()
                    && !sample.e2e_blackhole
                    && cross_cloud::backup_allowed(guard_state, &sample.proxy_name, e2e_now)
            }).collect::<Vec<_>>();
            if ranked.is_empty()
                && (guard_state.is_cooldown_elapsed(e2e_now)
                    || guard_state.last_switch_was_restore)
            {
                // Last-resort E2E comparison rescue: in a 2-relay pool where the standby relay is
                // still inside its 10m E2E blackhole TTL, allow live A/B E2E probing once the
                // 120s anti-ping-pong cooldown has elapsed so a failing active relay can escape
                // if the standby now passes live dual-source E2E verification.
                ranked = samples
                    .iter()
                    .filter(|sample| {
                        sample.proxy_name != active_name && sample.live_delay_ms.is_some()
                    })
                    .collect::<Vec<_>>();
            }
            let active_host_key_for_e2e = normalize_relay_host_key(&active_relay.server);
            let active_host_opt =
                (!active_host_key_for_e2e.is_empty()).then_some(active_host_key_for_e2e.as_str());
            ranked.sort_by(|left, right| {
                compare_backup_relay_samples_with_inhibit_and_host(
                    left,
                    right,
                    &relay_lookup,
                    &fallback_order,
                    &samples,
                    &e2e_inhibited_relay_names,
                    active_host_opt,
                )
            });
            let backups: Vec<_> = ranked.iter().filter_map(|sample| {
                Some(cross_cloud::Candidate {
                    name: &sample.proxy_name,
                    relay: *relay_lookup.get(&sample.proxy_name)?,
                })
            }).collect();
            let healthy_domestic_backup_names: HashSet<String> = ranked
                .iter()
                .map(|sample| sample.proxy_name.clone())
                .collect();
            let mut effective_run_wave_verify = run_wave_ticket_verify;
            if effective_run_wave_verify && super::policy::is_watchdog_high_throughput(st) {
                if let Some(ticket) = due_wave_ticket {
                    *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                        ticket_seq: ticket.ticket_seq,
                        at: Instant::now(),
                        observation: super::relay_wave_book::WaveReviewObservation::Busy {
                            probe_started: false,
                        },
                    });
                }
                effective_run_wave_verify = false;
            }
            if backups.is_empty() {
                if let Some(ticket) = due_wave_ticket
                    && effective_run_wave_verify
                {
                    *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                        ticket_seq: ticket.ticket_seq,
                        at: Instant::now(),
                        observation: super::relay_wave_book::WaveReviewObservation::Untested {
                            reason: "no_backup_relay",
                        },
                    });
                }
                // No viable backup relay to compare right now: still advance suspect-E2E throttle
                // timestamp so repeated alerts cannot bypass the 180s independent rate limit.
                if suspect_e2e_due {
                    suspect_e2e_completed = true;
                    pending_suspect_e2e_hold_log = Some(format!(
                        "国内中转端到端复核跳过：当前无其他可达备选中转可供对照，继续保持现役「{active_name}」"
                    ));
                }
            } else if !effective_run_wave_verify && !ordinary_e2e_eligible {
                // High-throughput re-check deferred the wave ticket and no ordinary E2E check was due.
            } else if !effective_run_wave_verify
                && !active_endpoint_hit
                && !has_pending_storms
                && !(suspect_e2e_due && suspect_e2e_starved)
                && super::policy::is_watchdog_high_throughput(st)
            {
                // Re-checked high-throughput right before starting an A/B traffic probe: user
                // entered a heavy download/upload during DNS/controller awaits, so defer soft
                // suspect-E2E checks with backoff instead of competing with live traffic.
                if suspect_e2e_due
                    && let Some(ref pending) = suspect_e2e_entry
                {
                    st.requeue_preaccel_suspect_e2e_entry_with_backoff(
                        pending.clone(),
                        Duration::from_secs(15),
                    );
                }
            } else {
                let sampled_active_identity =
                    catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(active_relay);
                let sampled_backup_identities: HashMap<
                    String,
                    (String, catcloud_core::storage::PreAccelRelayDialIdentity, bool),
                > = backups
                    .iter()
                    .map(|cand| {
                        (
                            cand.name.to_string(),
                            (
                                cand.relay.id.clone(),
                                catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(
                                    cand.relay,
                                ),
                                is_relay_throughput_collapsed(cand.relay),
                            ),
                        )
                    })
                    .collect();
                let mut ran_wave_verify = false;
                let result = if let Some(ticket) = due_wave_ticket
                    && effective_run_wave_verify
                {
                    ran_wave_verify = true;
                    if suspect_e2e_due
                        && let Some(ref pending) = suspect_e2e_entry
                    {
                        st.requeue_preaccel_suspect_e2e_entry_with_backoff(
                            pending.clone(),
                            Duration::from_secs(15),
                        );
                    }
                    match cross_cloud::verify_wave_ticket(
                        st,
                        cfg,
                        controller,
                        guard_state,
                        ticket,
                        &select_target,
                        fallback_now_raw.as_deref(),
                        cross_cloud::Candidate {
                            name: active_name,
                            relay: active_relay,
                        },
                        &backups,
                        active_domestic_ok,
                        &healthy_domestic_backup_names,
                    )
                    .await
                    {
                        cross_cloud::WaveVerifyResult::RelayBlackhole {
                            backup,
                            reference_node_name,
                            reference_entry_key,
                            receipt,
                        } => {
                            *wave_probe_started_out = true;
                            // Hold `RelayFault` until lock/version/DB identity checks pass below.
                            pending_wave_relay_fault = Some(receipt);
                            cross_cloud::OrdinaryVerifyOutcome::Verified {
                                backup,
                                reference_node_name,
                                reference_entry_key,
                            }
                        }
                        cross_cloud::WaveVerifyResult::Receipt(receipt) => {
                            if !matches!(
                                receipt.observation,
                                super::relay_wave_book::WaveReviewObservation::Busy {
                                    probe_started: false
                                } | super::relay_wave_book::WaveReviewObservation::Untested { .. }
                            ) {
                                *wave_probe_started_out = true;
                            }
                            let mapped = match &receipt.observation {
                                super::relay_wave_book::WaveReviewObservation::ControlHealthy { .. } => {
                                    cross_cloud::OrdinaryVerifyOutcome::ControlHealthy
                                }
                                super::relay_wave_book::WaveReviewObservation::Busy { .. } => {
                                    cross_cloud::OrdinaryVerifyOutcome::Busy
                                }
                                _ => cross_cloud::OrdinaryVerifyOutcome::Inconclusive,
                            };
                            if let super::relay_wave_book::WaveReviewObservation::AllComparedFailed {
                                compared_count,
                                ..
                            } = &receipt.observation
                            {
                                pending_suspect_e2e_hold_log = Some(format!(
                                    "国内中转端到端复核完成：现役中转「{active_name}」与对照中转共 {compared_count} 路国内单跳正常但测同一活跃出口双源全败，排除单边中转故障并回传出口观察"
                                ));
                            } else if matches!(
                                receipt.observation,
                                super::relay_wave_book::WaveReviewObservation::ControlHealthy { .. }
                            ) {
                                pending_suspect_e2e_hold_log = Some(format!(
                                    "国内中转端到端复核完成：现役中转「{active_name}」经受影响活跃出口双源通畅，保持现役中转并回传出口观察"
                                ));
                            }
                            *wave_review_out = Some(receipt);
                            mapped
                        }
                    }
                } else {
                    cross_cloud::verify_ordinary(
                        st, cfg, controller, guard_state, &select_target, fallback_now_raw.as_deref(),
                        cross_cloud::Candidate { name: active_name, relay: active_relay },
                        &backups, active_endpoint_hit, has_pending_storms, active_throughput_degraded,
                        suspect_e2e_due,
                    ).await
                };
                if st.is_routing_version(version) {
                    match result {
                        cross_cloud::OrdinaryVerifyOutcome::ControlHealthy => {
                            guard_state.last_e2e_verify_at = Some(Instant::now());
                            if !ran_wave_verify {
                                suspect_e2e_completed = suspect_e2e_due;
                                if suspect_e2e_due {
                                    pending_suspect_e2e_hold_log = Some(format!(
                                        "国内中转端到端复核完成：现役中转「{active_name}」所测参照通畅，继续保持现役"
                                    ));
                                }
                            }
                        }
                        cross_cloud::OrdinaryVerifyOutcome::Inconclusive => {
                            if !ran_wave_verify {
                                guard_state.last_e2e_verify_at = Some(Instant::now());
                                suspect_e2e_completed = suspect_e2e_due;
                                if suspect_e2e_due {
                                    pending_suspect_e2e_hold_log = Some(format!(
                                        "国内中转端到端复核完成：现役中转「{active_name}」暂未取得可比故障证据，继续观察"
                                    ));
                                }
                            }
                        }
                        cross_cloud::OrdinaryVerifyOutcome::Verified {
                            backup: verified,
                            reference_node_name: ref_node_name,
                            reference_entry_key,
                        } => {
                            let Ok(config_guard) = st.config_transition_lock.try_lock() else {
                                if let Some(ticket) = due_wave_ticket
                                    && !matches!(
                                        wave_review_out.as_ref().map(|r| &r.observation),
                                        Some(
                                            super::relay_wave_book::WaveReviewObservation::Untested { .. }
                                                | super::relay_wave_book::WaveReviewObservation::Incomplete { .. }
                                        )
                                    )
                                {
                                    *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                                        ticket_seq: ticket.ticket_seq,
                                        at: Instant::now(),
                                        observation: super::relay_wave_book::WaveReviewObservation::Busy {
                                            probe_started: *wave_probe_started_out,
                                        },
                                    });
                                }
                                requeue_transient_signals();
                                return PreAccelGuardTickOutcome::Noop;
                            };
                            if !st.is_routing_version(version) {
                                if let Some(ticket) = due_wave_ticket
                                    && !matches!(
                                        wave_review_out.as_ref().map(|r| &r.observation),
                                        Some(
                                            super::relay_wave_book::WaveReviewObservation::Untested { .. }
                                                | super::relay_wave_book::WaveReviewObservation::Incomplete { .. }
                                        )
                                    )
                                {
                                    *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                                        ticket_seq: ticket.ticket_seq,
                                        at: Instant::now(),
                                        observation: super::relay_wave_book::WaveReviewObservation::Busy {
                                            probe_started: *wave_probe_started_out,
                                        },
                                    });
                                }
                                requeue_transient_signals();
                                return PreAccelGuardTickOutcome::Noop;
                            }
                            let active_rtt = samples
                                .iter()
                                .find(|sample| sample.proxy_name == active_name)
                                .and_then(|sample| sample.live_delay_ms)
                                .map(|ms| ms as f64);
                            // Verify winning backup identity BEFORE mutating DB with `0.0/0.0` so
                            // an edited/disabled/collapsed backup never leaves the active relay
                            // poisoned as a persisted blackhole without an executable switch!
                            let (db_persisted, backup_identity_ok, confirmed_also_failed) =
                                if let Ok(db) = st.storage.lock() {
                                    let backup_ok = sampled_backup_identities
                                        .get(&verified.name)
                                        .is_some_and(|(bid, expected, sampled_was_collapsed)| {
                                            db.get_preaccel_relay(bid).ok().flatten().is_some_and(
                                                |cur| {
                                                    cur.enabled
                                                        && catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                                                            == *expected
                                                        && (*sampled_was_collapsed
                                                            || !is_relay_throughput_collapsed(&cur))
                                                },
                                            )
                                        });
                                    if !backup_ok {
                                        (false, false, HashSet::new())
                                    } else {
                                        let persisted = matches!(
                                            db.replace_preaccel_e2e_speed_metrics_if_endpoint_matches(
                                                &active_relay.id,
                                                &sampled_active_identity,
                                                active_rtt,
                                                Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
                                                Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
                                                Some(Some(ref_node_name.as_str())),
                                            ),
                                            Ok(true)
                                        );
                                        if !persisted {
                                            (false, false, HashSet::new())
                                        } else {
                                            // Publish row-version + streak reset atomically inside
                                            // `storage.lock()` immediately after committing `0.0/0.0`.
                                            st.reset_relay_low_down_streak(&active_relay.id);
                                            st.bump_relay_health_row_version(
                                                &active_relay.id,
                                                true,
                                                active_rtt.is_some(),
                                            );
                                            let mut confirmed_failed: HashSet<String> =
                                                HashSet::new();
                                            for failed_name in &verified.also_failed {
                                                if let Some((fid, expected, _)) =
                                                    sampled_backup_identities.get(failed_name)
                                                {
                                                    if db.get_preaccel_relay(fid).ok().flatten().is_some_and(
                                                        |cur| {
                                                            cur.enabled
                                                                && catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                                                                    == *expected
                                                        },
                                                    ) {
                                                        confirmed_failed.insert(failed_name.clone());
                                                    }
                                                }
                                            }
                                            (true, true, confirmed_failed)
                                        }
                                    }
                                } else {
                                    (false, false, HashSet::new())
                                };
                            if !db_persisted {
                                tracing::debug!(
                                    relay_id = %active_relay.id,
                                    "skipped publishing stale/unpersisted A/B E2E blackhole result because DB dial identity changed or write failed"
                                );
                                pending_wave_relay_fault = None;
                                if ran_wave_verify && let Some(ticket) = due_wave_ticket {
                                    *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                                        ticket_seq: ticket.ticket_seq,
                                        at: Instant::now(),
                                        observation: super::relay_wave_book::WaveReviewObservation::Busy {
                                            probe_started: true,
                                        },
                                    });
                                }
                                drop(config_guard);
                            } else {
                                e2e_config_guard = Some(config_guard);
                                let verified_at = Instant::now();
                                guard_state.last_e2e_verify_at = Some(verified_at);
                                suspect_e2e_completed = suspect_e2e_due;
                                let mut confirmed_inhibit_dks: Vec<String> = Vec::new();
                                for sample in &mut samples {
                                    if sample.proxy_name == active_name
                                        || confirmed_also_failed.contains(&sample.proxy_name)
                                    {
                                        sample.e2e_blackhole = true;
                                        if sample.proxy_name == active_name {
                                            sample.throughput_degraded = true;
                                            sample.throughput_collapsed = true;
                                        }
                                        let dial_key = if sample.proxy_name == active_name {
                                            Some(PreAccelGuardState::relay_dial_key(active_relay))
                                        } else {
                                            sampled_backup_identities
                                                .get(&sample.proxy_name)
                                                .map(|(id, ident, _)| {
                                                    format!("{id}@{}", ident.fingerprint())
                                                })
                                        };
                                        let relay_id_for_ver = if sample.proxy_name == active_name {
                                            Some(active_relay.id.as_str())
                                        } else {
                                            sampled_backup_identities
                                                .get(&sample.proxy_name)
                                                .map(|(id, _, _)| id.as_str())
                                        };
                                        if let Some(rid) = relay_id_for_ver {
                                            guard_state
                                                .mark_relay_e2e_blackhole_with_throughput_version(
                                                    sample.proxy_name.clone(),
                                                    dial_key.clone(),
                                                    st.snapshot_relay_health_row_version(rid).0,
                                                    verified_at,
                                                );
                                        } else {
                                            guard_state.mark_relay_e2e_blackhole(
                                                sample.proxy_name.clone(),
                                                dial_key.clone(),
                                                verified_at,
                                            );
                                        }
                                        if let Some(dk) = dial_key {
                                            if sample.proxy_name == active_name {
                                                confirmed_inhibit_dks.insert(0, dk);
                                            } else if !confirmed_inhibit_dks.contains(&dk) {
                                                confirmed_inhibit_dks.push(dk);
                                            }
                                        }
                                    }
                                }
                                st.reset_preaccel_high_priority_healthy_streak(&active_relay.id);
                                st.remove_relay_from_batch_soft_hold_if_endpoint_matches(
                                    &active_relay.id,
                                    &sampled_active_identity.fingerprint(),
                                );
                                commands::emit_relays_updated(app_h);
                                if backup_identity_ok {
                                    if let Some(entry_key) = reference_entry_key
                                        && !confirmed_inhibit_dks.is_empty()
                                    {
                                        // Defer writing the per-exit return-inhibit table until
                                        // `SwitchToBackup` actually commits on the live controller
                                        // (symmetric with `cross_cloud::run_forced_tick`).
                                        pending_ordinary_inhibit =
                                            Some((entry_key, confirmed_inhibit_dks, verified_at));
                                    }
                                    e2e_verified_backup = Some(verified.name);
                                } else {
                                    tracing::debug!(
                                        backup = %verified.name,
                                        "skipped adopting A/B verified backup because its DB dial identity changed or was disabled mid-probe"
                                    );
                                }
                            }
                        }
                        cross_cloud::OrdinaryVerifyOutcome::Busy => {
                            e2e_ab_skipped_busy = active_endpoint_hit;
                            if !ran_wave_verify
                                && suspect_e2e_due
                                && let Some(ref pending) = suspect_e2e_entry
                            {
                                st.requeue_preaccel_suspect_e2e_entry_with_backoff(
                                    pending.clone(),
                                    Duration::from_secs(15),
                                );
                            }
                        }
                    }
                } else if ran_wave_verify {
                    pending_wave_relay_fault = None;
                    if let Some(ticket) = due_wave_ticket {
                        *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                            ticket_seq: ticket.ticket_seq,
                            at: Instant::now(),
                            observation: super::relay_wave_book::WaveReviewObservation::Busy {
                                probe_started: true,
                            },
                        });
                    }
                }
            }
        } else if suspect_e2e_due {
            // Active relay failed eligibility (e.g. already timed out or superseded by regular
            // failover): mark throttle consumed and emit a concise Hold conclusion if no switch occurs.
            suspect_e2e_completed = true;
            pending_suspect_e2e_hold_log = Some(format!(
                "国内中转端到端复核未单独发起：现役中转「{active_name}」不满足对照条件或已由常规看门狗接管"
            ));
        }
    }

    let defer_wave_review_on_abort = |wave_review_out: &mut Option<super::relay_wave_book::WaveReviewReceipt>,
                                      wave_probe_started: bool| {
        if let Some(ticket) = due_wave_ticket
            && !matches!(
                wave_review_out.as_ref().map(|r| &r.observation),
                Some(
                    super::relay_wave_book::WaveReviewObservation::Untested { .. }
                        | super::relay_wave_book::WaveReviewObservation::Incomplete { .. }
                )
            )
        {
            *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                ticket_seq: ticket.ticket_seq,
                at: Instant::now(),
                observation: super::relay_wave_book::WaveReviewObservation::Busy {
                    probe_started: wave_probe_started,
                },
            });
        }
    };

    if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst)
        || !st.is_routing_version(version)
    {
        defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
        requeue_transient_signals();
        return PreAccelGuardTickOutcome::Noop;
    }

    // Record check completion timestamp across all independent cadence buckets (updating an
    // already-overdue 45s `last_check_at` too so fall-through in `should_run_preaccel_guard_check_with_signals`
    // can NEVER bypass the 10s storm/relay-dial flood throttle).
    let probe_done_at = Instant::now();
    if urgent_e2e_completed || (urgent_multi_exit_due && suspect_e2e_completed) {
        guard_state.last_urgent_e2e_check_at = Some(probe_done_at);
    }
    record_preaccel_guard_check_timestamps_with_wave(
        guard_state,
        has_pending_storms,
        has_relay_dial_alerts,
        has_health_recheck_request,
        suspect_e2e_due,
        suspect_e2e_completed,
        has_due_wave_ticket,
        e2e_ab_skipped_busy,
        probe_done_at,
    );

    let resolved_fallback_now = match fallback_now_raw.as_deref() {
        Some(PREACCEL_LB_GROUP) => pick_worst_lb_member_name(&lb_members, &samples),
        Some(other) if !is_control_proxy_entry(other) => Some(other.to_string()),
        _ => None,
    };

    let effective_relay_name = if select_target.eq_ignore_ascii_case("DIRECT") {
        None
    } else if select_target == PREACCEL_FALLBACK_GROUP {
        resolved_fallback_now.clone()
    } else if active_is_avoid_lb {
        pick_worst_lb_member_name(&active_lb_pool_members, &samples)
    } else {
        Some(select_target.clone())
    };

    let fallback_inner_is_direct = fallback_now_raw
        .as_deref()
        .is_some_and(|n| n.eq_ignore_ascii_case("DIRECT"));
    let effective_is_direct = select_target.eq_ignore_ascii_case("DIRECT")
        || (select_target == PREACCEL_FALLBACK_GROUP && fallback_inner_is_direct);
    let snapshot = PreAccelGuardSnapshot {
        select_target,
        effective_relay_name,
        fallback_group_now: resolved_fallback_now,
        samples,
    };
    st.chain_runtime
        .update_relay_health_with_unknown_and_direct(
            &snapshot,
            &unknown_domestic_relays,
            effective_is_direct,
        );
    st.bump_preaccel_health_publish_epoch();

    // Publish live relay health FIRST, then edge-trigger an expedited background real throughput
    // recovery check ONCE when every reachable domestic relay transitions into throughput-degraded
    // state — eliminating any publish-order race where `pool_maintenance` reads stale guidance
    // before `hard_unhealthy_relay_names` is updated and prematurely drops the 60s fast wake.
    let (emit_recovery, next_signaled) = should_signal_fast_relay_recovery_edge(
        &snapshot.samples,
        &snapshot.select_target,
        guard_state.degraded_to_direct_by_guard,
        guard_state.all_degraded_recovery_signaled,
    );
    guard_state.all_degraded_recovery_signaled = next_signaled;
    if emit_recovery {
        st.request_fast_relay_recovery();
    }

    let affinity_relay_names: HashSet<String> = relay_lookup
        .iter()
        .filter(|(_, relay)| affinity_relay_ids.contains(relay.id.as_str()))
        .map(|(compiled_name, _)| compiled_name.clone())
        .collect();
    let healthy_affinity_relays =
        collect_healthy_affinity_relay_names(&snapshot.samples, &affinity_relay_names);

    let active_host_key_for_backup = snapshot
        .effective_relay_name
        .as_deref()
        .and_then(|n| relay_lookup.get(n))
        .map(|r| normalize_relay_host_key(&r.server))
        .filter(|k| !k.is_empty());
    let empty_inhibit_for_rank = HashSet::new();
    let mut backup_priority_samples: Vec<&RelayLiveSample> = snapshot.samples.iter().collect();
    backup_priority_samples.sort_by(|left, right| {
        compare_backup_relay_samples_with_inhibit_and_host(
            left,
            right,
            &relay_lookup,
            &fallback_order,
            &snapshot.samples,
            &empty_inhibit_for_rank,
            active_host_key_for_backup.as_deref(),
        )
    });
    let backup_priority_order: Vec<String> = backup_priority_samples
        .into_iter()
        .map(|s| s.proxy_name.clone())
        .collect();

    let eval_now = Instant::now();
    let _ = observe_and_drain_affinity_group_degraded_direct_zombies(
        st,
        version,
        http_client,
        ctrl_host,
        controller_port,
        secret,
        &relay_lookup,
        &snapshot.samples,
        guard_state,
        eval_now,
    )
    .await;
    let is_pinned_on_select = guard_state
        .pinned_backup_by_guard
        .as_deref()
        == Some(snapshot.select_target.as_str());
    // When any fault-quarantined domestic cloud has passed its 10m/15m dwell window, run one
    // bounded isolated E2E recovery confirmation (paired with the currently active healthy cloud
    // as a live control so transient overseas exit hiccups never falsely extend quarantine).
    // Do NOT require `is_pinned_on_select` or `<60ms`, and allow a 180s starvation bypass under
    // continuous `high_throughput` so cross-region healthy clouds (60..119ms) never lock forever.
    if !guard_state.fault_quarantined_relays.is_empty() && e2e_config_guard.is_none() {
        let due_quarantine_name: Option<String> = guard_state
            .fault_quarantined_relays
            .iter()
            .filter(|(name, q)| {
                let elapsed = eval_now.saturating_duration_since(q.quarantined_at);
                let may_bypass_ht = elapsed
                    >= q.min_duration
                        .saturating_add(PREACCEL_GUARD_FAULT_RECOVERY_STARVATION_BYPASS);
                (!high_throughput || may_bypass_ht)
                    && guard_state.is_fault_quarantine_due_for_e2e_recovery_probe(name, eval_now)
            })
            .map(|(name, _)| name)
            .find(|name| {
                // Do NOT require `!s.throughput_degraded` here: an E2E blackhole writes the
                // `0.0/0.0` DB sentinel which sets `throughput_degraded = true`, so requiring
                // `!s.throughput_degraded` would permanently self-lock post-window E2E recovery!
                snapshot.samples.iter().any(|s| {
                    s.proxy_name == **name
                        && !s.low_down_debouncing
                        && s.live_delay_ms
                            .is_some_and(|ms| ms < PREACCEL_GUARD_HIGH_LATENCY_MS)
                })
            })
            .cloned();
        if let Some(q_name) = due_quarantine_name
            && let Some(&q_relay) = relay_lookup.get(q_name.as_str())
        {
            let expected_q_dk = PreAccelGuardState::relay_dial_key(q_relay);
            if let Some(entry) = guard_state.fault_quarantined_relays.get_mut(&q_name) {
                entry.last_recovery_probe_at = Some(eval_now);
            }
            let active_control = snapshot
                .effective_relay_name
                .as_deref()
                .filter(|n| *n != q_name.as_str() && !is_control_proxy_entry(n))
                .and_then(|n| {
                    relay_lookup
                        .get(n)
                        .map(|r| cross_cloud::Candidate { name: n, relay: *r })
                });
            match cross_cloud::verify_quarantined_relay_e2e_recovery(
                st,
                cfg,
                cross_cloud::Candidate {
                    name: &q_name,
                    relay: q_relay,
                },
                active_control,
            )
            .await
            {
                Some(true) => {
                    let identity_still_matches = st.is_routing_version(version)
                        && st.storage.try_lock().ok().is_some_and(|db| {
                            db.get_preaccel_relay(&q_relay.id)
                                .ok()
                                .flatten()
                                .is_some_and(|cur| {
                                    cur.enabled
                                        && PreAccelGuardState::relay_dial_key(&cur) == expected_q_dk
                                })
                        });
                    if identity_still_matches {
                        if let Some(entry) = guard_state.fault_quarantined_relays.get_mut(&q_name)
                            && entry.dial_key.as_deref().is_none_or(|k| k == expected_q_dk)
                        {
                            entry.e2e_verified_recovered = true;
                        }
                        guard_state.clear_relay_e2e_blackhole_if_matches(
                            &q_name,
                            Some(&expected_q_dk),
                        );
                        // Trigger a targeted background throughput re-audit so any stale `0.0/0.0`
                        // blackhole sentinel in SQLite is washed clean after E2E recovery.
                        st.request_active_relay_throughput_audit(Some(q_name.clone()), false);
                        st.log_app_event(
                            "info",
                            "国内提速",
                            &format!(
                                "隔离满窗的国内中转「{q_name}」已通过双源 E2E 复核恢复健康，解除隔离并触发定向测速刷新"
                            ),
                        );
                    }
                }
                Some(false) => {
                    let extend_at = Instant::now();
                    if let Some(entry) = guard_state.fault_quarantined_relays.get_mut(&q_name) {
                        entry.quarantined_at = extend_at;
                        entry.e2e_verified_recovered = false;
                        entry.last_recovery_probe_at = Some(extend_at);
                    }
                    st.log_app_event(
                        "info",
                        "国内提速",
                        &format!(
                            "隔离满窗的国内中转「{q_name}」双源 E2E 复核仍未通过，已顺延隔离窗继续保护现役健康中转"
                        ),
                    );
                }
                None => {}
            }
        }
    }
    let prev_state = guard_state.clone();
    let prev_observed_actual_relay = guard_state.last_observed_actual_relay.clone();
    let suppress_subcase_3c_blind_switch = snapshot
        .effective_relay_name
        .as_deref()
        .and_then(|name| {
            let relay = relay_lookup.get(name)?;
            let sample = snapshot.samples.iter().find(|s| s.proxy_name == name);
            Some((relay, sample))
        })
        .is_some_and(|(r, sample)| {
            soft_hold_relay_ids.contains(&r.id)
                && !is_relay_throughput_collapsed(r)
                && !sample.is_some_and(|s| s.throughput_collapsed || s.e2e_blackhole)
        });
    let mut inhibited_return_relay_names = resolve_inhibited_return_relay_names(
        st,
        version,
        &relay_lookup,
        eval_now,
        is_pinned_on_select,
    );
    for q_name in guard_state.fault_quarantined_relays.keys() {
        if guard_state.is_relay_fault_quarantined(q_name, eval_now) {
            inhibited_return_relay_names.insert(q_name.clone());
        }
    }
    let domestic_probe_uplink_bufferbloat = is_domestic_probe_batch_uplink_bufferbloat(
        &snapshot.samples,
        &confirmed_failed_domestic_relays,
        &unknown_domestic_relays,
        super::policy::is_watchdog_uplink_burst_or_tail_contaminated(st, domestic_probe_start_ms),
    );
    let recent_full_speed_pair = !fallback_is_lb
        && snapshot.select_target == PREACCEL_FALLBACK_GROUP
        && !st.has_local_network_suppression()
        && !has_relay_dial_alerts
        && snapshot
            .effective_relay_name
            .as_deref()
            .and_then(|active_name| {
                let prev_name = guard_state
                    .last_observed_actual_relay
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !is_control_proxy_entry(p) && *p != active_name)?;
                let active_idx =
                    fallback_priority_index(&snapshot, &fallback_order, active_name)?;
                let prev_idx = fallback_priority_index(&snapshot, &fallback_order, prev_name)?;
                if prev_idx >= active_idx {
                    return None;
                }
                let active_sample = snapshot.samples.iter().find(|s| s.proxy_name == active_name)?;
                let prev_sample = snapshot.samples.iter().find(|s| s.proxy_name == prev_name)?;
                let sample_clean_fast = |s: &RelayLiveSample| {
                    !is_live_sample_faulty(s)
                        && !s.low_down_debouncing
                        && !inhibited_return_relay_names.contains(&s.proxy_name)
                        && s.live_delay_ms
                            .is_some_and(|ms| ms < PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS)
                };
                if !sample_clean_fast(active_sample) || !sample_clean_fast(prev_sample) {
                    return None;
                }
                let active_relay = *relay_lookup.get(active_name)?;
                let prev_relay = *relay_lookup.get(prev_name)?;
                Some(st.has_recent_same_batch_full_health_pair(
                    prev_relay,
                    active_relay,
                    Duration::from_secs(45),
                    6.0,
                    eval_now,
                ))
            })
            .unwrap_or(false);
    let mut decision = guard_state.evaluate_with_full_context_and_demotion_evidence(
        &snapshot,
        &fallback_order,
        &backup_priority_order,
        fallback_is_lb,
        &lb_members,
        fallback_lb_unexpanded,
        fallback_inner_is_direct,
        eval_now,
        e2e_verified_backup.as_deref(),
        true,
        suppress_subcase_3c_blind_switch,
        &inhibited_return_relay_names,
        recent_full_speed_pair,
    );
    // Common-mode uplink bufferbloat guard: if ALL reachable domestic relays simultaneously spiked
    // `>= 120ms` during a heavy uplink burst or its 30s drain tail with zero confirmed relay
    // failures/blackholes, NEVER penalize or switch on pure high-latency (Subcase 3b) and NEVER
    // stamp a 20m->60m->180m `"*"` global return inhibition.
    if domestic_probe_uplink_bufferbloat
        && matches!(
            &decision,
            PreAccelGuardDecision::SwitchToBackup {
                inhibit_global_return: true,
                ..
            }
        )
    {
        tracing::debug!(
            "preaccel guard suppressed pure high-latency switch: common-mode uplink bufferbloat detected across all domestic relays"
        );
        *guard_state = prev_state.clone();
        decision = PreAccelGuardDecision::Hold;
    }
    // Never degrade the entire domestic pool to DIRECT when the active relay's probe is merely
    // `Unknown` (unconfirmed local controller/transport error), when zero relays explicitly
    // confirmed failure while `Unknown` results exist, OR when the active concrete relay lacks any
    // positive sampled fault evidence!
    if matches!(&decision, PreAccelGuardDecision::DegradeToDirect { .. })
        && (should_block_degrade_to_direct_on_unknown(
            snapshot.effective_relay_name.as_deref(),
            &confirmed_failed_domestic_relays,
            &unknown_domestic_relays,
        ) || should_block_degrade_to_direct_without_active_fault(
            snapshot.effective_relay_name.as_deref(),
            &snapshot.samples,
            &confirmed_failed_domestic_relays,
            &unknown_domestic_relays,
        ) || should_block_degrade_to_direct_for_active_lb(
            active_is_lb,
            active_lb_pool_valid,
            &active_lb_pool_members,
            &snapshot.samples,
            &confirmed_failed_domestic_relays,
            &unknown_domestic_relays,
        ))
    {
        *guard_state = prev_state.clone();
        decision = PreAccelGuardDecision::Hold;
    }
    // Common-mode local-ISP/Wi-Fi jitter veto before `DegradeToDirect`: when `>= 2` domestic
    // relays simultaneously look dead, probe `DIRECT` itself against domestic 204 (with fallback).
    // If `DIRECT` cannot reach domestic 204 either, the local host/Wi-Fi dropped — hold steady
    // with ZERO cloud switching and ZERO active-stream teardown!
    if matches!(&decision, PreAccelGuardDecision::DegradeToDirect { .. })
        && snapshot.samples.len() >= 2
    {
        let direct_outcome = probe_relay_domestic_outcome_with_fallback(
            http_client,
            ctrl_host,
            controller_port,
            secret,
            "DIRECT",
            probe_url,
            fallback_probe_url,
            1500,
        )
        .await;
        if !matches!(direct_outcome, DomesticProbeOutcome::Healthy(_)) {
            st.log_app_event(
                "info",
                "国内提速",
                "多台国内中转同时超时且本机直连国内 204 同步不可达，判定为本机/宽带瞬时共模抖动，保持现役线路不切云不杀活跃连接",
            );
            *guard_state = prev_state.clone();
            decision = PreAccelGuardDecision::Hold;
        }
    }
    // Likewise, never force-switch (Subcase 3a) away from an active concrete relay whose ONLY
    // missing delay came from `DomesticProbeOutcome::Unknown` without independent fault evidence.
    if let PreAccelGuardDecision::SwitchToBackup { from_target, .. } = &decision
        && should_block_switch_to_backup_on_unknown(
            snapshot.effective_relay_name.as_deref(),
            from_target,
            &snapshot.samples,
            &confirmed_failed_domestic_relays,
            &unknown_domestic_relays,
        )
    {
        *guard_state = prev_state.clone();
        decision = PreAccelGuardDecision::Hold;
    }
    let mut switch_dest_rejected_sibling = false;
    if let PreAccelGuardDecision::SwitchToBackup { to_relay, to_relay_delay_ms, .. } = &mut decision
        && e2e_verified_backup.as_ref() != Some(to_relay)
        && snapshot.effective_relay_name.as_ref() != Some(to_relay)
    {
        let initial_preferred = to_relay.clone();
        if e2e_config_guard.is_some() {
            *guard_state = prev_state;
            defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
            return PreAccelGuardTickOutcome::Noop;
        }
        let Some(verified) = cross_cloud::check_switch_destination(
            st, cfg, controller, &snapshot, &fallback_order, fallback_now_raw.as_deref(), to_relay,
            &prev_state, &relay_lookup, &inhibited_return_relay_names,
        ).await else {
            let next_domestic_cursor = prev_state.direct_recovery_domestic_cursor.wrapping_add(1);
            let next_e2e_cursor = prev_state.direct_recovery_e2e_cursor.wrapping_add(1);
            *guard_state = prev_state;
            if in_direct_recovery_sampling && effective_is_direct {
                if direct_recovery_window_truncated {
                    guard_state.direct_recovery_domestic_cursor = next_domestic_cursor;
                }
                guard_state.direct_recovery_e2e_cursor = next_e2e_cursor;
            }
            defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
            return PreAccelGuardTickOutcome::Noop;
        };
        let verified_identity_ok = relay_lookup.get(&verified).is_some_and(|sampled| {
            let expected =
                catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(sampled);
            let sampled_was_clean = !is_relay_throughput_degraded(sampled);
            let sampled_was_collapsed = is_relay_throughput_collapsed(sampled);
            st.storage
                .lock()
                .ok()
                .and_then(|db| {
                    let cur = db.get_preaccel_relay(&sampled.id).ok().flatten()?;
                    let debouncing = st.snapshot_active_low_down_debounce_relay_ids();
                    Some((cur, debouncing))
                })
                .is_some_and(|(cur, debouncing)| {
                    cur.enabled
                        && catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                            == expected
                        // Reject newly collapsed targets that degraded during the probe window,
                        // while allowing an already-`0.0/0.0` relay that just passed live isolated
                        // dual-source E2E verification to rescue traffic out of `DIRECT`/outage!
                        && (sampled_was_collapsed || !is_relay_throughput_collapsed(&cur))
                        && (!sampled_was_clean
                            || (!is_relay_throughput_degraded(&cur)
                                && !debouncing.contains(&cur.id)))
                })
        });
        if !verified_identity_ok {
            let next_domestic_cursor = prev_state.direct_recovery_domestic_cursor.wrapping_add(1);
            *guard_state = prev_state;
            if direct_recovery_window_truncated && effective_is_direct {
                guard_state.direct_recovery_domestic_cursor = next_domestic_cursor;
            }
            defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
            return PreAccelGuardTickOutcome::Noop;
        }
        if let Some(delay) = snapshot.samples.iter().find(|sample| sample.proxy_name == verified)
            .and_then(|sample| sample.live_delay_ms) {
            *to_relay_delay_ms = delay;
        }
        if verified != initial_preferred {
            // `check_switch_destination` explicitly rejected `initial_preferred` (e.g. silent E2E
            // blackhole on a sibling cloud); NEVER overwrite the verified single winner back into
            // an avoid LB sub-pool that still contains that rejected sibling!
            switch_dest_rejected_sibling = true;
        }
        guard_state.pinned_backup_by_guard = Some(verified.clone());
        *to_relay = verified;
    }
    // Upgrade single-cloud failover target to a precompiled Leave-One-Out avoid LB subpool
    // (`⚖️ 预加速避让 · <bad>`) when running on a 3+ cloud LB pool with >= 2 remaining healthy
    // members so isolating 1 bad cloud keeps all remaining N-1 clouds balanced instead of collapsing
    // down to a single cloud!
    if let PreAccelGuardDecision::SwitchToBackup {
        from_target,
        to_relay,
        ..
    } = &mut decision
    {
        if let Some(avoid_target) = lb_override_avoid_target.as_ref() {
            *to_relay = avoid_target.clone();
            guard_state.pinned_backup_by_guard = Some(avoid_target.clone());
        } else if active_is_lb
            && !active_is_avoid_lb
            && !switch_dest_rejected_sibling
            && lb_members.len() >= 3
            && lb_members.iter().any(|m| m == from_target)
        {
            let remaining: Vec<&String> = lb_members.iter().filter(|m| *m != from_target).collect();
            let all_remaining_clean = remaining.len() >= 2
                && remaining.iter().all(|m| {
                    !inhibited_return_relay_names.contains(m.as_str())
                        && !guard_state.is_relay_fault_quarantined(m.as_str(), eval_now)
                        && !guard_state.is_relay_e2e_blackholed(m.as_str(), eval_now)
                        && snapshot
                            .samples
                            .iter()
                            .find(|s| s.proxy_name == **m)
                            .is_some_and(|s| !is_live_sample_faulty(s) && !s.low_down_debouncing)
                });
            let avoid_name = preaccel_lb_avoid_group_name(from_target);
            if all_remaining_clean && select_all_members.iter().any(|m| m == &avoid_name) {
                *to_relay = avoid_name.clone();
                guard_state.pinned_backup_by_guard = Some(avoid_name);
            }
        }
    }
    let _config_guard = if matches!(&decision, PreAccelGuardDecision::Hold) {
        // Never hold `config_transition_lock` across a Hold tick (including when A/B verified a
        // blackhole on the active relay yet the backup changed identity and decision fell back to
        // Hold): Hold coordinates with smooth return via `preaccel_hold_drain_barrier` instead.
        drop(e2e_config_guard);
        None
    } else if e2e_config_guard.is_some() {
        e2e_config_guard
    } else {
        let Ok(config_guard) = st.config_transition_lock.try_lock() else {
            *guard_state = prev_state;
            defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
            requeue_transient_signals();
            return PreAccelGuardTickOutcome::Noop;
        };
        if !st.is_routing_version(version) {
            *guard_state = prev_state;
            defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
            requeue_transient_signals();
            return PreAccelGuardTickOutcome::Noop;
        }
        Some(config_guard)
    };

    if _config_guard.is_some()
        && (!st.is_routing_version(version)
            || st.has_pending_preaccel_guard_clear_pin_after(prev_state.ownership_seq)
            || !tokio::time::timeout(Duration::from_millis(750),
                controller.confirms_route(&snapshot.select_target, fallback_now_raw.as_deref()),
            ).await.unwrap_or(false))
    {
        *guard_state = prev_state;
        defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
        return PreAccelGuardTickOutcome::Noop;
    }

    if let Some(rf) = pending_wave_relay_fault.take() {
        // Hold skips `_config_guard` above, so re-confirm live routing version and controller
        // route here before committing a deferred `RelayFault` receipt. If confirmation fails,
        // abort the stale Hold tick immediately instead of falling through to `FaultyRelayObserved`.
        let hold_confirmed = if _config_guard.is_some() {
            true
        } else {
            st.is_routing_version(version)
                && tokio::time::timeout(
                    Duration::from_millis(750),
                    controller.confirms_route(&snapshot.select_target, fallback_now_raw.as_deref()),
                )
                .await
                .unwrap_or(false)
        };
        if hold_confirmed {
            *wave_review_out = Some(rf);
        } else {
            *guard_state = prev_state;
            if let Some(ticket) = due_wave_ticket {
                *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                    ticket_seq: ticket.ticket_seq,
                    at: Instant::now(),
                    observation: super::relay_wave_book::WaveReviewObservation::Busy {
                        probe_started: *wave_probe_started_out,
                    },
                });
            }
            return PreAccelGuardTickOutcome::Noop;
        }
    }

    match &decision {
        PreAccelGuardDecision::Hold => {
            // Only detect/drain fallback switches and update `last_observed_actual_relay` when the
            // controller query for `PREACCEL_FALLBACK_GROUP` actually succeeded (or we are not on
            // `PREACCEL_FALLBACK_GROUP`). A transient controller query failure returns `None` and
            // must NEVER be mistaken for switching to `DIRECT`, otherwise we would falsely sever
            // active connections on the currently running relay.
            let fallback_state_known =
                snapshot.select_target != PREACCEL_FALLBACK_GROUP || fallback_now_raw.is_some();
            let is_guard_pinned = guard_state.pinned_backup_by_guard.as_deref()
                == Some(snapshot.select_target.as_str());
            let is_global_relay_scope =
                snapshot.select_target == PREACCEL_FALLBACK_GROUP || is_guard_pinned;
            // Only treat the active relay as confirmed dead when an explicit domestic failure
            // (2/2 ConfirmedFailure) or verified E2E blackhole was observed — NEVER promote
            // `DomesticProbeOutcome::Unknown` to `FaultyRelayObserved`!
            let active_relay_confirmed_dead = snapshot
                .effective_relay_name
                .as_deref()
                .and_then(|name| snapshot.samples.iter().find(|s| s.proxy_name == name))
                .is_some_and(|s| {
                    s.e2e_blackhole || confirmed_failed_domestic_relays.contains(&s.proxy_name)
                });
            let mut drained_any = false;
            let mut drained_concrete_clean = false;
            let mut hold_had_concrete_error = false;
            let mut observed_global_faulty_relay = active_relay_confirmed_dead;
            if fallback_state_known {
                let mut smooth_graces = st.snapshot_active_preaccel_smooth_return_graces(
                    version.core_session_id,
                    eval_now,
                );
                // If live traffic has already returned onto a relay that previously held a
                // *confirmed* departed grace record predating THIS tick's carrier observation
                // (`g.started_at < route_observed_at`) and our routing version is still current,
                // retire ONLY those older confirmed graces — strictly preserving BOTH unconfirmed
                // reservations AND any newer confirmed grace created by a concurrent failover!
                if st.is_routing_version(version) {
                    let live_carriers: Vec<String> =
                        if active_is_lb && !active_lb_pool_members.is_empty() {
                            active_lb_pool_members.clone()
                        } else if let Some(curr_active) = snapshot.effective_relay_name.as_deref() {
                            vec![curr_active.to_string()]
                        } else {
                            Vec::new()
                        };
                    if smooth_graces.iter().any(|g| {
                        g.is_confirmed
                            && g.started_at < route_observed_at
                            && live_carriers.iter().any(|c| c == &g.departed_relay_name)
                    }) {
                        st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                            version.core_session_id,
                            &live_carriers,
                            route_observed_at,
                        );
                        smooth_graces.retain(|g| {
                            !(g.is_confirmed
                                && g.started_at < route_observed_at
                                && live_carriers.iter().any(|c| c == &g.departed_relay_name))
                        });
                    }
                }
                // Only exclude LB members from zombie drain when LB is ACTUALLY carrying traffic;
                // when outer selector is pinned/single-relay, inactive configured LB members MUST
                // NEVER shield a departed hard-faulted relay from hard override!
                let active_lb_members: &[String] =
                    if active_is_lb { &active_lb_pool_members } else { &[] };
                let soft_grace_high_lat_override = if domestic_probe_uplink_bufferbloat {
                    HashSet::new()
                } else {
                    update_grace_high_latency_streaks(
                        &mut guard_state.grace_high_latency_streaks,
                        guard_state.guard_tick_seq,
                        &snapshot.samples,
                        &smooth_graces,
                    )
                };
                // Only mask `prev -> curr` as an already-handled graceful departure when `prev` is
                // NOT definitively broken; if `prev` has since deteriorated into hard outage /
                // blackhole / collapse / sustained high latency, keep `prev` visible for override!
                let effective_prev_observed = match (
                    prev_observed_actual_relay.as_deref(),
                    snapshot.effective_relay_name.as_deref(),
                ) {
                    (Some(prev), Some(curr))
                        if smooth_graces.iter().any(|g| {
                            prev == g.departed_relay_name
                                && (curr == g.new_relay_name
                                    || is_preaccel_lb_group_name(&g.new_relay_name))
                        }) && !is_relay_definitively_broken_for_override(
                            prev,
                            &snapshot.samples,
                            &confirmed_failed_domestic_relays,
                            &unknown_domestic_relays,
                            &soft_grace_high_lat_override,
                        ) =>
                    {
                        Some(curr)
                    }
                    _ => prev_observed_actual_relay.as_deref(),
                };
                // When already running on a non-empty LB / avoid-LB carrier set, `None` in
                // `prev_observed_actual_relay` means "multi-carrier LB", NOT degraded DIRECT!
                let zombie_prev_observed = if effective_prev_observed.is_none()
                    && !guard_state.last_observed_active_carriers.is_empty()
                {
                    snapshot.effective_relay_name.as_deref()
                } else {
                    effective_prev_observed
                };
                let (mut raw_faulty_relays, keep_relay) =
                    detect_zombie_relays_to_drain_after_tick_with_context(
                        zombie_prev_observed,
                        &mut guard_state.drained_degraded_relays,
                        &snapshot,
                        &decision,
                        active_lb_members,
                        &healthy_affinity_relays,
                        is_guard_pinned,
                    );
                // Strictly scope `global_scope_faulty_relays` to REAL carrier-set departures
                // (`prev_active_carriers - curr_active_carriers`) intersected with confirmed fault
                // evidence:
                // - Changing which LB member is currently worst while `{A, B}` remains unchanged
                //   yields an empty difference (`∅`) and NEVER triggers `MitigatedFaultyRelay`.
                // - Transitioning single `A` -> LB `{A, B}` also yields `∅` since `A` is still live.
                // - Incomplete LB member snapshots leave `curr_carriers_complete = false` and NEVER
                //   sign off global mitigation.
                let prev_active_carriers =
                    std::mem::take(&mut guard_state.last_observed_active_carriers);
                let (curr_active_carriers, curr_carriers_complete): (HashSet<String>, bool) =
                    if active_is_lb {
                        if !active_lb_members.is_empty() {
                            (active_lb_members.iter().cloned().collect(), true)
                        } else {
                            (HashSet::new(), false)
                        }
                    } else if effective_is_direct {
                        (HashSet::new(), true)
                    } else if let Some(single) = snapshot
                        .effective_relay_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|n| !is_control_proxy_entry(n))
                    {
                        ([single.to_string()].into_iter().collect(), true)
                    } else {
                        (HashSet::new(), false)
                    };
                let mut global_scope_faulty_relays: HashSet<String> = HashSet::new();
                if curr_carriers_complete && !prev_active_carriers.is_empty() {
                    for departed in prev_active_carriers.difference(&curr_active_carriers) {
                        if raw_faulty_relays.iter().any(|r| r == departed)
                            && is_relay_confirmed_faulty_for_cleanup(
                                departed,
                                &snapshot.samples,
                                &confirmed_failed_domestic_relays,
                                &unknown_domestic_relays,
                            )
                        {
                            global_scope_faulty_relays.insert(departed.clone());
                        }
                    }
                }
                // If an earlier restore/switch/ctrl-reload left owed degraded-DIRECT teardown
                // pending, capture its exact shared debt sequence BEFORE draining so settling D1
                // can NEVER accidentally wipe a newer shared DIRECT debt D2 recorded concurrently!
                let shared_owed_direct_seq_before = st
                    .chain_runtime
                    .peek_owed_degraded_direct_teardown_seq(version.core_session_id);
                let owed_direct_now = guard_state.pending_degraded_direct_teardown
                    || shared_owed_direct_seq_before.is_some();
                if owed_direct_now
                    && !effective_is_direct
                    && (snapshot.effective_relay_name.is_some()
                        || (active_is_lb && !active_lb_members.is_empty()))
                    && !raw_faulty_relays
                        .iter()
                        .any(|r| r == PREACCEL_DEGRADED_DIRECT_TOKEN)
                {
                    raw_faulty_relays.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
                }
                // Independent grace-departed hard-fault scan: even in fixed single-relay mode or
                // after `last_observed_actual_relay` has moved on, any gracefully departed relay
                // that has deteriorated into a confirmed hard fault immediately enters the Hold
                // drain pipeline (still preserving `keep_relay`, active LB members, and healthy
                // per-connection affinity exclusions in `select_guard_zombie_connection_ids`).
                for grace in &smooth_graces {
                    let dep = grace.departed_relay_name.as_str();
                    if is_control_proxy_entry(dep)
                        || keep_relay.as_deref() == Some(dep)
                        || active_lb_members.iter().any(|m| m == dep)
                        || guard_state.drained_degraded_relays.contains(dep)
                        || raw_faulty_relays.iter().any(|existing| existing == dep)
                    {
                        continue;
                    }
                    if is_relay_definitively_broken_for_override(
                        dep,
                        &snapshot.samples,
                        &confirmed_failed_domestic_relays,
                        &unknown_domestic_relays,
                        &soft_grace_high_lat_override,
                    ) {
                        raw_faulty_relays.push(dep.to_string());
                        guard_state.drained_degraded_relays.insert(dep.to_string());
                    }
                }
                let confirmed_raw_faulty_relays = filter_unconfirmed_unknown_hold_targets(
                    raw_faulty_relays,
                    &snapshot.samples,
                    &confirmed_failed_domestic_relays,
                    &unknown_domestic_relays,
                    &mut guard_state.drained_degraded_relays,
                );
                let grace_filtered_relays =
                    filter_hold_drain_targets_for_smooth_return_grace_with_context(
                        confirmed_raw_faulty_relays,
                        &snapshot.samples,
                        &mut guard_state.drained_degraded_relays,
                        &smooth_graces,
                        &confirmed_failed_domestic_relays,
                        &unknown_domestic_relays,
                        &soft_grace_high_lat_override,
                    );
                let faulty_relays = apply_hold_anti_pingpong_filter_with_hard_context(
                    grace_filtered_relays,
                    &snapshot.samples,
                    &mut guard_state.drained_degraded_relays,
                    guard_state.last_hold_drain_at,
                    eval_now,
                    &confirmed_failed_domestic_relays,
                    &unknown_domestic_relays,
                    &soft_grace_high_lat_override,
                );
                guard_state.last_observed_actual_relay = snapshot.effective_relay_name.clone();
                guard_state.last_observed_active_carriers = if curr_carriers_complete {
                    curr_active_carriers
                } else {
                    HashSet::new()
                };
                if !faulty_relays.is_empty() {
                    let has_concrete_faulty = faulty_relays
                        .iter()
                        .any(|r| r != PREACCEL_DEGRADED_DIRECT_TOKEN);
                    let only_degraded_direct = !has_concrete_faulty
                        && faulty_relays
                            .iter()
                            .any(|r| r == PREACCEL_DEGRADED_DIRECT_TOKEN);
                    let context_label = if only_degraded_direct {
                        match snapshot.effective_relay_name.as_deref() {
                            Some(curr) => format!(
                                "检测到国内提速已恢复健康中转「{curr}」，清理降级直连遗留隧道"
                            ),
                            None => "检测到国内提速已恢复健康中转，清理降级直连遗留隧道".to_string(),
                        }
                    } else if snapshot.select_target == PREACCEL_FALLBACK_GROUP {
                        match snapshot.effective_relay_name.as_deref() {
                            Some(curr) => format!(
                                "检测到「{PREACCEL_FALLBACK_GROUP}」已切至「{curr}」且旧中转已故障/劣化"
                            ),
                            None => format!("检测到「{PREACCEL_FALLBACK_GROUP}」已切离故障/劣化中转"),
                        }
                    } else {
                        "检测到备用/亲和中转已超时失效".to_string()
                    };
                    let mut departed_hints: Vec<&str> = Vec::new();
                    if faulty_relays
                        .iter()
                        .any(|r| r == PREACCEL_DEGRADED_DIRECT_TOKEN)
                    {
                        departed_hints.push("DIRECT");
                    }
                    for dep in &global_scope_faulty_relays {
                        if faulty_relays.iter().any(|r| r == dep)
                            && !departed_hints.contains(&dep.as_str())
                        {
                            departed_hints.push(dep.as_str());
                        }
                    }
                    let mut hard_override_cutoffs: HashMap<String, Option<Instant>> = snapshot
                        .samples
                        .iter()
                        .filter(|s| {
                            is_relay_definitively_broken_for_override(
                                &s.proxy_name,
                                &snapshot.samples,
                                &confirmed_failed_domestic_relays,
                                &unknown_domestic_relays,
                                &soft_grace_high_lat_override,
                            )
                        })
                        .map(|s| (s.proxy_name.clone(), None))
                        .collect();
                    for name in confirmed_failed_domestic_relays
                        .iter()
                        .chain(soft_grace_high_lat_override.iter())
                    {
                        hard_override_cutoffs.insert(name.clone(), None);
                    }
                    let drain_res = drain_guard_zombie_connections_for_faulty_relays(
                        st,
                        &faulty_relays,
                        keep_relay.as_deref(),
                        &healthy_affinity_relays,
                        &context_label,
                        only_degraded_direct,
                        only_degraded_direct || !affinity_protection_known,
                        &departed_hints,
                        Some((version, &hard_override_cutoffs)),
                        if affinity_protection_known {
                            Some(&mut guard_state.drained_degraded_relays)
                        } else {
                            None
                        },
                        Some(&global_scope_faulty_relays),
                    )
                    .await;
                    if !affinity_protection_known {
                        // Affinity protection domain was unknown: do NOT cache concrete relays as
                        // affinity-drained so the next readable tick can still sweep broken affinity.
                        for r in &faulty_relays {
                            if r != PREACCEL_DEGRADED_DIRECT_TOKEN {
                                guard_state.drained_degraded_relays.remove(r);
                            }
                        }
                    }
                    if owed_direct_now
                        && drain_res.settled_degraded_direct
                        && st.is_routing_version(version)
                    {
                        guard_state.pending_degraded_direct_teardown = false;
                        if let Some(settled_seq) = shared_owed_direct_seq_before {
                            st.chain_runtime
                                .clear_owed_degraded_direct_teardown_if_at_most(
                                    version.core_session_id,
                                    settled_seq,
                                );
                        }
                    }
                    // Retire invalidated grace windows for any concrete hard-faulted relays that
                    // actually settled through the fence — strictly version-checked and timestamped
                    // `< route_observed_at` so a concurrent newer confirmed grace is NEVER deleted!
                    if st.is_routing_version(version) && !drain_res.settled_concrete_relays.is_empty()
                    {
                        st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                            version.core_session_id,
                            &drain_res.settled_concrete_relays,
                            route_observed_at,
                        );
                    }
                    let prev_active_was_faulty_target = !global_scope_faulty_relays.is_empty()
                        && !drain_res.had_concrete_error
                        && drain_res.authorized_concrete_attempt
                        && global_scope_faulty_relays.iter().any(|dep| {
                            drain_res
                                .settled_concrete_relays
                                .iter()
                                .any(|r| r == dep)
                        });
                    hold_had_concrete_error = drain_res.had_concrete_error;
                    // Attribute a GLOBAL faulty relay mitigation ONLY when global-chain connections
                    // on a current/just-departed global carrier were actually closed cleanly OR
                    // that immediately departed global carrier itself settled cleanly without errors!
                    // Side-relay historical grace drains or DIRECT-only drains stay local (`SmoothRestored`).
                    if is_global_relay_scope
                        && !drain_res.had_concrete_error
                        && (drain_res.closed_global_concrete > 0 || prev_active_was_faulty_target)
                    {
                        observed_global_faulty_relay = true;
                        drained_concrete_clean = true;
                    }
                    if drain_res.closed > 0 {
                        drained_any = true;
                        if drain_res.closed_concrete > 0 {
                            guard_state.last_hold_drain_at = Some(Instant::now());
                        }
                        commands::emit_runtime_snapshot(app_h, st);
                    }
                }
            }
            if let Some(msg) = pending_suspect_e2e_hold_log {
                st.log_app_event("info", "国内提速", &msg);
            }
            // Advance ONLY the domestic recovery window cursor when a truncated large-pool DIRECT
            // recovery sampling pass completed with `Hold` AND found zero reachable non-blackholed
            // relays in the current window (avoiding spurious rotation during 120s cooldown when
            // window 0 already has a healthy primary); conversely, clear both cursors immediately
            // whenever live state has confirmed departure from DIRECT (e.g. L2 failover or Mihomo
            // internal fallback self-heal).
            if fallback_state_known && direct_recovery_window_truncated && effective_is_direct {
                if pick_fastest_backup(&snapshot.samples, None, None, false).is_none() {
                    guard_state.direct_recovery_domestic_cursor =
                        guard_state.direct_recovery_domestic_cursor.wrapping_add(1);
                }
            } else if fallback_state_known && !effective_is_direct {
                guard_state.direct_recovery_domestic_cursor = 0;
                guard_state.direct_recovery_e2e_cursor = 0;
            }
            if is_global_relay_scope && !hold_had_concrete_error && drained_concrete_clean {
                PreAccelGuardTickOutcome::MitigatedFaultyRelay
            } else if drained_any {
                PreAccelGuardTickOutcome::SmoothRestored
            } else if observed_global_faulty_relay {
                PreAccelGuardTickOutcome::FaultyRelayObserved
            } else {
                PreAccelGuardTickOutcome::Noop
            }
        }
        PreAccelGuardDecision::SwitchToBackup {
            from_target,
            to_relay,
            to_relay_delay_ms,
            reason,
            inhibit_global_return,
        } => {
            let from_faulty_relay = !is_control_proxy_entry(from_target);
            let from_degraded_direct = from_target.trim().eq_ignore_ascii_case("DIRECT")
                || (from_target.trim() == PREACCEL_FALLBACK_GROUP
                    && snapshot.effective_relay_name.is_none());
            let to_is_avoid_lb = is_preaccel_lb_group_name(to_relay);
            let ordinary_pending_inhibit =
                if e2e_verified_backup.as_deref() == Some(to_relay.as_str())
                    || (to_is_avoid_lb && lb_override_avoid_target.as_deref() == Some(to_relay.as_str()))
                {
                    pending_ordinary_inhibit.take().map(|(entry_key, relay_dial_keys, recorded_at)| {
                        super::chain_runtime::PendingSelectorInhibit {
                            attempt_id: 0,
                            expected_target: to_relay.clone(),
                            departed_relay_name: from_target.clone(),
                            entry_key,
                            relay_dial_keys,
                            recorded_at,
                        }
                    })
                } else {
                    None
                }
                .or_else(|| {
                    if !*inhibit_global_return || !from_faulty_relay || from_target == to_relay {
                        return None;
                    }
                    let departed_relay = relay_lookup.get(from_target.as_str()).copied()?;
                    Some(super::chain_runtime::PendingSelectorInhibit {
                        attempt_id: 0,
                        expected_target: to_relay.clone(),
                        departed_relay_name: from_target.clone(),
                        entry_key: commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
                        relay_dial_keys: vec![PreAccelGuardState::relay_dial_key(departed_relay)],
                        recorded_at: Instant::now(),
                    })
                });
            // Pre-compute soft-failover grace candidates using the EXACT SAME `active_lb_for_switch`
            // slice as post-PUT settlement so inactive configured LB members are NEVER pre-reserved
            // or confirmed as soft graces.
            let active_lb_for_switch: &[String] =
                if active_is_lb { &active_lb_pool_members } else { &[] };
            let mut preview_drained = guard_state.drained_degraded_relays.clone();
            let (preview_raw_faulty, _) = detect_zombie_relays_to_drain_after_tick_with_context(
                prev_observed_actual_relay.as_deref(),
                &mut preview_drained,
                &snapshot,
                &decision,
                active_lb_for_switch,
                &healthy_affinity_relays,
                true,
            );
            let preview_faulty = filter_unconfirmed_unknown_hold_targets(
                preview_raw_faulty,
                &snapshot.samples,
                &confirmed_failed_domestic_relays,
                &unknown_domestic_relays,
                &mut preview_drained,
            );
            let (preview_hard_drain_relays, preview_soft_grace_relays) =
                partition_guard_switch_drain_targets(
                    preview_faulty,
                    &snapshot.samples,
                    &confirmed_failed_domestic_relays,
                    &unknown_domestic_relays,
                    &mut preview_drained,
                );
            let mut pre_owned_graces: Vec<super::chain_runtime::OwnedPendingGrace> =
                Vec::with_capacity(preview_soft_grace_relays.len());
            if !preview_soft_grace_relays.is_empty() {
                for soft_name in &preview_soft_grace_relays {
                    let Some(id) = st.reserve_preaccel_soft_failover_grace(
                        version.core_session_id,
                        soft_name.clone(),
                        to_relay.clone(),
                    ) else {
                        for g in pre_owned_graces {
                            st.remove_preaccel_smooth_return_grace(g.grace_id);
                        }
                        *guard_state = prev_state;
                        tracing::warn!(
                            from_target = %from_target,
                            to_relay = %to_relay,
                            relay = %soft_name,
                            "failed to reserve guard soft-failover grace (cap/session); deferring PUT"
                        );
                        return PreAccelGuardTickOutcome::Noop;
                    };
                    pre_owned_graces.push(super::chain_runtime::OwnedPendingGrace {
                        departed_relay_name: soft_name.clone(),
                        grace_id: id,
                        is_soft_degraded_failover: true,
                        dial_fingerprint: relay_lookup
                            .get(soft_name.as_str())
                            .map(|r| commands::preaccel_relay_endpoint_fingerprint(r)),
                    });
                }
                // Fail CLOSED on write-barrier timeout: revoke reserved soft graces and defer PUT
                // rather than racing an in-flight Hold chunk without a happens-before guarantee.
                if tokio::time::timeout(
                    Duration::from_secs(3),
                    st.preaccel_hold_drain_barrier.write(),
                )
                .await
                .is_err()
                {
                    for g in pre_owned_graces {
                        st.remove_preaccel_smooth_return_grace(g.grace_id);
                    }
                    *guard_state = prev_state;
                    tracing::warn!(
                        from_target = %from_target,
                        to_relay = %to_relay,
                        "timed out waiting for preaccel_hold_drain_barrier before guard soft failover PUT; deferring"
                    );
                    return PreAccelGuardTickOutcome::Noop;
                }
            }
            let pre_active_carriers: HashSet<&str> = [
                snapshot.effective_relay_name.as_deref(),
                prev_observed_actual_relay.as_deref(),
            ]
            .into_iter()
            .flatten()
            .chain(active_lb_for_switch.iter().map(String::as_str))
            .collect();
            let switch_observed_at = Instant::now();
            let switch_shared_owed_direct_seq = st
                .chain_runtime
                .peek_owed_degraded_direct_teardown_seq(version.core_session_id);
            let switch_owed_direct = prev_state.pending_degraded_direct_teardown
                || switch_shared_owed_direct_seq.is_some()
                || (from_degraded_direct
                    && (prev_state.degraded_to_direct_by_guard || fallback_inner_is_direct));
            let switch_pending_quarantines: Vec<
                super::chain_runtime::PendingSelectorQuarantine,
            > = if from_faulty_relay
                && !preview_soft_grace_relays.iter().any(|n| n == from_target)
            {
                let mut qnames: Vec<String> = vec![from_target.clone()];
                for fname in &lb_partial_failed_members {
                    if !qnames.contains(fname) {
                        qnames.push(fname.clone());
                    }
                }
                qnames
                    .into_iter()
                    .filter(|q| !is_control_proxy_entry(q))
                    .map(|qname| {
                        let (dk, tv) = relay_lookup
                            .get(qname.as_str())
                            .map(|r| {
                                (
                                    Some(PreAccelGuardState::relay_dial_key(r)),
                                    Some(st.snapshot_relay_health_row_version(&r.id).0),
                                )
                            })
                            .unwrap_or((None, None));
                        super::chain_runtime::PendingSelectorQuarantine {
                            attempt_id: 0,
                            expected_target: to_relay.clone(),
                            relay_name: qname,
                            dial_key: dk,
                            throughput_version: tv,
                            recorded_at: switch_observed_at,
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let pending_plan = super::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: super::chain_runtime::PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: prev_state.ownership_seq,
                inhibitions: ordinary_pending_inhibit.into_iter().collect(),
                pending_quarantines: switch_pending_quarantines,
                owned_graces: pre_owned_graces,
                hard_drain_entries: preview_hard_drain_relays
                    .iter()
                    .filter(|n| n.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN)
                    .map(|n| super::chain_runtime::PendingHardDrainEntry {
                        relay_name: n.clone(),
                        was_active_before: pre_active_carriers.contains(n.as_str()),
                        observed_at: switch_observed_at,
                        dial_fingerprint: relay_lookup
                            .get(n.as_str())
                            .map(|r| commands::preaccel_relay_endpoint_fingerprint(r)),
                    })
                    .collect(),
                restore_prior_direct: if switch_owed_direct {
                    super::chain_runtime::RestorePriorDirectKind::GuardOuterDirect
                } else {
                    super::chain_runtime::RestorePriorDirectKind::None
                },
                owed_direct_teardown: switch_owed_direct,
                drain_retry_count: 0,
                created_at: Some(switch_observed_at),
            };
            match select_guard_target_confirmed_with_plan(
                st,
                controller,
                to_relay,
                pending_plan,
            )
            .await
            {
                Ok((confirmed_plan, confirmed_version)) => {
                    let confirm_observed_at = Instant::now();
                    // Clear any stale E2E blackhole quarantine ONLY for the live-verified,
                    // confirmed landing relay whose 7-column dial identity matches.
                    let confirmed_target_dk = relay_lookup
                        .get(to_relay.as_str())
                        .map(|r| PreAccelGuardState::relay_dial_key(r));
                    guard_state.clear_relay_e2e_blackhole_if_matches(
                        to_relay,
                        confirmed_target_dk.as_deref(),
                    );
                    let (confirmed_inhibits, confirmed_quarantines, confirmed_graces) =
                        match confirmed_plan {
                            Some(p) => (
                                p.inhibitions
                                    .into_iter()
                                    .filter(|inh| inh.expected_target == *to_relay)
                                    .collect::<Vec<_>>(),
                                p.pending_quarantines
                                    .into_iter()
                                    .filter(|pq| pq.expected_target == *to_relay)
                                    .collect::<Vec<_>>(),
                                p.owned_graces,
                            ),
                            None => (Vec::new(), Vec::new(), Vec::new()),
                        };
                    let (raw_faulty_relays, keep_relay) =
                        detect_zombie_relays_to_drain_after_tick_with_context(
                            prev_observed_actual_relay.as_deref(),
                            &mut guard_state.drained_degraded_relays,
                            &snapshot,
                            &decision,
                            active_lb_for_switch,
                            &healthy_affinity_relays,
                            true,
                        );
                    // Exclude relays whose only evidence was `Unknown` (or unsampled) from
                    // storm-reset / zombie-drain / streak-reset attribution lists.
                    let faulty_relays = filter_unconfirmed_unknown_hold_targets(
                        raw_faulty_relays,
                        &snapshot.samples,
                        &confirmed_failed_domestic_relays,
                        &unknown_domestic_relays,
                        &mut guard_state.drained_degraded_relays,
                    );
                    let (mut hard_drain_relays, soft_grace_relays) =
                        partition_guard_switch_drain_targets(
                            faulty_relays.clone(),
                            &snapshot.samples,
                            &confirmed_failed_domestic_relays,
                            &unknown_domestic_relays,
                            &mut guard_state.drained_degraded_relays,
                        );
                    if switch_owed_direct
                        && !hard_drain_relays
                            .iter()
                            .any(|n| n == PREACCEL_DEGRADED_DIRECT_TOKEN)
                    {
                        hard_drain_relays.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
                    }
                    let soft_grace_set: HashSet<&str> =
                        soft_grace_relays.iter().map(String::as_str).collect();
                    let avoid_lb_surviving_members: Vec<String> = if to_is_avoid_lb {
                        let live_avoid_members = fetch_controller_proxy_group(
                            http_client,
                            ctrl_host,
                            controller_port,
                            secret,
                            to_relay,
                        )
                        .await
                        .filter(group_members_semantically_consistent)
                        .map(|info| {
                            info.all
                                .into_iter()
                                .filter(|n| !is_control_proxy_entry(n))
                                .collect::<Vec<_>>()
                        })
                        .filter(|m| !m.is_empty());
                        live_avoid_members.unwrap_or_else(|| {
                            active_lb_pool_members
                                .iter()
                                .filter(|m| m.as_str() != from_target.as_str())
                                .cloned()
                                .collect()
                        })
                    } else {
                        Vec::new()
                    };
                    if to_is_avoid_lb {
                        guard_state.last_observed_actual_relay =
                            avoid_lb_surviving_members.first().cloned();
                        guard_state.last_observed_active_carriers =
                            avoid_lb_surviving_members.iter().cloned().collect();
                    } else {
                        guard_state.last_observed_actual_relay = Some(to_relay.clone());
                        guard_state.last_observed_active_carriers =
                            [to_relay.clone()].into_iter().collect();
                    }
                    guard_state.direct_recovery_domestic_cursor = 0;
                    guard_state.direct_recovery_e2e_cursor = 0;
                    guard_state.ownership_seq = st.next_preaccel_guard_ownership_seq();
                    guard_state.ownership_session_id = version.core_session_id;
                    let mut departed_hints: Vec<&str> = Vec::new();
                    if from_degraded_direct || switch_owed_direct {
                        departed_hints.push("DIRECT");
                    } else {
                        for cand in [
                            (!is_control_proxy_entry(&from_target)).then_some(from_target.as_str()),
                            snapshot
                                .effective_relay_name
                                .as_deref()
                                .filter(|name| !is_control_proxy_entry(name)),
                            prev_observed_actual_relay
                                .as_deref()
                                .filter(|name| !is_control_proxy_entry(name)),
                        ]
                        .into_iter()
                        .flatten()
                        {
                            if !soft_grace_set.contains(cand)
                                && is_relay_confirmed_faulty_for_cleanup(
                                    cand,
                                    &snapshot.samples,
                                    &confirmed_failed_domestic_relays,
                                    &unknown_domestic_relays,
                                )
                                && !departed_hints.contains(&cand)
                            {
                                departed_hints.push(cand);
                            }
                        }
                    }
                    if !hard_drain_relays.is_empty() {
                        let pre_affected: HashSet<String> =
                            hard_drain_relays.iter().cloned().collect();
                        st.reset_relay_path_storms_with_departed_list(
                            &pre_affected,
                            &departed_hints,
                        );
                    }
                    if to_is_avoid_lb {
                        st.chain_runtime.sync_non_relay_selection(false);
                    } else {
                        st.chain_runtime.update_relay_selection(
                            Some(to_relay.clone()),
                            false,
                            true,
                            &[],
                            Duration::from_secs(180),
                        );
                    }
                    let mut confirmed_soft_names: HashSet<String> = HashSet::new();
                    for g in &confirmed_graces {
                        if soft_grace_set.contains(g.departed_relay_name.as_str()) {
                            if !st.confirm_preaccel_smooth_return_grace(g.grace_id, Some(to_relay)) {
                                if g.is_soft_degraded_failover {
                                    st.record_preaccel_soft_failover_grace(
                                        confirmed_version.core_session_id,
                                        g.departed_relay_name.clone(),
                                        to_relay.clone(),
                                    );
                                } else {
                                    st.record_preaccel_smooth_return_grace(
                                        confirmed_version.core_session_id,
                                        g.departed_relay_name.clone(),
                                        to_relay.clone(),
                                    );
                                }
                            }
                            confirmed_soft_names.insert(g.departed_relay_name.clone());
                        } else {
                            st.remove_preaccel_smooth_return_grace(g.grace_id);
                        }
                    }
                    for soft_name in &soft_grace_relays {
                        if !confirmed_soft_names.contains(soft_name) {
                            st.record_preaccel_soft_failover_grace(
                                confirmed_version.core_session_id,
                                soft_name.clone(),
                                to_relay.clone(),
                            );
                        }
                    }
                    // Only retire stale confirmed grace on the active landing carrier `to_relay`
                    // up front; departed hard relays retire ONLY after the version-fenced drain
                    // positively settles!
                    if st.is_routing_version(confirmed_version) {
                        let landing_carriers: &[String] =
                            if to_is_avoid_lb && !avoid_lb_surviving_members.is_empty() {
                                &avoid_lb_surviving_members
                            } else {
                                std::slice::from_ref(to_relay)
                            };
                        st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                            confirmed_version.core_session_id,
                            landing_carriers,
                            switch_observed_at,
                        );
                    }
                    let mut hard_drain_outcome = DrainGuardOutcome::default();
                    let switch_global_scope: HashSet<String> = departed_hints
                        .iter()
                        .filter(|n| **n != "DIRECT")
                        .map(|s| (*s).to_string())
                        .collect();
                    if !hard_drain_relays.is_empty() {
                        let drain_label = if from_degraded_direct {
                            format!("国内提速已从临时降级 DIRECT 恢复并切至「{to_relay}」")
                        } else {
                            format!("运行时看门狗熔断切备至「{to_relay}」")
                        };
                        let switch_hard_cutoffs: HashMap<String, Option<Instant>> = hard_drain_relays
                            .iter()
                            .filter(|n| n.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN)
                            .map(|n| (n.clone(), Some(switch_observed_at)))
                            .collect();
                        hard_drain_outcome = drain_guard_zombie_connections_for_faulty_relays(
                            st,
                            &hard_drain_relays,
                            keep_relay.as_deref(),
                            &healthy_affinity_relays,
                            &drain_label,
                            from_faulty_relay || from_degraded_direct || switch_owed_direct,
                            !affinity_protection_known,
                            &departed_hints,
                            Some((confirmed_version, &switch_hard_cutoffs)),
                            if affinity_protection_known {
                                Some(&mut guard_state.drained_degraded_relays)
                            } else {
                                None
                            },
                            Some(&switch_global_scope),
                        )
                        .await;
                        if !affinity_protection_known {
                            for r in &hard_drain_relays {
                                if r != PREACCEL_DEGRADED_DIRECT_TOKEN {
                                    guard_state.drained_degraded_relays.remove(r);
                                }
                            }
                        }
                        if hard_drain_outcome.closed_concrete > 0 && from_faulty_relay {
                            guard_state.last_hold_drain_at = Some(Instant::now());
                        }
                        if st.is_routing_version(confirmed_version)
                            && !hard_drain_outcome.settled_concrete_relays.is_empty()
                        {
                            st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                                confirmed_version.core_session_id,
                                &hard_drain_outcome.settled_concrete_relays,
                                switch_observed_at,
                            );
                        }
                        let settled_set: HashSet<&str> = hard_drain_outcome
                            .settled_concrete_relays
                            .iter()
                            .map(String::as_str)
                            .collect();
                        if hard_drain_outcome.had_concrete_error
                            || !st.is_routing_version(confirmed_version)
                        {
                            let unsettled_entries: Vec<
                                super::chain_runtime::PendingHardDrainEntry,
                            > = hard_drain_relays
                                .iter()
                                .filter(|n| {
                                    n.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN
                                        && !settled_set.contains(n.as_str())
                                })
                                .map(|n| super::chain_runtime::PendingHardDrainEntry {
                                    relay_name: n.clone(),
                                    was_active_before: pre_active_carriers.contains(n.as_str()),
                                    observed_at: switch_observed_at,
                                    dial_fingerprint: relay_lookup
                                        .get(n.as_str())
                                        .map(|r| commands::preaccel_relay_endpoint_fingerprint(r)),
                                })
                                .collect();
                            if !unsettled_entries.is_empty() {
                                st.chain_runtime.enqueue_deferred_hard_drain_debt(
                                    confirmed_version.core_session_id,
                                    unsettled_entries,
                                    0,
                                );
                            }
                        }
                        if switch_owed_direct {
                            if hard_drain_outcome.settled_degraded_direct
                                && st.is_routing_version(confirmed_version)
                            {
                                guard_state.pending_degraded_direct_teardown = false;
                                if let Some(settled_seq) = switch_shared_owed_direct_seq {
                                    st.chain_runtime
                                        .clear_owed_degraded_direct_teardown_if_at_most(
                                            confirmed_version.core_session_id,
                                            settled_seq,
                                        );
                                }
                            } else {
                                guard_state.pending_degraded_direct_teardown = true;
                                st.chain_runtime
                                    .mark_owed_degraded_direct_teardown_with_seq(
                                        confirmed_version.core_session_id,
                                        st.next_preaccel_guard_ownership_seq(),
                                    );
                            }
                        }
                    }
                    let active_carriers: HashSet<&str> = if to_is_avoid_lb {
                        avoid_lb_surviving_members
                            .iter()
                            .map(String::as_str)
                            .collect()
                    } else {
                        HashSet::from([to_relay.as_str()])
                    };
                    let committed_inhibits = commit_pending_selector_inhibitions(
                        st,
                        &confirmed_inhibits,
                        to_relay,
                        &active_carriers,
                        confirm_observed_at,
                    );
                    let inhibit_suffix =
                        format_committed_inhibit_clauses(&committed_inhibits, "；");
                    let from_soft_grace_only =
                        from_faulty_relay && soft_grace_set.contains(from_target.as_str());
                    // Enter 10m (or 15m on repeat within 60m) runtime fault quarantine via the
                    // shared idempotent settlement helper (exact same semantics as delayed
                    // `reconcile_selector`) so `RestoreAutoFallback` cannot rebound onto a
                    // half-dead cloud right after 120s without both dwell time and E2E recovery.
                    if from_faulty_relay && !from_soft_grace_only {
                        guard_state.commit_pending_fault_quarantines(
                            &confirmed_quarantines,
                            to_relay,
                            &active_carriers,
                            confirm_observed_at,
                        );
                    }
                    if from_soft_grace_only {
                        st.log_app_event(
                            "info",
                            "国内提速",
                            &format!(
                                "运行时看门狗温和切备：{from_target} -> {to_relay}（实测 {to_relay_delay_ms} ms，原因：{reason}；旧中转延迟正常且未塌陷，仅新连接切往健康备线，保留在途长流 5 分钟平滑排空；已启用 {} 秒防乒乓冷却{inhibit_suffix}）",
                                PREACCEL_GUARD_SWITCH_COOLDOWN.as_secs()
                            ),
                        );
                    } else if to_is_avoid_lb {
                        st.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "运行时看门狗多云避让切备：{from_target} -> {to_relay}（原因：{reason}；已隔离故障云 10–15 分钟并保持其余 {} 路健康云常态均衡分流，零伤健康云长连接{inhibit_suffix}）",
                                avoid_lb_surviving_members.len()
                            ),
                        );
                    } else {
                        st.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "运行时看门狗熔断切备：{from_target} -> {to_relay}（实测 {to_relay_delay_ms} ms，原因：{reason}；已启用 {} 秒防乒乓冷却及 10–15 分钟故障隔离{inhibit_suffix}）",
                                PREACCEL_GUARD_SWITCH_COOLDOWN.as_secs()
                            ),
                        );
                    }
                    st.record_preaccel_auto_switch_at();
                    for faulty_name in &faulty_relays {
                        if let Some(relay) = relay_lookup.get(faulty_name.as_str()) {
                            st.reset_preaccel_high_priority_healthy_streak(&relay.id);
                        }
                    }
                    if from_faulty_relay && enabled_relays.len() >= 2 && !to_is_avoid_lb {
                        st.request_active_relay_throughput_audit(Some(to_relay.clone()), true);
                    }
                    commands::emit_runtime_snapshot(app_h, st);
                    commands::emit_relays_updated(app_h);
                    commands::refresh_tray(app_h, st);
                    // Only emit `MitigatedFaultyRelay` (which clears global overseas silent-drop
                    // & storm evidence) when EITHER the departed active carrier itself had a
                    // confirmed hard fault OR concrete zombie connections were actually closed
                    // cleanly (`closed_concrete > 0 && !had_concrete_error`). A 0-connection empty
                    // sweep of an unrelated backup relay during a soft failover MUST return
                    // `SmoothRestored` so live overseas fault evidence is never wiped!
                    let actually_closed_hard_concrete = hard_drain_outcome.closed_global_concrete > 0
                        && !hard_drain_outcome.had_concrete_error;
                    let from_confirmed_hard_fault = from_faulty_relay
                        && !from_soft_grace_only
                        && (confirmed_failed_domestic_relays.contains(from_target.as_str())
                            || snapshot.samples.iter().any(|s| {
                                s.proxy_name == *from_target
                                    && (s.e2e_blackhole
                                        || s.throughput_collapsed
                                        || s.live_delay_ms
                                            .is_some_and(|ms| ms >= PREACCEL_GUARD_HIGH_LATENCY_MS)
                                        || (s.live_delay_ms.is_none()
                                            && !unknown_domestic_relays.contains(&s.proxy_name)))
                            }));
                    if from_confirmed_hard_fault || actually_closed_hard_concrete {
                        PreAccelGuardTickOutcome::MitigatedFaultyRelay
                    } else {
                        PreAccelGuardTickOutcome::SmoothRestored
                    }
                }
                Err(err) => {
                    *guard_state = prev_state;
                    st.log_app_event(
                        "warning",
                        "国内提速",
                        &format!(
                            "运行时看门狗尝试切备（{from_target} -> {to_relay}）失败：{err}"
                        ),
                    );
                    let from_confirmed_hard_fault = from_faulty_relay
                        && (confirmed_failed_domestic_relays.contains(from_target.as_str())
                            || snapshot.samples.iter().any(|s| {
                                s.proxy_name == *from_target
                                    && (s.e2e_blackhole
                                        || s.throughput_collapsed
                                        || s.live_delay_ms
                                            .is_some_and(|ms| ms >= PREACCEL_GUARD_HIGH_LATENCY_MS)
                                        || (s.live_delay_ms.is_none()
                                            && !unknown_domestic_relays.contains(&s.proxy_name)))
                            }));
                    if from_confirmed_hard_fault {
                        PreAccelGuardTickOutcome::FaultyRelayObserved
                    } else {
                        if let Some(ticket) = due_wave_ticket
                            && matches!(
                                wave_review_out.as_ref().map(|r| &r.observation),
                                Some(super::relay_wave_book::WaveReviewObservation::RelayFault { .. })
                            )
                        {
                            *wave_review_out = Some(super::relay_wave_book::WaveReviewReceipt {
                                ticket_seq: ticket.ticket_seq,
                                at: Instant::now(),
                                observation: super::relay_wave_book::WaveReviewObservation::Busy {
                                    probe_started: *wave_probe_started_out,
                                },
                            });
                        }
                        PreAccelGuardTickOutcome::Noop
                    }
                }
            }
        }
        PreAccelGuardDecision::DegradeToDirect {
            from_target,
            reason,
        } => {
            match select_guard_target_confirmed(
                st,
                controller,
                "DIRECT",
                guard_state.ownership_seq,
            )
            .await
            {
                Ok(()) => {
                    // Separate candidate selection from scope-settled cache writes: when the
                    // affinity protection domain is unknown, NEVER pre-populate
                    // `guard_state.drained_degraded_relays` with concrete relays because this tick
                    // will only sweep global-scope chains (preserving affinity safety while
                    // keeping broken affinity relays eligible once affinity queries recover).
                    let mut scratch_drained = if affinity_protection_known {
                        HashSet::new()
                    } else {
                        guard_state.drained_degraded_relays.clone()
                    };
                    let drained_target = if affinity_protection_known {
                        &mut guard_state.drained_degraded_relays
                    } else {
                        &mut scratch_drained
                    };
                    let (raw_faulty_relays, keep_relay) =
                        detect_zombie_relays_to_drain_after_tick_with_context(
                            prev_observed_actual_relay.as_deref(),
                            drained_target,
                            &snapshot,
                            &decision,
                            &lb_members,
                            &healthy_affinity_relays,
                            false,
                        );
                    // Exclude relays whose only evidence was `Unknown` (never attributing storm
                    // resets or per-relay drains to an unconfirmed probe error).
                    let faulty_relays = filter_unconfirmed_unknown_hold_targets(
                        raw_faulty_relays,
                        &snapshot.samples,
                        &confirmed_failed_domestic_relays,
                        &unknown_domestic_relays,
                        drained_target,
                    );
                    let mut departed_hints: Vec<&str> = Vec::new();
                    for cand in [
                        snapshot
                            .effective_relay_name
                            .as_deref()
                            .filter(|name| !is_control_proxy_entry(name)),
                        prev_observed_actual_relay
                            .as_deref()
                            .filter(|name| !is_control_proxy_entry(name)),
                        (!is_control_proxy_entry(&from_target)).then_some(from_target.as_str()),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        if is_relay_confirmed_faulty_for_cleanup(
                            cand,
                            &snapshot.samples,
                            &confirmed_failed_domestic_relays,
                            &unknown_domestic_relays,
                        ) && !departed_hints.contains(&cand)
                        {
                            departed_hints.push(cand);
                        }
                    }
                    // Entire physical relay pool is degrading to DIRECT: include all concrete
                    // faulty relay names so post-switch drain storm resets remain confirmed even
                    // after `live_observed_egress` transitions to `DIRECT`.
                    for faulty in &faulty_relays {
                        let name = faulty.as_str();
                        if !is_control_proxy_entry(name)
                            && name != PREACCEL_DEGRADED_DIRECT_TOKEN
                            && !departed_hints.contains(&name)
                        {
                            departed_hints.push(name);
                        }
                    }
                    if !faulty_relays.is_empty() {
                        let pre_affected: HashSet<String> = faulty_relays.iter().cloned().collect();
                        st.reset_relay_path_storms_with_departed_list(
                            &pre_affected,
                            &departed_hints,
                        );
                    }
                    guard_state.last_observed_actual_relay = None;
                    guard_state.last_observed_active_carriers.clear();
                    guard_state.direct_recovery_domestic_cursor = 0;
                    guard_state.direct_recovery_e2e_cursor = 0;
                    guard_state.ownership_seq = st.next_preaccel_guard_ownership_seq();
                    guard_state.ownership_session_id = version.core_session_id;
                    guard_state.pending_degraded_direct_teardown = false;
                    st.chain_runtime
                        .clear_owed_degraded_direct_teardown(version.core_session_id);
                    st.clear_active_relay_throughput_audit();
                    st.chain_runtime.update_relay_selection(
                        None,
                        true,
                        false,
                        &[],
                        Duration::from_secs(180),
                    );
                    if !faulty_relays.is_empty() {
                        let _ = drain_guard_zombie_connections_for_faulty_relays(
                            st,
                            &faulty_relays,
                            keep_relay.as_deref(),
                            &healthy_affinity_relays,
                            "国内提速全池中转不可达已降级 DIRECT",
                            true,
                            !affinity_protection_known,
                            &departed_hints,
                            None,
                            if affinity_protection_known {
                                Some(&mut guard_state.drained_degraded_relays)
                            } else {
                                None
                            },
                            None,
                        )
                        .await;
                    }
                    if !affinity_protection_known {
                        guard_state
                            .drained_degraded_relays
                            .remove(PREACCEL_DEGRADED_DIRECT_TOKEN);
                        for r in &faulty_relays {
                            if r != PREACCEL_DEGRADED_DIRECT_TOKEN {
                                guard_state.drained_degraded_relays.remove(r);
                            }
                        }
                    }
                    st.bump_preaccel_health_publish_epoch();
                    st.record_preaccel_auto_switch_at();
                    st.clear_preaccel_smooth_return_grace();
                    for relay in &enabled_relays {
                        st.reset_preaccel_high_priority_healthy_streak(&relay.id);
                    }
                    st.log_app_event(
                        "warning",
                        "国内提速",
                        &format!(
                            "国内提速全池中转不可达，已安全临时降级为 DIRECT 保通（原入口：{from_target}，原因：{reason}；待中转恢复后自动切回「{PREACCEL_FALLBACK_GROUP}」）"
                        ),
                    );
                    commands::emit_runtime_snapshot(app_h, st);
                    commands::emit_relays_updated(app_h);
                    commands::refresh_tray(app_h, st);
                    PreAccelGuardTickOutcome::MitigatedFaultyRelay
                }
                Err(err) => {
                    *guard_state = prev_state;
                    st.log_app_event(
                        "warning",
                        "国内提速",
                        &format!("国内提速全池不可达时尝试临时降级 DIRECT 失败：{err}"),
                    );
                    // All domestic relays were confirmed unreachable — still suppress blaming exit nodes.
                    PreAccelGuardTickOutcome::FaultyRelayObserved
                }
            }
        }
        PreAccelGuardDecision::RestoreAutoFallback {
            from_target,
            recovered_relay,
            recovered_delay_ms,
            reason,
        } => {
            let prior_direct = if from_target.trim().eq_ignore_ascii_case("DIRECT") {
                if prev_state.degraded_to_direct_by_guard {
                    super::chain_runtime::RestorePriorDirectKind::GuardOuterDirect
                } else {
                    super::chain_runtime::RestorePriorDirectKind::ManualOuterDirect
                }
            } else {
                super::chain_runtime::RestorePriorDirectKind::None
            };
            let restore_owed_direct = prev_state.pending_degraded_direct_teardown
                || st
                    .chain_runtime
                    .has_owed_degraded_direct_teardown(version.core_session_id)
                || matches!(
                    prior_direct,
                    super::chain_runtime::RestorePriorDirectKind::GuardOuterDirect
                );
            match select_guard_target_confirmed_for_restore(
                st,
                controller,
                PREACCEL_FALLBACK_GROUP,
                prior_direct,
                restore_owed_direct,
                guard_state.ownership_seq,
            )
            .await
            {
                Ok(confirmed_version) => {
                    let post_restore_observed_at = Instant::now();
                    let post_restore_inner =
                        read_post_restore_inner_state(controller, Duration::from_millis(600)).await;
                    // Strictly verify the POST-CONFIRMATION routing version after the async inner
                    // readback before settling — never settle on a stale pre-write `version`!
                    if !st.is_routing_version(confirmed_version) {
                        guard_state.last_switch_at = prev_state.last_switch_at;
                        guard_state.last_switch_was_restore = prev_state.last_switch_was_restore;
                        if restore_owed_direct {
                            guard_state.pending_degraded_direct_teardown = true;
                            st.chain_runtime
                                .mark_owed_degraded_direct_teardown_with_seq(
                                    confirmed_version.core_session_id,
                                    st.next_preaccel_guard_ownership_seq(),
                                );
                        }
                        return PreAccelGuardTickOutcome::Noop;
                    }
                    let is_confirmed_direct =
                        matches!(&post_restore_inner, PostRestoreInnerState::ConfirmedDirect);
                    let is_unreadable =
                        matches!(&post_restore_inner, PostRestoreInnerState::Unreadable);
                    let restore_origin_seq = guard_state.ownership_seq;
                    let outcome = settle_restore_fallback_inner_state(
                        st,
                        confirmed_version,
                        guard_state,
                        post_restore_inner,
                        prior_direct,
                        restore_owed_direct,
                        prev_state.last_switch_at,
                        prev_state.last_switch_was_restore,
                        &healthy_affinity_relays,
                        post_restore_observed_at,
                        0,
                        restore_origin_seq,
                    )
                    .await;
                    if is_confirmed_direct {
                        st.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "已将国内提速外层交还「{PREACCEL_FALLBACK_GROUP}」，但实测内层仍停留在 DIRECT，暂不清理在用 DIRECT 隧道且不提交恢复冷却待下轮自动脱困"
                            ),
                        );
                    } else if is_unreadable {
                        st.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "已将国内提速外层交还「{PREACCEL_FALLBACK_GROUP}」，但内层载体回读暂不可用，已挂起对账待核验且未提交恢复标记"
                            ),
                        );
                    } else {
                        st.log_app_event(
                            "info",
                            "国内提速",
                            &format!(
                                "国内提速中转已恢复健康（{recovered_relay} 实测 {recovered_delay_ms} ms），已从「{from_target}」平滑切回「{PREACCEL_FALLBACK_GROUP}」（{reason}）"
                            ),
                        );
                    }
                    commands::emit_runtime_snapshot(app_h, st);
                    commands::emit_relays_updated(app_h);
                    commands::refresh_tray(app_h, st);
                    outcome
                }
                Err(err) => {
                    *guard_state = prev_state;
                    st.log_app_event(
                        "warning",
                        "国内提速",
                        &format!(
                            "国内提速恢复后尝试切回「{PREACCEL_FALLBACK_GROUP}」失败：{err}"
                        ),
                    );
                    PreAccelGuardTickOutcome::Noop
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::models::PreAccelRelay;
    use catcloud_core::preaccel::generator::is_relay_throughput_degraded;

    fn sample(name: &str, live_delay_ms: Option<u64>, throughput_degraded: bool) -> RelayLiveSample {
        RelayLiveSample {
            proxy_name: name.into(),
            live_delay_ms,
            throughput_degraded,
            throughput_collapsed: throughput_degraded,
            low_down_debouncing: false,
            e2e_blackhole: false,
        }
    }

    fn soft_degraded_sample(name: &str, live_delay_ms: u64) -> RelayLiveSample {
        RelayLiveSample {
            proxy_name: name.into(),
            live_delay_ms: Some(live_delay_ms),
            throughput_degraded: true,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        }
    }

    #[test]
    fn guard_cadence_respects_flags_45s_interval_storm_override_and_high_throughput() {
        let t0 = Instant::now();

        // Disabled or auto_failover=false -> never runs.
        assert!(!should_run_preaccel_guard_check(
            false, true, true, false, false, None, t0
        ));
        assert!(!should_run_preaccel_guard_check(
            true, false, true, false, false, None, t0
        ));

        // Routine first check runs immediately; subsequent check < 45s is suppressed; >= 45s runs.
        assert!(should_run_preaccel_guard_check(
            true, true, false, false, false, None, t0
        ));
        assert!(!should_run_preaccel_guard_check(
            true,
            true,
            false,
            false,
            false,
            Some(t0),
            t0 + Duration::from_secs(44)
        ));
        assert!(should_run_preaccel_guard_check(
            true,
            true,
            false,
            false,
            false,
            Some(t0),
            t0 + Duration::from_secs(45)
        ));

        // Storm triggers promptly after 10s min interval even inside the 45s routine window.
        assert!(!should_run_preaccel_guard_check(
            true,
            true,
            true,
            true,
            false,
            Some(t0),
            t0 + Duration::from_secs(5)
        ));
        assert!(should_run_preaccel_guard_check(
            true,
            true,
            true,
            true,
            false,
            Some(t0),
            t0 + Duration::from_secs(10)
        ));

        // High throughput without storm skips routine probe UNLESS degraded to DIRECT waiting for recovery.
        assert!(!should_run_preaccel_guard_check(
            true,
            true,
            false,
            true,
            false,
            Some(t0),
            t0 + Duration::from_secs(60)
        ));
        assert!(should_run_preaccel_guard_check(
            true,
            true,
            false,
            true,
            true,
            Some(t0),
            t0 + Duration::from_secs(45)
        ));
    }

    #[test]
    fn guard_trips_on_two_round_high_latency_126ms_vs_19ms_and_never_false_trips_cf_direct_throttle()
    {
        // End-to-end healthy (31M/57M) with CF direct download 0.7M -> throughput_degraded == false.
        let mut cf_limited_but_e2e_healthy = PreAccelRelay {
            id: "r-hz".to_string(),
            name: "Ali-HZ-AnyTLS".to_string(),
            last_probe_ms: Some(19.1),
            last_up_mbps: Some(31.0),
            last_down_mbps: Some(57.0),
            last_direct_down_mbps: Some(0.7),
            ..Default::default()
        };
        assert!(!is_relay_throughput_degraded(&cf_limited_but_e2e_healthy));

        let t0 = Instant::now();
        let mut state = PreAccelGuardState::default();

        // Healthy active relay (19ms, not degraded) -> Hold, never falsely tripped.
        let healthy_snap = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample(
                    "Ali-HZ-AnyTLS",
                    Some(19),
                    is_relay_throughput_degraded(&cf_limited_but_e2e_healthy),
                ),
                sample("Ali-HZ-HY2", Some(20), false),
            ],
        };
        assert_eq!(state.evaluate(&healthy_snap, t0), PreAccelGuardDecision::Hold);

        // True end-to-end collapse (< 3M) -> throughput_degraded == true -> immediately switches
        // even though 204 RTT still shows green 19ms.
        cf_limited_but_e2e_healthy.last_down_mbps = Some(1.5);
        assert!(is_relay_throughput_degraded(&cf_limited_but_e2e_healthy));
        let e2e_collapsed_snap = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample(
                    "Ali-HZ-AnyTLS",
                    Some(19),
                    is_relay_throughput_degraded(&cf_limited_but_e2e_healthy),
                ),
                sample("Ali-HZ-HY2", Some(20), false),
            ],
        };
        let mut e2e_state = PreAccelGuardState::default();
        assert!(matches!(
            e2e_state.evaluate(&e2e_collapsed_snap, t0),
            PreAccelGuardDecision::SwitchToBackup {
                ref to_relay,
                to_relay_delay_ms: 20,
                ..
            } if to_relay == "Ali-HZ-HY2"
        ));

        // 126.8ms (~127ms) high latency vs 19ms healthy backup:
        // Round 1 -> Hold (single spike protection); Round 2 -> SwitchToBackup to 19ms backup.
        let high_lat_snap = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(127), false),
                sample("Ali-HZ-AnyTLS-Bad", Some(18), true), // throughput degraded -> must skip!
                sample("Ali-HZ-HY2", Some(19), false),
                sample("Ali-SH-HY2", Some(26), false),
            ],
        };
        assert_eq!(
            state.evaluate(&high_lat_snap, t0 + Duration::from_secs(45)),
            PreAccelGuardDecision::Hold
        );
        assert_eq!(state.consecutive_high_latency_rounds, 1);

        let dec2 = state.evaluate(&high_lat_snap, t0 + Duration::from_secs(90));
        assert!(matches!(
            dec2,
            PreAccelGuardDecision::SwitchToBackup {
                ref from_target,
                ref to_relay,
                to_relay_delay_ms: 19,
                ..
            } if from_target == "Ali-SH-AnyTLS" && to_relay == "Ali-HZ-HY2"
        ));
    }

    #[test]
    fn guard_degrades_to_direct_on_total_outage_and_restores_after_120s_cooldown() {
        let t0 = Instant::now();
        let mut state = PreAccelGuardState::default();

        // 1. All relays unreachable -> immediately degrade to DIRECT.
        let all_dead = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", None, false),
                sample("Ali-HZ-HY2", None, false),
            ],
        };
        assert!(matches!(
            state.evaluate(&all_dead, t0),
            PreAccelGuardDecision::DegradeToDirect { ref from_target, .. }
                if from_target == PREACCEL_FALLBACK_GROUP
        ));
        assert!(state.degraded_to_direct_by_guard);

        // 2. Relays recover at +60s (< 120s cooldown) -> Hold to prevent flapping.
        let recovered_snap = PreAccelGuardSnapshot {
            select_target: "DIRECT".to_string(),
            effective_relay_name: None,
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", Some(22), false),
                sample("Ali-HZ-HY2", Some(19), false),
            ],
        };
        assert_eq!(
            state.evaluate(&recovered_snap, t0 + Duration::from_secs(60)),
            PreAccelGuardDecision::Hold
        );

        // 3. After >= 120s cooldown, restores `PREACCEL_FALLBACK_GROUP`.
        let restore = state.evaluate(&recovered_snap, t0 + Duration::from_secs(125));
        assert!(matches!(
            restore,
            PreAccelGuardDecision::RestoreAutoFallback {
                ref from_target,
                ref recovered_relay,
                recovered_delay_ms: 19,
                ..
            } if from_target == "DIRECT" && recovered_relay == "Ali-HZ-HY2"
        ));
        assert!(!state.degraded_to_direct_by_guard);

        // 4. Manual DIRECT (not initiated by guard) is NEVER overridden.
        let mut manual_state = PreAccelGuardState::default();
        assert_eq!(
            manual_state.evaluate(&recovered_snap, t0 + Duration::from_secs(200)),
            PreAccelGuardDecision::Hold
        );
    }

    #[test]
    fn guard_enforces_120s_cooldown_anti_ping_pong_and_smooth_recovery_from_backup_pin() {
        let t0 = Instant::now();
        let mut state = PreAccelGuardState::default();

        // Active relay times out -> immediate failover to Ali-HZ-HY2 at t0.
        let dead_active = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", None, false),
                sample("Ali-HZ-HY2", Some(19), false),
            ],
        };
        assert!(matches!(
            state.evaluate(&dead_active, t0),
            PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Ali-HZ-HY2"
        ));
        assert_eq!(state.pinned_backup_by_guard.as_deref(), Some("Ali-HZ-HY2"));

        // At +45s and +90s (inside 120s cooldown): even if primary looks healthy again, MUST Hold!
        let primary_recovered = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-HY2".to_string(),
            effective_relay_name: Some("Ali-HZ-HY2".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", Some(20), false),
                sample("Ali-HZ-HY2", Some(19), false),
            ],
        };
        assert_eq!(
            state.evaluate(&primary_recovered, t0 + Duration::from_secs(45)),
            PreAccelGuardDecision::Hold
        );
        assert_eq!(
            state.evaluate(&primary_recovered, t0 + Duration::from_secs(90)),
            PreAccelGuardDecision::Hold
        );

        // Even if backup glitches to timeout at +100s inside 120s cooldown, anti-ping-pong holds!
        let backup_glitch = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-HY2".to_string(),
            effective_relay_name: Some("Ali-HZ-HY2".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", Some(20), false),
                sample("Ali-HZ-HY2", None, false),
            ],
        };
        assert_eq!(
            state.evaluate(&backup_glitch, t0 + Duration::from_secs(100)),
            PreAccelGuardDecision::Hold
        );

        // After >= 120s cooldown: requires 2 consecutive healthy rounds on fallback head to restore.
        assert_eq!(
            state.evaluate(&primary_recovered, t0 + Duration::from_secs(125)),
            PreAccelGuardDecision::Hold
        );
        assert_eq!(state.consecutive_recovery_rounds, 1);

        let restore = state.evaluate(&primary_recovered, t0 + Duration::from_secs(170));
        assert!(matches!(
            restore,
            PreAccelGuardDecision::RestoreAutoFallback {
                ref from_target,
                ref recovered_relay,
                recovered_delay_ms: 20,
                ..
            } if from_target == "Ali-HZ-HY2" && recovered_relay == "Ali-HZ-AnyTLS"
        ));
        assert_eq!(state.pinned_backup_by_guard, None);
    }

    #[test]
    fn worst_lb_member_resolution_detects_single_bad_member_in_multi_cloud_pool() {
        let members = vec!["Ali-HZ-AnyTLS".to_string(), "Ali-SH-AnyTLS".to_string()];

        let one_high_lat = vec![
            sample("Ali-HZ-AnyTLS", Some(19), false),
            sample("Ali-SH-AnyTLS", Some(127), false),
        ];
        assert_eq!(
            pick_worst_lb_member_name(&members, &one_high_lat).as_deref(),
            Some("Ali-SH-AnyTLS")
        );

        let one_dead = vec![
            sample("Ali-HZ-AnyTLS", None, false),
            sample("Ali-SH-AnyTLS", Some(127), false),
        ];
        assert_eq!(
            pick_worst_lb_member_name(&members, &one_dead).as_deref(),
            Some("Ali-HZ-AnyTLS")
        );
    }

    #[test]
    fn guard_zombie_drain_triggers_on_mihomo_internal_fallback_when_old_relay_is_dead_or_degraded() {
        let mut drained = HashSet::new();

        // Scenario: `PREACCEL_SELECT_GROUP` stays on `PREACCEL_FALLBACK_GROUP`, while Mihomo's
        // internal fallback silently switched `now` from `Ali-HZ-AnyTLS` (now 1030ms degraded)
        // to healthy `Ali-SH-AnyTLS` (22ms). Guard decision is `Hold`, yet zombies on HZ MUST drain!
        let snap_after_internal_fallback = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", Some(1030), false),
                sample("Ali-SH-AnyTLS", Some(22), false),
            ],
        };
        let (targets, keep) = detect_zombie_relays_to_drain_after_tick(
            Some("Ali-HZ-AnyTLS"),
            &mut drained,
            &snap_after_internal_fallback,
            &PreAccelGuardDecision::Hold,
            &[],
        );
        assert_eq!(targets, vec!["Ali-HZ-AnyTLS".to_string()]);
        assert_eq!(keep.as_deref(), Some("Ali-SH-AnyTLS"));
        assert!(drained.contains("Ali-HZ-AnyTLS"));

        // Subsequent tick while still on SH and HZ remains dead -> zero redundant drain calls.
        let (targets_repeat, _) = detect_zombie_relays_to_drain_after_tick(
            Some("Ali-SH-AnyTLS"),
            &mut drained,
            &snap_after_internal_fallback,
            &PreAccelGuardDecision::Hold,
            &[],
        );
        assert!(targets_repeat.is_empty());

        // Once HZ recovers healthy (< 120ms), it leaves `drained` so a future outage triggers again.
        let snap_hz_recovered = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", Some(19), false),
                sample("Ali-SH-AnyTLS", Some(22), false),
            ],
        };
        let (targets_rec, _) = detect_zombie_relays_to_drain_after_tick(
            Some("Ali-SH-AnyTLS"),
            &mut drained,
            &snap_hz_recovered,
            &PreAccelGuardDecision::Hold,
            &[],
        );
        assert!(
            targets_rec.is_empty(),
            "healthy fallback return SH -> HZ must NOT sever healthy SH connections"
        );
        assert!(!drained.contains("Ali-HZ-AnyTLS"));

        // Next outage where HZ times out (`None`) and Mihomo falls back to SH -> drains HZ again!
        let snap_hz_dead = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", None, false),
                sample("Ali-SH-AnyTLS", Some(21), false),
            ],
        };
        let (targets_dead, keep_dead) = detect_zombie_relays_to_drain_after_tick(
            Some("Ali-HZ-AnyTLS"),
            &mut drained,
            &snap_hz_dead,
            &PreAccelGuardDecision::Hold,
            &[],
        );
        assert_eq!(targets_dead, vec!["Ali-HZ-AnyTLS".to_string()]);
        assert_eq!(keep_dead.as_deref(), Some("Ali-SH-AnyTLS"));
    }

    #[test]
    fn guard_zombie_drain_never_severs_healthy_connections_on_smooth_recovery_or_direct_restore() {
        let mut drained = HashSet::new();

        // 1. Smooth `RestoreAutoFallback` from healthy pinned backup `Ali-SH-AnyTLS` -> zero teardown.
        let snap_restore = PreAccelGuardSnapshot {
            select_target: "Ali-SH-AnyTLS".to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", Some(19), false),
                sample("Ali-SH-AnyTLS", Some(22), false),
            ],
        };
        let restore_dec = PreAccelGuardDecision::RestoreAutoFallback {
            from_target: "Ali-SH-AnyTLS".to_string(),
            recovered_relay: "Ali-HZ-AnyTLS".to_string(),
            recovered_delay_ms: 19,
            reason: "recovered".to_string(),
        };
        let (targets_restore, _) = detect_zombie_relays_to_drain_after_tick(
            Some("Ali-SH-AnyTLS"),
            &mut drained,
            &snap_restore,
            &restore_dec,
            &[],
        );
        assert!(targets_restore.is_empty());

        // 2. Recovering from `DIRECT` to a clean backup via `SwitchToBackup` MUST emit the scoped
        //    `PREACCEL_DEGRADED_DIRECT_TOKEN` (never bare `"DIRECT"`) so trapped overseas tunnels
        //    under `PREACCEL_SELECT_GROUP`/`PREACCEL_FALLBACK_GROUP` drain while ordinary domestic
        //    `DIRECT` rules remain 100% untouched.
        let snap_from_direct = PreAccelGuardSnapshot {
            select_target: "DIRECT".to_string(),
            effective_relay_name: None,
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", None, false),
                sample("Ali-SH-AnyTLS", Some(21), false),
            ],
        };
        let from_direct_dec = PreAccelGuardDecision::SwitchToBackup {
            from_target: "DIRECT".to_string(),
            to_relay: "Ali-SH-AnyTLS".to_string(),
            to_relay_delay_ms: 21,
            reason: "recovered backup".to_string(),
            inhibit_global_return: false,
        };
        let (targets_direct, keep_direct) = detect_zombie_relays_to_drain_after_tick(
            None,
            &mut drained,
            &snap_from_direct,
            &from_direct_dec,
            &[],
        );
        assert_eq!(targets_direct, vec![PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()]);
        assert_eq!(keep_direct.as_deref(), Some("Ali-SH-AnyTLS"));

        let mk_conn = |id: &str, chains: &[&str]| ActiveConnection {
            id: id.to_string(),
            conn_type: "Inner".to_string(),
            chains: chains.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        };
        let conns = vec![
            mk_conn("c-trapped-select", &["DIRECT", PREACCEL_SELECT_GROUP]),
            mk_conn(
                "c-trapped-fallback",
                &["DIRECT", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
            ),
            mk_conn("c-plain-direct", &["DIRECT"]),
            mk_conn("c-domestic-rule", &["DIRECT", "Match"]),
            mk_conn(
                "c-already-recovered",
                &["Ali-SH-AnyTLS", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
            ),
        ];
        let empty_aff = HashSet::new();
        assert_eq!(
            select_guard_zombie_connection_ids(&conns, &targets_direct, keep_direct.as_deref(), &empty_aff),
            vec!["c-trapped-select", "c-trapped-fallback"]
        );
        // Bare `"DIRECT"` passed directly must still select ZERO connections.
        assert!(
            select_guard_zombie_connection_ids(
                &conns,
                &["DIRECT".to_string()],
                keep_direct.as_deref(),
                &empty_aff,
            )
            .is_empty()
        );
    }

    #[test]
    fn guard_restore_from_direct_and_hold_fallback_self_heal_drain_only_preaccel_degraded_direct_tunnels()
    {
        let mut drained = HashSet::new();
        let empty_aff = HashSet::new();
        let mk_conn = |id: &str, chains: &[&str]| ActiveConnection {
            id: id.to_string(),
            conn_type: "Inner".to_string(),
            chains: chains.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        };
        let conns = vec![
            mk_conn("c-h2-direct-pool", &["DIRECT", PREACCEL_SELECT_GROUP]),
            mk_conn(
                "c-h2-fallback-direct",
                &["DIRECT", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
            ),
            mk_conn("c-qq-direct", &["DIRECT"]),
            mk_conn("c-cn-site", &["DIRECT", "国内直连"]),
            mk_conn(
                "c-new-sh",
                &["TX-SH-AnyTLS", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
            ),
        ];

        // Case 1: 03:56 DegradeToDirect -> 03:58 RestoreAutoFallback { from_target: "DIRECT" }.
        let snap_restore_from_direct = PreAccelGuardSnapshot {
            select_target: "DIRECT".to_string(),
            effective_relay_name: None,
            fallback_group_now: Some("TX-SH-AnyTLS".to_string()),
            samples: vec![sample("TX-SH-AnyTLS", Some(18), false)],
        };
        let restore_from_direct_dec = PreAccelGuardDecision::RestoreAutoFallback {
            from_target: "DIRECT".to_string(),
            recovered_relay: "TX-SH-AnyTLS".to_string(),
            recovered_delay_ms: 18,
            reason: "recovered from DIRECT".to_string(),
        };
        let (targets_r, keep_r) = detect_zombie_relays_to_drain_after_tick(
            None,
            &mut drained,
            &snap_restore_from_direct,
            &restore_from_direct_dec,
            &[],
        );
        assert_eq!(targets_r, vec![PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()]);
        assert_eq!(keep_r.as_deref(), Some("TX-SH-AnyTLS"));
        assert_eq!(
            select_guard_zombie_connection_ids(&conns, &targets_r, keep_r.as_deref(), &empty_aff),
            vec!["c-h2-direct-pool", "c-h2-fallback-direct"]
        );

        // Case 2: Mihomo-internal fallback degrades to DIRECT (`effective_relay_name == None`),
        // which re-arms degraded-DIRECT cleanup, then self-heals to `TX-SH-AnyTLS` under `Hold`.
        let snap_fb_degraded = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: None,
            fallback_group_now: None,
            samples: vec![sample("TX-SH-AnyTLS", None, false)],
        };
        let (targets_deg, _) = detect_zombie_relays_to_drain_after_tick(
            Some("TX-SH-AnyTLS"),
            &mut drained,
            &snap_fb_degraded,
            &PreAccelGuardDecision::Hold,
            &[],
        );
        // Drains the newly dead concrete relay `TX-SH-AnyTLS`, while NEVER draining `DIRECT` itself
        // while degraded on `DIRECT`, and re-arms `PREACCEL_DEGRADED_DIRECT_TOKEN` for recovery.
        assert_eq!(targets_deg, vec!["TX-SH-AnyTLS".to_string()]);
        assert!(!targets_deg.iter().any(|t| t == PREACCEL_DEGRADED_DIRECT_TOKEN));
        assert!(!drained.contains(PREACCEL_DEGRADED_DIRECT_TOKEN));

        let snap_fb_healed = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("TX-SH-AnyTLS".to_string()),
            fallback_group_now: Some("TX-SH-AnyTLS".to_string()),
            samples: vec![sample("TX-SH-AnyTLS", Some(19), false)],
        };
        let (targets_heal, keep_heal) = detect_zombie_relays_to_drain_after_tick(
            None,
            &mut drained,
            &snap_fb_healed,
            &PreAccelGuardDecision::Hold,
            &[],
        );
        assert_eq!(targets_heal, vec![PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()]);
        assert_eq!(keep_heal.as_deref(), Some("TX-SH-AnyTLS"));

        // Must bypass the 120s Hold anti-ping-pong cooldown so degraded DIRECT tunnels never linger.
        let t0 = Instant::now();
        let kept_in_cooldown = apply_hold_anti_pingpong_filter_and_reconcile_drained(
            targets_heal.clone(),
            &snap_fb_healed.samples,
            &mut drained,
            Some(t0),
            t0 + Duration::from_secs(30),
        );
        assert_eq!(kept_in_cooldown, vec![PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()]);

        // Subsequent Hold tick while steady on `TX-SH-AnyTLS` must NOT re-emit the token.
        let (targets_steady, _) = detect_zombie_relays_to_drain_after_tick(
            Some("TX-SH-AnyTLS"),
            &mut drained,
            &snap_fb_healed,
            &PreAccelGuardDecision::Hold,
            &[],
        );
        assert!(targets_steady.is_empty());
    }

    #[test]
    fn guard_zombie_drain_collects_all_dead_relays_on_total_outage_degrade_to_direct() {
        let mut drained = HashSet::new();
        let snap_all_dead = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", None, false),
                sample("Ali-SH-AnyTLS", None, false),
            ],
        };
        let degrade_dec = PreAccelGuardDecision::DegradeToDirect {
            from_target: PREACCEL_FALLBACK_GROUP.to_string(),
            reason: "all dead".to_string(),
        };
        let (targets, keep) = detect_zombie_relays_to_drain_after_tick(
            Some("Ali-HZ-AnyTLS"),
            &mut drained,
            &snap_all_dead,
            &degrade_dec,
            &[],
        );
        assert_eq!(
            targets,
            vec!["Ali-HZ-AnyTLS".to_string(), "Ali-SH-AnyTLS".to_string()]
        );
        assert_eq!(keep, None);
        assert!(!targets.iter().any(|t| is_control_proxy_entry(t)));
    }

    #[test]
    fn guard_control_filter_and_zombie_drain_protect_healthy_affinity_group_connections() {
        let aff_group_cmcc = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}CMCC-443");
        let aff_group_hz = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Ali-HZ-AnyTLS");

        // 1. Control proxy filter recognizes per-host affinity groups alongside global preaccel groups.
        assert!(is_control_proxy_entry(&aff_group_cmcc));
        assert!(is_control_proxy_entry(PREACCEL_SELECT_GROUP));
        assert!(is_control_proxy_entry(PREACCEL_FALLBACK_GROUP));
        assert!(is_control_proxy_entry(PREACCEL_LB_GROUP));
        assert!(!is_control_proxy_entry("CMCC-443"));

        // 2. During Hold safety-net sweep on `PREACCEL_FALLBACK_GROUP`, faulty/degraded relays
        //    (even when also serving healthy affinity groups) are passed to connection-level
        //    adjudication so stale global connections drain while healthy affinity chains stay safe.
        let samples = vec![
            sample("Ali-SH-AnyTLS", Some(22), false),
            sample("Ali-HZ-AnyTLS", Some(24), true),
            sample("CMCC-443", Some(24), true),
            sample("Dead-Affinity", None, false),
        ];
        let affinity_names: HashSet<String> = [
            "CMCC-443".to_string(),
            "Ali-HZ-AnyTLS".to_string(),
            "Dead-Affinity".to_string(),
        ]
        .into_iter()
        .collect();
        let healthy_aff = collect_healthy_affinity_relay_names(&samples, &affinity_names);
        assert!(healthy_aff.contains("CMCC-443"));
        assert!(healthy_aff.contains("Ali-HZ-AnyTLS"));
        assert!(!healthy_aff.contains("Dead-Affinity"));

        let mut drained = HashSet::new();
        let hold_snap = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples,
        };
        let (hold_targets, hold_keep) = detect_zombie_relays_to_drain_after_tick_with_affinity(
            Some("Ali-SH-AnyTLS"),
            &mut drained,
            &hold_snap,
            &PreAccelGuardDecision::Hold,
            &[],
            &healthy_aff,
        );
        assert_eq!(
            hold_targets,
            vec![
                "Ali-HZ-AnyTLS".to_string(),
                "CMCC-443".to_string(),
                "Dead-Affinity".to_string(),
            ]
        );
        assert_eq!(hold_keep.as_deref(), Some("Ali-SH-AnyTLS"));

        // 3. Connection-chain adjudication drains global zombies on `Ali-HZ-AnyTLS` and truly dead
        //    affinity connections on `Dead-Affinity`, while strictly protecting live connections
        //    traversing `PREACCEL_AFFINITY_GROUP_PREFIX` over healthy relays (`CMCC-443`, `Ali-HZ-AnyTLS`).
        let mk_conn = |id: &str, chains: &[&str]| ActiveConnection {
            id: id.to_string(),
            conn_type: "TUN".to_string(),
            chains: chains.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        };
        let conns = vec![
            mk_conn(
                "c-global-hz",
                &[
                    "Ali-HZ-AnyTLS",
                    PREACCEL_FALLBACK_GROUP,
                    PREACCEL_SELECT_GROUP,
                    "TW-03",
                    "AI",
                ],
            ),
            mk_conn(
                "c-aff-cmcc-healthy",
                &["CMCC-443", &aff_group_cmcc, "TAG-TW-01", "AI"],
            ),
            mk_conn(
                "c-aff-hz-healthy",
                &["Ali-HZ-AnyTLS", &aff_group_hz, "TAG-TW-02", "AI"],
            ),
            mk_conn(
                "c-aff-dead",
                &["Dead-Affinity", &aff_group_cmcc, "TAG-TW-03", "AI"],
            ),
            mk_conn(
                "c-global-sh-keep",
                &[
                    "Ali-SH-AnyTLS",
                    PREACCEL_FALLBACK_GROUP,
                    PREACCEL_SELECT_GROUP,
                    "TW-03",
                    "AI",
                ],
            ),
        ];
        let selected = select_guard_zombie_connection_ids(
            &conns,
            &hold_targets,
            hold_keep.as_deref(),
            &healthy_aff,
        );
        assert_eq!(selected, vec!["c-global-hz", "c-aff-dead"]);
    }

    #[test]
    fn hold_safety_net_drains_degraded_global_while_protecting_affinity_and_sweeps_dead_affinity_in_pinned_mode()
    {
        let aff_group_hz = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Ali-HZ-AnyTLS");
        let aff_group_cmcc = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}CMCC-443");
        let aff_group_dead = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Dead-Affinity");
        let mk_conn = |id: &str, chains: &[&str]| ActiveConnection {
            id: id.to_string(),
            conn_type: "TUN".to_string(),
            chains: chains.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        };

        // Part 1: Hold safety net on `PREACCEL_FALLBACK_GROUP` drains global zombies stuck on
        // throughput-degraded `Ali-HZ-AnyTLS` while keeping healthy affinity chains on the SAME relay.
        let fallback_samples = vec![
            sample("Ali-SH-AnyTLS", Some(21), false),
            sample("Ali-HZ-AnyTLS", Some(25), true),
            sample("Dead-Affinity", None, false),
        ];
        let affinity_names: HashSet<String> = [
            "Ali-HZ-AnyTLS".to_string(),
            "CMCC-443".to_string(),
            "Dead-Affinity".to_string(),
        ]
        .into_iter()
        .collect();
        let healthy_aff_fb =
            collect_healthy_affinity_relay_names(&fallback_samples, &affinity_names);
        assert!(healthy_aff_fb.contains("Ali-HZ-AnyTLS"));
        assert!(!healthy_aff_fb.contains("Dead-Affinity"));

        let mut drained_fb = HashSet::new();
        let snap_fb = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: fallback_samples,
        };
        let (targets_fb, keep_fb) = detect_zombie_relays_to_drain_after_tick_with_affinity(
            Some("Ali-SH-AnyTLS"),
            &mut drained_fb,
            &snap_fb,
            &PreAccelGuardDecision::Hold,
            &[],
            &healthy_aff_fb,
        );
        assert_eq!(
            targets_fb,
            vec!["Ali-HZ-AnyTLS".to_string(), "Dead-Affinity".to_string()]
        );
        assert_eq!(keep_fb.as_deref(), Some("Ali-SH-AnyTLS"));

        let conns_fb = vec![
            mk_conn(
                "c-global-hz-zombie",
                &[
                    "Ali-HZ-AnyTLS",
                    PREACCEL_FALLBACK_GROUP,
                    PREACCEL_SELECT_GROUP,
                    "TW-02",
                    "AI",
                ],
            ),
            mk_conn(
                "c-aff-hz-healthy",
                &["Ali-HZ-AnyTLS", &aff_group_hz, "TAG-TW-02", "AI"],
            ),
            mk_conn(
                "c-aff-dead-zombie",
                &["Dead-Affinity", &aff_group_dead, "TAG-TW-09", "AI"],
            ),
            mk_conn(
                "c-global-sh-active",
                &[
                    "Ali-SH-AnyTLS",
                    PREACCEL_FALLBACK_GROUP,
                    PREACCEL_SELECT_GROUP,
                    "TW-03",
                    "AI",
                ],
            ),
        ];
        assert_eq!(
            select_guard_zombie_connection_ids(
                &conns_fb,
                &targets_fb,
                keep_fb.as_deref(),
                &healthy_aff_fb,
            ),
            vec!["c-global-hz-zombie", "c-aff-dead-zombie"]
        );
        // Deduplicated on subsequent Hold tick while state is unchanged.
        let (targets_fb_repeat, _) = detect_zombie_relays_to_drain_after_tick_with_affinity(
            Some("Ali-SH-AnyTLS"),
            &mut drained_fb,
            &snap_fb,
            &PreAccelGuardDecision::Hold,
            &[],
            &healthy_aff_fb,
        );
        assert!(targets_fb_repeat.is_empty());

        // Part 2: Fixed primary mode (`select_target != PREACCEL_FALLBACK_GROUP`) sweeps dead
        // (`live_delay_ms == None`) affinity relays outside `protected_affinity_relays`, while
        // leaving healthy affinity relays and merely slow non-dead relays untouched.
        let pinned_samples = vec![
            sample("Ali-SH-AnyTLS", Some(22), false),
            sample("CMCC-443", Some(24), true),
            sample("Slow-Backup", Some(180), false),
            sample("Dead-Affinity", None, false),
        ];
        let healthy_aff_pinned =
            collect_healthy_affinity_relay_names(&pinned_samples, &affinity_names);
        assert!(healthy_aff_pinned.contains("CMCC-443"));
        assert!(!healthy_aff_pinned.contains("Dead-Affinity"));

        let mut drained_pinned = HashSet::new();
        let snap_pinned = PreAccelGuardSnapshot {
            select_target: "Ali-SH-AnyTLS".to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: pinned_samples,
        };
        let (targets_pinned, keep_pinned) = detect_zombie_relays_to_drain_after_tick_with_affinity(
            Some("Ali-SH-AnyTLS"),
            &mut drained_pinned,
            &snap_pinned,
            &PreAccelGuardDecision::Hold,
            &[],
            &healthy_aff_pinned,
        );
        assert_eq!(targets_pinned, vec!["Dead-Affinity".to_string()]);
        assert_eq!(keep_pinned.as_deref(), Some("Ali-SH-AnyTLS"));

        let conns_pinned = vec![
            mk_conn(
                "c-aff-dead-pinned",
                &["Dead-Affinity", &aff_group_dead, "TAG-TW-09", "AI"],
            ),
            mk_conn(
                "c-aff-cmcc-healthy",
                &["CMCC-443", &aff_group_cmcc, "TAG-TW-01", "AI"],
            ),
            mk_conn(
                "c-global-sh-active",
                &["Ali-SH-AnyTLS", PREACCEL_SELECT_GROUP, "TW-03", "AI"],
            ),
        ];
        assert_eq!(
            select_guard_zombie_connection_ids(
                &conns_pinned,
                &targets_pinned,
                keep_pinned.as_deref(),
                &healthy_aff_pinned,
            ),
            vec!["c-aff-dead-pinned"]
        );

        // Once `Dead-Affinity` recovers cleanly, `drained_pinned` clears so a future death drains again.
        let snap_pinned_recovered = PreAccelGuardSnapshot {
            select_target: "Ali-SH-AnyTLS".to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(22), false),
                sample("Dead-Affinity", Some(23), false),
            ],
        };
        let (targets_rec, _) = detect_zombie_relays_to_drain_after_tick_with_affinity(
            Some("Ali-SH-AnyTLS"),
            &mut drained_pinned,
            &snap_pinned_recovered,
            &PreAccelGuardDecision::Hold,
            &[],
            &healthy_aff_pinned,
        );
        assert!(targets_rec.is_empty());
        assert!(!drained_pinned.contains("Dead-Affinity"));

        let (targets_redead, _) = detect_zombie_relays_to_drain_after_tick_with_affinity(
            Some("Ali-SH-AnyTLS"),
            &mut drained_pinned,
            &snap_pinned,
            &PreAccelGuardDecision::Hold,
            &[],
            &healthy_aff_pinned,
        );
        assert_eq!(targets_redead, vec!["Dead-Affinity".to_string()]);
    }

    #[test]
    fn guard_pins_outer_selector_on_mihomo_internal_fallback_switch_and_prevents_rebound_or_early_unpin()
    {
        let t0 = Instant::now();
        let mut state = PreAccelGuardState::default();

        // Tick 0: Healthy on primary SH relay under `PREACCEL_FALLBACK_GROUP`.
        let snap_healthy_sh = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(32), false),
                sample("Ali-HZ-AnyTLS", Some(45), false),
            ],
        };
        assert_eq!(
            state.evaluate_with_lb_flag(&snap_healthy_sh, false, t0),
            PreAccelGuardDecision::Hold
        );
        state.last_observed_actual_relay = Some("Ali-SH-AnyTLS".to_string());

        // Tick 1 (exact 20:04:02 scenario): Mihomo internal `fallback` just switched to healthy
        // `Ali-HZ-AnyTLS` (47ms) while `Ali-SH-AnyTLS` timed out (`None`). Guard MUST immediately
        // promote HZ to an explicit outer-selector pin (`SwitchToBackup`) with 120s cooldown!
        let snap_internal_failover = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", None, false),
                sample("Ali-HZ-AnyTLS", Some(47), false),
            ],
        };
        let dec1 = state.evaluate_with_lb_flag(
            &snap_internal_failover,
            false,
            t0 + Duration::from_secs(45),
        );
        assert!(matches!(
            dec1,
            PreAccelGuardDecision::SwitchToBackup {
                ref from_target,
                ref to_relay,
                to_relay_delay_ms: 47,
                ..
            } if from_target == "Ali-SH-AnyTLS" && to_relay == "Ali-HZ-AnyTLS"
        ));
        assert_eq!(
            state.pinned_backup_by_guard.as_deref(),
            Some("Ali-HZ-AnyTLS")
        );

        // Zombie drain on this `SwitchToBackup` drains faulty SH while protecting HZ!
        let mut drained = HashSet::new();
        let (targets, keep) = detect_zombie_relays_to_drain_after_tick(
            Some("Ali-SH-AnyTLS"),
            &mut drained,
            &snap_internal_failover,
            &dec1,
            &[],
        );
        assert_eq!(targets, vec!["Ali-SH-AnyTLS".to_string()]);
        assert_eq!(keep.as_deref(), Some("Ali-HZ-AnyTLS"));

        // Tick 2 (+90s, inside 120s cooldown): even if SH briefly flashes green, stay pinned on HZ.
        let snap_sh_flash_green = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-AnyTLS".to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(38), false),
                sample("Ali-HZ-AnyTLS", Some(46), false),
            ],
        };
        assert_eq!(
            state.evaluate_with_lb_flag(&snap_sh_flash_green, false, t0 + Duration::from_secs(90)),
            PreAccelGuardDecision::Hold
        );

        // Tick 3 & 4 (after 120s cooldown, but SH is STILL dead and Mihomo fallback is still HZ):
        // MUST NOT prematurely unpin back to `PREACCEL_FALLBACK_GROUP`!
        let snap_sh_still_dead = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-AnyTLS".to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", None, false),
                sample("Ali-HZ-AnyTLS", Some(45), false),
            ],
        };
        assert_eq!(
            state.evaluate_with_lb_flag(&snap_sh_still_dead, false, t0 + Duration::from_secs(180)),
            PreAccelGuardDecision::Hold
        );
        assert_eq!(
            state.evaluate_with_lb_flag(&snap_sh_still_dead, false, t0 + Duration::from_secs(225)),
            PreAccelGuardDecision::Hold
        );
        assert_eq!(state.consecutive_recovery_rounds, 0);

        // Tick 5 & 6: Once SH truly recovers (< 60ms) for 2 consecutive rounds, smoothly restore.
        assert_eq!(
            state.evaluate_with_lb_flag(&snap_sh_flash_green, false, t0 + Duration::from_secs(270)),
            PreAccelGuardDecision::Hold
        );
        assert_eq!(state.consecutive_recovery_rounds, 1);
        let restore =
            state.evaluate_with_lb_flag(&snap_sh_flash_green, false, t0 + Duration::from_secs(315));
        assert!(matches!(
            restore,
            PreAccelGuardDecision::RestoreAutoFallback {
                ref from_target,
                ref recovered_relay,
                recovered_delay_ms: 38,
                ..
            } if from_target == "Ali-HZ-AnyTLS" && recovered_relay == "Ali-SH-AnyTLS"
        ));
    }

    #[test]
    fn guard_internal_fallback_pin_handles_flash_green_demotion_first_observation_and_ignores_recovery_or_lb()
    {
        let t0 = Instant::now();

        // 1. Demotion (idx 0 SH -> idx 1 HZ) where single-shot 204 on SH briefly flashed green (35ms):
        //    Guard still pins outer selector to HZ to stop ping-pong rebound, while zombie drainer
        //    preserves potentially healthy existing flows on SH since SH was not proven faulty.
        let mut st_demote = PreAccelGuardState {
            last_observed_actual_relay: Some("Ali-SH-AnyTLS".to_string()),
            ..Default::default()
        };
        let snap_demote_flash_green = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(35), false),
                sample("Ali-HZ-AnyTLS", Some(44), false),
            ],
        };
        let dec_demote = st_demote.evaluate_with_lb_flag(&snap_demote_flash_green, false, t0);
        assert!(matches!(
            dec_demote,
            PreAccelGuardDecision::SwitchToBackup {
                ref from_target,
                ref to_relay,
                ..
            } if from_target == "Ali-SH-AnyTLS" && to_relay == "Ali-HZ-AnyTLS"
        ));
        let mut drained = HashSet::new();
        let (targets, keep) = detect_zombie_relays_to_drain_after_tick(
            Some("Ali-SH-AnyTLS"),
            &mut drained,
            &snap_demote_flash_green,
            &dec_demote,
            &[],
        );
        assert!(
            targets.is_empty(),
            "flash-green primary must NOT be blindly force-drained"
        );
        assert_eq!(keep.as_deref(), Some("Ali-HZ-AnyTLS"));

        // 2. Normal healthy recovery return (idx 1 HZ -> idx 0 SH, both healthy) -> Hold!
        let mut st_recover = PreAccelGuardState {
            last_observed_actual_relay: Some("Ali-HZ-AnyTLS".to_string()),
            ..Default::default()
        };
        let snap_healthy_return = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(33), false),
                sample("Ali-HZ-AnyTLS", Some(44), false),
            ],
        };
        assert_eq!(
            st_recover.evaluate_with_lb_flag(&snap_healthy_return, false, t0),
            PreAccelGuardDecision::Hold
        );

        // 3. Multi-cloud LB mode (`fallback_is_lb == true`):
        //    - Two healthy LB members swap worst-delay position (idx 0 -> idx 1): MUST Hold, never
        //      falsely pin to a single relay!
        //    - When an LB member actually dies (`None`), `pick_worst_lb_member_name` selects the
        //      dead member and Subcase 3a switches to the healthy backup; once both LB members
        //      recover (< 60ms) even if an unrelated non-LB relay in `select_info.all` is faulty,
        //      Subcase 3d MUST still restore multi-cloud LB!
        let mut st_lb = PreAccelGuardState {
            last_observed_actual_relay: Some("Ali-SH-AnyTLS".to_string()),
            ..Default::default()
        };
        let snap_lb_healthy_swap = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(35), false),
                sample("Ali-HZ-AnyTLS", Some(42), false),
            ],
        };
        assert_eq!(
            st_lb.evaluate_with_fallback_context(&snap_lb_healthy_swap, &[], true, t0),
            PreAccelGuardDecision::Hold,
            "healthy LB worst-member jitter must never trigger single-relay pin"
        );
        let snap_lb_one_dead = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", None, false),
                sample("Ali-SH-HY2", None, false),
                sample("Ali-HZ-AnyTLS", Some(25), false),
            ],
        };
        assert!(matches!(
            st_lb.evaluate_with_fallback_context(&snap_lb_one_dead, &[], true, t0),
            PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Ali-HZ-AnyTLS"
        ));
        // After cooldown, both LB members (SH=19ms, HZ=25ms -> worst LB member = HZ == pinned)
        // are healthy while unrelated `Ali-SH-HY2` between them in `select_info.all` is still dead:
        // LB mode MUST still smoothly restore after 2 healthy rounds!
        let snap_lb_recovered = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-AnyTLS".to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(19), false),
                sample("Ali-SH-HY2", None, false),
                sample("Ali-HZ-AnyTLS", Some(25), false),
            ],
        };
        assert_eq!(
            st_lb.evaluate_with_fallback_context(
                &snap_lb_recovered,
                &[],
                true,
                t0 + Duration::from_secs(130)
            ),
            PreAccelGuardDecision::Hold
        );
        assert!(matches!(
            st_lb.evaluate_with_fallback_context(
                &snap_lb_recovered,
                &[],
                true,
                t0 + Duration::from_secs(175)
            ),
            PreAccelGuardDecision::RestoreAutoFallback { .. }
        ));

        // 4. First observation (`last_observed == None`) while primary SH is already faulty and
        //    Mihomo fallback sits on healthy HZ -> pins HZ immediately; if SH is healthy -> Hold.
        let snap_first_faulty = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", None, false),
                sample("Ali-HZ-AnyTLS", Some(42), false),
            ],
        };
        let mut st_first_faulty = PreAccelGuardState::default();
        assert!(matches!(
            st_first_faulty.evaluate_with_fallback_context(&snap_first_faulty, &[], false, t0),
            PreAccelGuardDecision::SwitchToBackup {
                ref from_target,
                ref to_relay,
                ..
            } if from_target == "Ali-SH-AnyTLS" && to_relay == "Ali-HZ-AnyTLS"
        ));
        let mut st_first_healthy = PreAccelGuardState::default();
        assert_eq!(
            st_first_healthy.evaluate_with_fallback_context(
                &snap_demote_flash_green,
                &[],
                false,
                t0
            ),
            PreAccelGuardDecision::Hold
        );
    }

    #[test]
    fn guard_prevents_steady_state_repin_respects_fallback_order_and_handles_three_relay_failover_and_split_cadence()
    {
        let t0 = Instant::now();

        // 1. Steady-state (`last_observed == Some(active_name)`) MUST NEVER collapse into the
        //    first-observation branch and falsely re-pin even when a higher-priority relay is dead.
        let mut st_steady = PreAccelGuardState {
            last_observed_actual_relay: Some("Ali-HZ-AnyTLS".to_string()),
            ..Default::default()
        };
        let snap_steady_hz = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", None, false),
                sample("Ali-HZ-AnyTLS", Some(44), false),
            ],
        };
        assert_eq!(
            st_steady.evaluate_with_fallback_context(&snap_steady_hz, &[], false, t0),
            PreAccelGuardDecision::Hold,
            "steady-state already on backup must NEVER falsely re-pin"
        );

        // 2. Real `fallback_order` overrides `select_info.all`: when DB demoted SH behind HZ so
        //    `fallback_order = [HZ, SH]`, running on HZ (idx 0) MUST NOT pin even if SH is
        //    throughput-degraded, and manual reorder from faulty SH -> HZ (idx 0) MUST NOT pin.
        let fallback_hz_first = vec!["Ali-HZ-AnyTLS".to_string(), "Ali-SH-AnyTLS".to_string()];
        let snap_db_demoted = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(25), true),
                sample("Ali-HZ-AnyTLS", Some(20), false),
            ],
        };
        let mut st_first_db = PreAccelGuardState::default();
        assert_eq!(
            st_first_db.evaluate_with_fallback_context(
                &snap_db_demoted,
                &fallback_hz_first,
                false,
                t0
            ),
            PreAccelGuardDecision::Hold
        );
        let mut st_reordered = PreAccelGuardState {
            last_observed_actual_relay: Some("Ali-SH-AnyTLS".to_string()),
            ..Default::default()
        };
        assert_eq!(
            st_reordered.evaluate_with_fallback_context(
                &snap_db_demoted,
                &fallback_hz_first,
                false,
                t0
            ),
            PreAccelGuardDecision::Hold,
            "manual reorder/switch putting healthy HZ at fallback index 0 must not lock single relay"
        );

        // 3. 3-relay pool: after pinning HZ due to SH outage, if HZ itself dies 20s later inside
        //    the 120s cooldown, MUST immediately fail over to uninvolved 3rd healthy relay `GZ`
        //    rather than suffering a 100s blackout!
        let mut st_three = PreAccelGuardState {
            last_observed_actual_relay: Some("Ali-SH-AnyTLS".to_string()),
            ..Default::default()
        };
        let snap_3_sh_dead = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", None, false),
                sample("Ali-HZ-AnyTLS", Some(40), false),
                sample("Ali-GZ-AnyTLS", Some(32), false),
            ],
        };
        assert!(matches!(
            st_three.evaluate_with_fallback_context(&snap_3_sh_dead, &[], false, t0),
            PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Ali-HZ-AnyTLS"
        ));
        let snap_3_hz_dies_20s = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-AnyTLS".to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-GZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(28), false), // recently departed -> avoid bouncing back!
                sample("Ali-HZ-AnyTLS", None, false),
                sample("Ali-GZ-AnyTLS", Some(32), false), // uninvolved 3rd relay -> immediate failover!
            ],
        };
        assert!(matches!(
            st_three.evaluate_with_fallback_context(
                &snap_3_hz_dies_20s,
                &[],
                false,
                t0 + Duration::from_secs(20)
            ),
            PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Ali-GZ-AnyTLS"
        ));

        // 4. Relapse right after `RestoreAutoFallback` (within 120s) MUST re-pin immediately!
        let mut st_relapse = PreAccelGuardState {
            last_switch_at: Some(t0),
            last_switch_was_restore: true,
            last_observed_actual_relay: Some("Ali-SH-AnyTLS".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            st_relapse.evaluate_with_fallback_context(
                &snap_steady_hz,
                &[],
                false,
                t0 + Duration::from_secs(15)
            ),
            PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Ali-HZ-AnyTLS"
        ));

        // 5. Case 1 (`DIRECT` recovery): when `fb_now` (HZ) is healthy but higher-priority SH is
        //    still faulty, pin HZ directly instead of unguarded `RestoreAutoFallback`.
        let mut st_direct = PreAccelGuardState {
            degraded_to_direct_by_guard: true,
            last_switch_at: Some(t0),
            ..Default::default()
        };
        let snap_direct_partial = PreAccelGuardSnapshot {
            select_target: "DIRECT".to_string(),
            effective_relay_name: None,
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", None, false),
                sample("Ali-HZ-AnyTLS", Some(45), false),
            ],
        };
        assert!(matches!(
            st_direct.evaluate_with_fallback_context(
                &snap_direct_partial,
                &[],
                false,
                t0 + Duration::from_secs(125)
            ),
            PreAccelGuardDecision::SwitchToBackup {
                ref from_target,
                ref to_relay,
                ..
            } if from_target == "DIRECT" && to_relay == "Ali-HZ-AnyTLS"
        ));

        // 6. Split routine (45s) vs storm (10s) cadence eliminates the 10s post-routine blind spot.
        assert!(
            should_run_preaccel_guard_check_split(
                true,
                true,
                true,
                false,
                false,
                Some(t0),
                None,
                t0 + Duration::from_secs(3),
            ),
            "storm arriving 3s after a routine check must NOT be blocked by routine timestamp"
        );
        assert!(
            !should_run_preaccel_guard_check_split(
                true,
                true,
                true,
                false,
                false,
                Some(t0),
                Some(t0 + Duration::from_secs(3)),
                t0 + Duration::from_secs(8),
            ),
            "second storm within 10s of a prior storm check must still be rate-limited"
        );
    }

    #[test]
    fn e2e_blackhole_breaks_false_green_204_and_hold_anti_pingpong_prevents_54s_churn() {
        let t0 = Instant::now();

        // 1. E2E A/B classification strictly requires active failure AND backup success.
        assert!(classify_relay_e2e_ab_probe(false, true));
        assert!(!classify_relay_e2e_ab_probe(false, false)); // overseas exit dead -> never blame relay
        assert!(!classify_relay_e2e_ab_probe(true, true));
        assert!(!classify_relay_e2e_ab_probe(true, false));

        // 2. E2E trigger gate: immediate on relay dial error or storm (even under high throughput);
        //    otherwise periodic idle cadence (`PREACCEL_GUARD_E2E_VERIFY_INTERVAL`).
        assert!(should_run_active_relay_e2e_check(true, false, true, Some(t0), t0 + Duration::from_secs(5)));
        assert!(should_run_active_relay_e2e_check(false, true, true, Some(t0), t0 + Duration::from_secs(5)));
        assert!(!should_run_active_relay_e2e_check(false, false, true, None, t0));
        assert!(!should_run_active_relay_e2e_check(
            false,
            false,
            false,
            Some(t0),
            t0 + PREACCEL_GUARD_E2E_VERIFY_INTERVAL - Duration::from_secs(1)
        ));
        assert!(should_run_active_relay_e2e_check(
            false,
            false,
            false,
            Some(t0),
            t0 + PREACCEL_GUARD_E2E_VERIFY_INTERVAL
        ));

        // 3. Subcase 3a-e2e: SH flashes green 44ms on single-hop 204 but is confirmed E2E blackhole ->
        //    immediately fails over to healthy HZ (48ms) and pins with 120s cooldown.
        let mut st = PreAccelGuardState::default();
        let mut sh_blackhole = sample("Ali-SH-AnyTLS", Some(44), false);
        sh_blackhole.e2e_blackhole = true;
        let hz_healthy = sample("Ali-HZ-AnyTLS", Some(48), false);
        let snap_bh = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![sh_blackhole.clone(), hz_healthy.clone()],
        };
        let dec = st.evaluate_with_fallback_context(&snap_bh, &[], false, t0);
        assert!(
            matches!(
                dec,
                PreAccelGuardDecision::SwitchToBackup {
                    ref from_target,
                    ref to_relay,
                    ref reason,
                    ..
                } if from_target == "Ali-SH-AnyTLS"
                    && to_relay == "Ali-HZ-AnyTLS"
                    && reason.contains("单跳 204 假绿")
            ),
            "expected immediate E2E blackhole switch to HZ, got {dec:?}"
        );
        assert!(is_live_sample_faulty(&sh_blackhole));

        // 3b (P0-1 regression counterexample): 125s later after cooldown expires, SH STILL flashes
        // green 44ms on single-hop 204 (and local tick sample has `e2e_blackhole = false`). Because
        // `st.e2e_blackholed_relays` persists across ticks for 10m, `RestoreAutoFallback` MUST NOT
        // bounce back onto broken SH!
        let snap_after_125s = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-AnyTLS".to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(44), false),
                sample("Ali-HZ-AnyTLS", Some(48), false),
            ],
        };
        assert_eq!(
            st.evaluate_with_fallback_context(
                &snap_after_125s,
                &[],
                false,
                t0 + Duration::from_secs(125)
            ),
            PreAccelGuardDecision::Hold
        );
        assert_eq!(
            st.evaluate_with_fallback_context(
                &snap_after_125s,
                &[],
                false,
                t0 + Duration::from_secs(170)
            ),
            PreAccelGuardDecision::Hold,
            "blackholed SH flashing green 204 must NOT trigger RestoreAutoFallback inside 10m TTL"
        );
        // After 10m TTL expires and SH stays healthy for 2 rounds, smooth restore resumes normally.
        assert_eq!(
            st.evaluate_with_fallback_context(
                &snap_after_125s,
                &[],
                false,
                t0 + PREACCEL_GUARD_E2E_BLACKHOLE_TTL + Duration::from_secs(10)
            ),
            PreAccelGuardDecision::Hold
        );
        assert!(matches!(
            st.evaluate_with_fallback_context(
                &snap_after_125s,
                &[],
                false,
                t0 + PREACCEL_GUARD_E2E_BLACKHOLE_TTL + Duration::from_secs(55)
            ),
            PreAccelGuardDecision::RestoreAutoFallback { .. }
        ));

        // 4 (P0-2 regression counterexample): Chained Hold-path detection + anti-ping-pong filter:
        //    54s after a prior Hold drain, a mildly degraded live relay is suppressed AND removed
        //    from `drained_degraded_relays`, so once cooldown expires (or it later dies completely)
        //    it is properly drained rather than permanently skipped!
        let hz_mild_dip = sample("Ali-HZ-AnyTLS", Some(135), false);
        let sh_ok = sample("Ali-SH-AnyTLS", Some(38), false);
        let snap_hold_54s = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-SH-AnyTLS".to_string()),
            samples: vec![sh_ok.clone(), hz_mild_dip.clone()],
        };
        let mut drained_set: HashSet<String> = HashSet::new();
        let (raw_54s, _) = detect_zombie_relays_to_drain_after_tick_with_context(
            Some("Ali-HZ-AnyTLS"),
            &mut drained_set,
            &snap_hold_54s,
            &PreAccelGuardDecision::Hold,
            &[],
            &HashSet::new(),
            false,
        );
        assert_eq!(raw_54s, vec!["Ali-HZ-AnyTLS".to_string()]);
        let kept_54s = apply_hold_anti_pingpong_filter_and_reconcile_drained(
            raw_54s,
            &snap_hold_54s.samples,
            &mut drained_set,
            Some(t0),
            t0 + Duration::from_secs(54),
        );
        assert!(kept_54s.is_empty(), "mild dip at 54s must not churn-drain");
        assert!(
            !drained_set.contains("Ali-HZ-AnyTLS"),
            "suppressed relay MUST be cleared from drained_degraded_relays"
        );
        // Later at 130s (cooldown elapsed) with HZ still faulty, sweep MUST now include HZ!
        let (raw_130s, _) = detect_zombie_relays_to_drain_after_tick_with_context(
            Some("Ali-SH-AnyTLS"),
            &mut drained_set,
            &snap_hold_54s,
            &PreAccelGuardDecision::Hold,
            &[],
            &HashSet::new(),
            false,
        );
        let kept_130s = apply_hold_anti_pingpong_filter_and_reconcile_drained(
            raw_130s,
            &snap_hold_54s.samples,
            &mut drained_set,
            Some(t0),
            t0 + Duration::from_secs(130),
        );
        assert_eq!(kept_130s, vec!["Ali-HZ-AnyTLS".to_string()]);

        // 5. Independent cadence isolation: a relay-dial alert check MUST NOT block a storm arriving 3s later.
        assert!(should_run_preaccel_guard_check_with_relay_dial(
            true,
            true,
            true,
            false,
            true,
            false,
            Some(t0),
            None,
            Some(t0 + Duration::from_secs(2)),
            t0 + Duration::from_secs(5),
        ));
    }

    #[test]
    fn e2e_verify_gate_edge_recovery_latch_and_faulty_pinned_backup_switch_drain_end_to_end() {
        // 1. All 4 relays marked throughput_degraded (0.0 Mbps in DB): Subcase 3c cannot migrate,
        //    so active relay MUST remain eligible for E2E blackhole verification!
        let all_degraded = vec![
            sample("Tx-SH-AnyTLS", Some(18), true),
            sample("Ali-SH-AnyTLS", Some(46), true),
            sample("Ali-HZ-AnyTLS", Some(22), true),
            sample("Ali-HZ-Main", Some(39), true),
        ];
        assert!(
            should_allow_active_relay_e2e_verify(&all_degraded, "Tx-SH-AnyTLS", false, false, true),
            "must NOT blind-skip E2E verification when all relays are throughput-degraded"
        );

        // 2. When a fast (<60ms) non-degraded backup exists, no storm/alert is firing, AND
        //    Subcase 3c switch cooldown has elapsed -> skip redundant E2E check;
        //    when inside 120s cooldown (`subcase_3c_switch_allowed = false`), still allow E2E!
        let has_healthy_backup = vec![
            sample("Tx-SH-AnyTLS", Some(18), true),
            sample("Ali-SH-AnyTLS", Some(35), false),
        ];
        assert!(
            !should_allow_active_relay_e2e_verify(
                &has_healthy_backup,
                "Tx-SH-AnyTLS",
                false,
                false,
                true
            ),
            "redundant E2E check should be skipped when 3c can immediately switch to a healthy backup"
        );
        assert!(
            should_allow_active_relay_e2e_verify(
                &has_healthy_backup,
                "Tx-SH-AnyTLS",
                false,
                false,
                false
            ),
            "during 120s switch cooldown where 3c holds, E2E verification must stay enabled"
        );
        assert!(should_allow_active_relay_e2e_verify(
            &has_healthy_backup,
            "Tx-SH-AnyTLS",
            true,
            false,
            true
        ));
        assert!(should_allow_active_relay_e2e_verify(
            &has_healthy_backup,
            "Tx-SH-AnyTLS",
            false,
            true,
            true
        ));

        // 3. Edge-trigger latch for `request_fast_relay_recovery`:
        //    fires ONCE on transition into all-reachable-degraded, stays silent on subsequent 45s
        //    ticks so exponential backoff is preserved, stays off on DIRECT, and resets upon recovery.
        assert_eq!(
            should_signal_fast_relay_recovery_edge(
                &all_degraded,
                PREACCEL_FALLBACK_GROUP,
                false,
                false
            ),
            (true, true)
        );
        assert_eq!(
            should_signal_fast_relay_recovery_edge(
                &all_degraded,
                PREACCEL_FALLBACK_GROUP,
                false,
                true
            ),
            (false, true)
        );
        assert_eq!(
            should_signal_fast_relay_recovery_edge(&all_degraded, "DIRECT", false, false),
            (false, false)
        );
        assert_eq!(
            should_signal_fast_relay_recovery_edge(
                &all_degraded,
                PREACCEL_FALLBACK_GROUP,
                true,
                true
            ),
            (false, false)
        );
        assert_eq!(
            should_signal_fast_relay_recovery_edge(
                &has_healthy_backup,
                PREACCEL_FALLBACK_GROUP,
                false,
                true
            ),
            (false, false)
        );

        // 4. End-to-end state machine check: when a guard-pinned backup turns throughput-degraded
        //    while the primary relay is healthy, `evaluate_with_fallback_context` exits via
        //    Subcase 3c `SwitchToBackup` and drains the faulty departed backup relay.
        let t0 = Instant::now();
        let mut state = PreAccelGuardState::default();
        state.pinned_backup_by_guard = Some("Ali-SH-AnyTLS".into());
        state.last_switch_at = Some(t0);
        let snap_faulty_pinned = PreAccelGuardSnapshot {
            select_target: "Ali-SH-AnyTLS".into(),
            effective_relay_name: Some("Ali-SH-AnyTLS".into()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".into()),
            samples: vec![
                sample("Ali-HZ-AnyTLS", Some(22), false),
                sample("Ali-SH-AnyTLS", Some(41), true),
            ],
        };
        let decision = state.evaluate_with_fallback_context(
            &snap_faulty_pinned,
            &["Ali-HZ-AnyTLS".into(), "Ali-SH-AnyTLS".into()],
            false,
            t0 + Duration::from_secs(130),
        );
        assert!(
            matches!(
                decision,
                PreAccelGuardDecision::SwitchToBackup {
                    ref from_target,
                    ref to_relay,
                    ..
                } if from_target == "Ali-SH-AnyTLS" && to_relay == "Ali-HZ-AnyTLS"
            ),
            "faulty pinned backup must transition via SwitchToBackup, got {decision:?}"
        );
        let mut drained = HashSet::new();
        let (targets_faulty, keep_faulty) = detect_zombie_relays_to_drain_after_tick_with_context(
            Some("Ali-SH-AnyTLS"),
            &mut drained,
            &snap_faulty_pinned,
            &decision,
            &[],
            &HashSet::new(),
            false,
        );
        assert_eq!(targets_faulty, vec!["Ali-SH-AnyTLS".to_string()]);
        assert_eq!(keep_faulty.as_deref(), Some("Ali-HZ-AnyTLS"));
    }

    #[test]
    fn backup_ranking_honors_user_priority_within_healthy_tier_and_suspect_e2e_signals_are_bounded()
    {
        // 1. Reproduce 18:20:21 4-relay incident: P1 Shanghai Self blackholed; P2 Hangzhou Self
        //    (17ms) and P3 Hangzhou Main (17ms) MUST strictly beat P4 Tencent Shanghai (16ms)
        //    instead of getting hijacked by a 1ms cross-city RTT difference!
        let mk_relay = |id: &str, name: &str, priority: i32, up: f64, down: f64| PreAccelRelay {
            id: id.into(),
            name: name.into(),
            server: format!("{id}.example.invalid"),
            port: 443,
            priority,
            enabled: true,
            last_probe_ms: Some(17.0),
            last_up_mbps: Some(up),
            last_down_mbps: Some(down),
            ..Default::default()
        };
        let p1 = mk_relay("r1", "Ali-SH-Self", 1, 30.0, 20.0);
        let p2 = mk_relay("r2", "Ali-HZ-Self", 2, 16.7, 5.6);
        let p3 = mk_relay("r3", "Ali-HZ-Main", 3, 25.0, 12.8);
        let p4 = mk_relay("r4", "Tx-SH-Backup", 4, 10.0, 10.0);
        let all_relays = vec![p1, p2, p3, p4];
        let lookup = build_compiled_relay_lookup(&all_relays);

        let mut s_p1 = sample("Ali-SH-Self", Some(45), false);
        s_p1.e2e_blackhole = true;
        let samples = vec![
            s_p1,
            sample("Ali-HZ-Self", Some(17), false),
            sample("Ali-HZ-Main", Some(17), false),
            sample("Tx-SH-Backup", Some(16), false),
        ];
        let mut backups: Vec<&RelayLiveSample> = samples
            .iter()
            .filter(|s| s.proxy_name != "Ali-SH-Self")
            .collect();
        backups.sort_by(|a, b| compare_backup_relay_samples(a, b, &lookup, &[], &samples));
        let ranked_names: Vec<&str> = backups.iter().map(|s| s.proxy_name.as_str()).collect();
        assert_eq!(
            ranked_names,
            vec!["Ali-HZ-Self", "Ali-HZ-Main", "Tx-SH-Backup"],
            "healthy <60ms relays must strictly follow user priority P2 -> P3 -> P4 despite P4 being 1ms lower RTT"
        );

        // 2. State machine SwitchToBackup (Subcase 3a) must pick P2 over P4 despite 16ms < 17ms.
        let t0 = Instant::now();
        let mut st = PreAccelGuardState::default();
        let snap_p1_dead = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.into(),
            effective_relay_name: Some("Ali-SH-Self".into()),
            fallback_group_now: Some("Ali-SH-Self".into()),
            samples: vec![
                sample("Ali-SH-Self", None, false),
                sample("Ali-HZ-Self", Some(17), false),
                sample("Ali-HZ-Main", Some(17), false),
                sample("Tx-SH-Backup", Some(16), false),
            ],
        };
        assert!(matches!(
            st.evaluate_with_fallback_context(&snap_p1_dead, &[], false, t0),
            PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Ali-HZ-Self"
        ));

        // 3. If higher-priority P2 itself spikes to sluggish/high-latency (>=60ms or >=120ms),
        //    healthy <60ms P3 MUST beat P2!
        let snap_p2_sluggish = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.into(),
            effective_relay_name: Some("Ali-SH-Self".into()),
            fallback_group_now: Some("Ali-SH-Self".into()),
            samples: vec![
                sample("Ali-SH-Self", None, false),
                sample("Ali-HZ-Self", Some(145), false),
                sample("Ali-HZ-Main", Some(18), false),
                sample("Tx-SH-Backup", Some(16), false),
            ],
        };
        let mut st2 = PreAccelGuardState::default();
        assert!(matches!(
            st2.evaluate_with_fallback_context(&snap_p2_sluggish, &[], false, t0),
            PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Ali-HZ-Main"
        ));

        // 4. Equal-priority relays break ties via `cmp_healthy_relays` (measured throughput quality).
        let eq_slow = mk_relay("eq-a", "Eq-Slow", 1, 5.0, 4.0);
        let eq_fast = mk_relay("eq-b", "Eq-Fast", 1, 30.0, 28.0);
        let eq_relays = vec![eq_slow, eq_fast];
        let eq_lookup = build_compiled_relay_lookup(&eq_relays);
        let eq_samples = vec![
            sample("Eq-Slow", Some(16), false),
            sample("Eq-Fast", Some(18), false),
        ];
        assert_eq!(
            compare_backup_relay_samples(
                &eq_samples[1],
                &eq_samples[0],
                &eq_lookup,
                &[],
                &eq_samples
            ),
            std::cmp::Ordering::Less,
            "equal-priority relays must prefer higher measured throughput over 2ms RTT delta"
        );

        // 5. Suspect-E2E signal bypasses 6-minute routine E2E cooldown while strictly enforcing
        //    its 180s throttle and respecting high-throughput suppression; health-recheck wakes
        //    immediately so a newly-degraded pinned backup switches without waiting 45s.
        assert!(should_run_preaccel_guard_check_with_signals(
            true,
            true,
            false,
            false,
            true,
            false,
            false,
            false,
            Some(t0),
            None,
            None,
            None,
            t0 + Duration::from_secs(5),
        ));
        assert!(!should_run_preaccel_guard_check_with_signals(
            true,
            true,
            false,
            false,
            true,
            false,
            false,
            false,
            Some(t0),
            None,
            None,
            Some(t0),
            t0 + Duration::from_secs(30),
        ));
        assert!(should_run_preaccel_guard_check_with_signals(
            true,
            true,
            false,
            false,
            false,
            true,
            true,
            false,
            Some(t0),
            None,
            None,
            None,
            t0 + Duration::from_secs(2),
        ));
        assert!(should_run_active_relay_e2e_check_with_suspect(
            false,
            false,
            true,
            false,
            Some(t0),
            t0 + Duration::from_secs(20),
        ));
        assert!(!should_run_active_relay_e2e_check_with_suspect(
            false,
            false,
            true,
            true,
            Some(t0),
            t0 + Duration::from_secs(20),
        ));

        // 6. Strict total order regression (Rust 1.92 driftsort panic guard): when a stale Mihomo
        //    proxy `C` is absent from `relay_lookup` while `A (p1)` and `B (p2)` are present and
        //    `fallback_order = [B, C, A]`, pairwise comparison MUST remain strictly transitive
        //    (`A < B < C`), never forming a cycle `A < B < C < A`!
        let ra = mk_relay("ra", "Relay-A", 1, 20.0, 20.0);
        let rb = mk_relay("rb", "Relay-B", 2, 20.0, 20.0);
        let partial_relays = vec![ra, rb];
        let partial_lookup = build_compiled_relay_lookup(&partial_relays);
        let stale_samples = vec![
            sample("Relay-B", Some(17), false),
            sample("Relay-C-Stale", Some(16), false),
            sample("Relay-A", Some(18), false),
        ];
        let stale_fallback = vec![
            "Relay-B".to_string(),
            "Relay-C-Stale".to_string(),
            "Relay-A".to_string(),
        ];
        let mut partial_vec: Vec<&RelayLiveSample> = stale_samples.iter().collect();
        partial_vec.sort_by(|x, y| {
            compare_backup_relay_samples(x, y, &partial_lookup, &stale_fallback, &stale_samples)
        });
        let sorted_partial: Vec<&str> = partial_vec.iter().map(|s| s.proxy_name.as_str()).collect();
        assert_eq!(sorted_partial, vec!["Relay-A", "Relay-B", "Relay-C-Stale"]);
        // Verify full antisymmetry & transitivity across all pairs.
        for x in &stale_samples {
            for y in &stale_samples {
                let xy = compare_backup_relay_samples(
                    x,
                    y,
                    &partial_lookup,
                    &stale_fallback,
                    &stale_samples,
                );
                let yx = compare_backup_relay_samples(
                    y,
                    x,
                    &partial_lookup,
                    &stale_fallback,
                    &stale_samples,
                );
                assert_eq!(xy, yx.reverse());
            }
        }

        // 7. Subcase 3c emergency 3rd-relay escape during 120s cooldown: if P1 failed into P4 at
        //    t0 and 90s audit proves P4 throughput-degraded at t0+105s, Subcase 3c MUST NOT bounce
        //    back to departed P1, yet MUST immediately escape to uninvolved healthy P2!
        let mut st_3c = PreAccelGuardState {
            pinned_backup_by_guard: Some("Tx-SH-Backup".into()),
            last_switch_at: Some(t0),
            last_departed_relay: Some("Ali-SH-Self".into()),
            last_switch_was_restore: false,
            ..Default::default()
        };
        let snap_3c_escape = PreAccelGuardSnapshot {
            select_target: "Tx-SH-Backup".into(),
            effective_relay_name: Some("Tx-SH-Backup".into()),
            fallback_group_now: Some("Ali-HZ-Self".into()),
            samples: vec![
                sample("Ali-SH-Self", Some(16), false),
                sample("Ali-HZ-Self", Some(18), false),
                sample("Tx-SH-Backup", Some(28), true),
            ],
        };
        assert!(matches!(
            st_3c.evaluate_with_fallback_context(
                &snap_3c_escape,
                &[],
                false,
                t0 + Duration::from_secs(105)
            ),
            PreAccelGuardDecision::SwitchToBackup {
                ref from_target,
                ref to_relay,
                ..
            } if from_target == "Tx-SH-Backup" && to_relay == "Ali-HZ-Self"
        ));
        // With only departed P1 available (2-relay pool), Subcase 3c still holds during 120s cooldown.
        let mut st_3c_two = PreAccelGuardState {
            pinned_backup_by_guard: Some("Tx-SH-Backup".into()),
            last_switch_at: Some(t0),
            last_departed_relay: Some("Ali-SH-Self".into()),
            last_switch_was_restore: false,
            ..Default::default()
        };
        let snap_3c_two = PreAccelGuardSnapshot {
            select_target: "Tx-SH-Backup".into(),
            effective_relay_name: Some("Tx-SH-Backup".into()),
            fallback_group_now: Some("Ali-SH-Self".into()),
            samples: vec![
                sample("Ali-SH-Self", Some(16), false),
                sample("Tx-SH-Backup", Some(28), true),
            ],
        };
        assert_eq!(
            st_3c_two.evaluate_with_fallback_context(
                &snap_3c_two,
                &[],
                false,
                t0 + Duration::from_secs(105)
            ),
            PreAccelGuardDecision::Hold
        );
        // Storm within 10s cooldown must fall through rather than swallowing `has_suspect_e2e_request`.
        assert!(should_run_preaccel_guard_check_with_signals(
            true,
            true,
            true,
            false,
            true,
            false,
            false,
            false,
            Some(t0),
            Some(t0 + Duration::from_secs(2)),
            None,
            None,
            t0 + Duration::from_secs(5),
        ));

        // 8. Storm/relay-dial 10s flood throttle must survive overdue 45s `last_check_at`:
        //    completing a storm at t0+50s stamps both `last_storm_check_at` and overdue
        //    `last_check_at`, so a repeated storm 1s later at t0+51s is blocked rather than
        //    falling through to an overdue routine check.
        let mut st_flood = PreAccelGuardState {
            last_check_at: Some(t0),
            ..Default::default()
        };
        let t_storm = t0 + Duration::from_secs(50);
        record_preaccel_guard_check_timestamps(
            &mut st_flood,
            true,
            true,
            false,
            false,
            false,
            false,
            t_storm,
        );
        assert_eq!(st_flood.last_storm_check_at, Some(t_storm));
        assert_eq!(st_flood.last_relay_dial_check_at, Some(t_storm));
        assert_eq!(st_flood.last_check_at, Some(t_storm));
        assert!(
            !should_run_preaccel_guard_check_with_signals(
                true,
                true,
                true,
                true,
                false,
                false,
                false,
                false,
                st_flood.last_check_at,
                st_flood.last_storm_check_at,
                st_flood.last_relay_dial_check_at,
                st_flood.last_suspect_e2e_check_at,
                t0 + Duration::from_secs(51),
            ),
            "repeated storm/relay-dial 1s after overdue storm tick MUST remain rate-limited"
        );
        assert!(should_run_preaccel_guard_check_with_signals(
            true,
            true,
            true,
            false,
            true,
            false,
            false,
            false,
            st_flood.last_check_at,
            st_flood.last_storm_check_at,
            st_flood.last_relay_dial_check_at,
            st_flood.last_suspect_e2e_check_at,
            t0 + Duration::from_secs(51),
        ));
    }

    #[test]
    fn low_down_debouncing_forbids_backup_usurpation_and_recovery_while_preserving_active_shield() {
        let now = Instant::now();

        // 1. Exact 22:01:47 + 20s replay: P1 active (35ms, throughput_degraded=true) vs P4
        //    debouncing (15ms, throughput_degraded=false, low_down_debouncing=true).
        //    Subcase 3c MUST Hold and NEVER switch P1 onto debouncing P4!
        let p1_deg = sample("Ali-SH-Self", Some(35), true);
        let mut p4_deb = sample("Tx-SH-Backup", Some(15), false);
        p4_deb.low_down_debouncing = true;
        let snap_3c = PreAccelGuardSnapshot {
            select_target: "Ali-SH-Self".to_string(),
            effective_relay_name: Some("Ali-SH-Self".to_string()),
            fallback_group_now: Some("Ali-SH-Self".to_string()),
            samples: vec![p1_deg.clone(), p4_deb.clone()],
        };
        let order = vec!["Ali-SH-Self".to_string(), "Tx-SH-Backup".to_string()];
        let mut guard = PreAccelGuardState {
            pinned_backup_by_guard: Some("Ali-SH-Self".to_string()),
            ..Default::default()
        };
        assert_eq!(
            guard.evaluate_with_fallback_context(&snap_3c, &order, false, now),
            PreAccelGuardDecision::Hold,
            "Subcase 3c must not let a low_down_debouncing backup usurp active P1"
        );

        // 1b. Cross-module batch soft-hold: when active P1 is degraded (`2.3M`) and an unprobed
        //     stale-healthy P3 (`22ms`, not debouncing) exists, `suppress_subcase_3c_blind_switch`
        //     MUST keep Subcase 3c on Hold instead of bypassing `ctrl.rs`!
        let p3_stale_healthy = sample("Ali-HZ-Main", Some(22), false);
        let snap_3c_soft_hold = PreAccelGuardSnapshot {
            select_target: "Ali-SH-Self".to_string(),
            effective_relay_name: Some("Ali-SH-Self".to_string()),
            fallback_group_now: Some("Ali-SH-Self".to_string()),
            samples: vec![p1_deg.clone(), p3_stale_healthy.clone()],
        };
        let mut guard_soft_hold = PreAccelGuardState::default();
        assert_eq!(
            guard_soft_hold.evaluate_with_e2e_backup_and_soft_hold(
                &snap_3c_soft_hold,
                &["Ali-SH-Self".into(), "Ali-HZ-Main".into()],
                &["Ali-HZ-Main".into(), "Ali-SH-Self".into()],
                false,
                now,
                None,
                false,
                true,
            ),
            PreAccelGuardDecision::Hold,
            "batch soft-hold must block Subcase 3c from blindly switching P1 onto unprobed P3"
        );

        // 2. Active shield asymmetry: when P4 itself IS the active relay and under first-round
        //    low-down debounce (`throughput_degraded == false`), guard MUST keep Holding P4.
        let snap_shield = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Tx-SH-Backup".to_string()),
            fallback_group_now: Some("Tx-SH-Backup".to_string()),
            samples: vec![p4_deb.clone(), sample("Ali-HZ-Main", Some(20), false)],
        };
        let mut guard_shield = PreAccelGuardState::default();
        assert_eq!(
            guard_shield.evaluate_with_fallback_context(
                &snap_shield,
                &["Tx-SH-Backup".into(), "Ali-HZ-Main".into()],
                false,
                now,
            ),
            PreAccelGuardDecision::Hold,
            "active relay under low_down_debouncing shield must not be evicted by Subcase 3c"
        );

        // 3. Strict 3-tier ordering in `compare_backup_relay_samples` AND `pick_preferred_backup`:
        //    clean healthy (0) < low_down_debouncing (1) < throughput_degraded (2).
        let clean = sample("Ali-HZ-Main", Some(25), false);
        let relay_lookup: HashMap<String, &PreAccelRelay> = HashMap::new();
        let all_three = vec![p1_deg.clone(), p4_deb.clone(), clean.clone()];
        assert_eq!(
            compare_backup_relay_samples(&clean, &p4_deb, &relay_lookup, &[], &all_three),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_backup_relay_samples(&p4_deb, &p1_deg, &relay_lookup, &[], &all_three),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_backup_relay_samples(&clean, &p1_deg, &relay_lookup, &[], &all_three),
            std::cmp::Ordering::Less
        );
        // Under fallback without clean backups (`require_not_throughput_degraded = false`), a
        // 65ms debouncing relay MUST still beat a 40ms confirmed-degraded (0.0M) relay!
        let mut p4_deb_65 = sample("Tx-SH-Backup", Some(65), false);
        p4_deb_65.low_down_debouncing = true;
        let p2_deg_40 = sample("Ali-HZ-Self", Some(40), true);
        let fallback_samples = vec![p2_deg_40.clone(), p4_deb_65.clone()];
        assert_eq!(
            pick_preferred_backup(&fallback_samples, &[], None, None, false)
                .map(|s| s.proxy_name.as_str()),
            Some("Tx-SH-Backup"),
            "debouncing 65ms backup (tier 1) must beat confirmed-degraded 40ms backup (tier 2)"
        );

        // 4. Hard outage Subcase 3a-e2e (green 204 + e2e_blackhole) when ONLY debouncing P4 is
        //    alive: emergency fallback still rescues onto alive P4 instead of dropping to DIRECT.
        let mut p1_e2e_bh = sample("Ali-SH-Self", Some(18), true);
        p1_e2e_bh.e2e_blackhole = true;
        let snap_emergency = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-Self".to_string()),
            fallback_group_now: Some("Ali-SH-Self".to_string()),
            samples: vec![p1_e2e_bh, p4_deb.clone()],
        };
        let mut guard_emerg = PreAccelGuardState::default();
        assert!(
            matches!(
                guard_emerg.evaluate_with_e2e_backup(
                    &snap_emergency,
                    &order,
                    &order,
                    false,
                    now,
                    Some("Tx-SH-Backup"),
                    true,
                ),
                PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Tx-SH-Backup"
            ),
            "Subcase 3a-e2e with only a debouncing backup alive should still rescue over DIRECT"
        );

        // 5. Subcase 3d recovery: BOTH a debouncing `fb_now` AND a debouncing higher-priority relay
        //    MUST block premature `RestoreAutoFallback`.
        let mut fb_deb = sample("Ali-SH-Self", Some(20), false);
        fb_deb.low_down_debouncing = true;
        let pinned_healthy = sample("Ali-HZ-Self", Some(22), false);
        let snap_3d = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-Self".to_string(),
            effective_relay_name: Some("Ali-HZ-Self".to_string()),
            fallback_group_now: Some("Ali-SH-Self".to_string()),
            samples: vec![fb_deb.clone(), pinned_healthy.clone()],
        };
        let mut guard_3d = PreAccelGuardState {
            pinned_backup_by_guard: Some("Ali-HZ-Self".to_string()),
            last_switch_at: Some(now - Duration::from_secs(300)),
            consecutive_recovery_rounds: 1,
            ..Default::default()
        };
        assert_eq!(
            guard_3d.evaluate_with_fallback_context(
                &snap_3d,
                &["Ali-SH-Self".into(), "Ali-HZ-Self".into()],
                false,
                now,
            ),
            PreAccelGuardDecision::Hold,
            "debouncing fallback head must not trigger RestoreAutoFallback"
        );
        assert_eq!(guard_3d.consecutive_recovery_rounds, 0);

        let snap_3d_higher_deb = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-Self".to_string(),
            effective_relay_name: Some("Ali-HZ-Self".to_string()),
            fallback_group_now: Some("Ali-HZ-Self".to_string()),
            samples: vec![fb_deb, pinned_healthy],
        };
        guard_3d.consecutive_recovery_rounds = 1;
        assert_eq!(
            guard_3d.evaluate_with_fallback_context(
                &snap_3d_higher_deb,
                &["Ali-SH-Self".into(), "Ali-HZ-Self".into()],
                false,
                now,
            ),
            PreAccelGuardDecision::Hold,
            "debouncing higher-priority relay must keep backup pinned against rebound"
        );

        // 6. Case 1 DIRECT recovery with debouncing `fb_now` and NO clean backup MUST return
        //    `RestoreAutoFallback` (NOT `SwitchToBackup` which would deadlock in `check_switch_destination`).
        let snap_direct_deb_only = PreAccelGuardSnapshot {
            select_target: "DIRECT".to_string(),
            effective_relay_name: None,
            fallback_group_now: Some("Tx-SH-Backup".to_string()),
            samples: vec![sample("Ali-SH-Self", None, true), p4_deb.clone()],
        };
        let mut guard_direct = PreAccelGuardState {
            degraded_to_direct_by_guard: true,
            last_switch_at: Some(now - Duration::from_secs(300)),
            ..Default::default()
        };
        assert!(
            matches!(
                guard_direct.evaluate_with_fallback_context(
                    &snap_direct_deb_only,
                    &["Ali-SH-Self".into(), "Tx-SH-Backup".into()],
                    false,
                    now,
                ),
                PreAccelGuardDecision::RestoreAutoFallback { .. }
            ),
            "DIRECT recovery when only a debouncing backup is alive must use RestoreAutoFallback"
        );

        // 7. Fast-recovery edge latch MUST fire on "all confirmed degraded + 1 debouncing"
        //    (22:01:47 deadlock replay), and stay quiet when ZERO relays are confirmed degraded.
        let (emit_deadlock, next_deadlock) = should_signal_fast_relay_recovery_edge(
            &[p1_deg.clone(), p4_deb.clone()],
            "Ali-SH-Self",
            false,
            false,
        );
        assert!(emit_deadlock && next_deadlock);
        let (emit_only_deb, next_only_deb) = should_signal_fast_relay_recovery_edge(
            &[p4_deb],
            "Tx-SH-Backup",
            false,
            false,
        );
        assert!(!emit_only_deb && !next_only_deb);

        // 8. Soft-held active relay with historical `last_departed_relay = Some("Ali-HZ-Self")`
        //    and an unprobed stale clean cache `Ali-HZ-Main` (22ms): passing `e2e_departed_filter
        //    = None` keeps 6m/suspect E2E blackhole verification OPEN, whereas forgetting to mask
        //    `last_departed_relay` would falsely return `false` and blind E2E verification.
        let soft_hold_e2e_samples = vec![
            p1_deg,
            sample("Ali-HZ-Self", Some(25), true),
            sample("Ali-HZ-Main", Some(22), false),
        ];
        assert!(
            !should_allow_active_relay_e2e_verify_with_departed(
                &soft_hold_e2e_samples,
                "Ali-SH-Self",
                false,
                false,
                false,
                Some("Ali-HZ-Self"),
            ),
            "unmasked last_departed_relay treats false as in-cooldown 3rd-backup switch"
        );
        assert!(
            should_allow_active_relay_e2e_verify_with_departed(
                &soft_hold_e2e_samples,
                "Ali-SH-Self",
                false,
                false,
                false,
                None,
            ),
            "soft-held active relay MUST mask last_departed_relay so E2E blackhole verification stays enabled"
        );
    }

    #[test]
    fn smooth_return_grace_preserves_departed_relay_streams_on_jitter_but_drains_on_outage_or_blackhole() {
        let now = Instant::now();
        let graces = vec![
            crate::commands::PreAccelSmoothReturnGrace {
                id: 1,
                core_session_id: 1,
                departed_relay_name: "Relay-P3".to_string(),
                new_relay_name: "Relay-P2".to_string(),
                started_at: now,
                grace_duration: Duration::from_secs(1800),
                expires_at: now + Duration::from_secs(1800),
                is_soft_degraded_failover: false,
                is_confirmed: true,
            },
            crate::commands::PreAccelSmoothReturnGrace {
                id: 2,
                core_session_id: 1,
                departed_relay_name: "Relay-P2".to_string(),
                new_relay_name: "Relay-P1".to_string(),
                started_at: now,
                grace_duration: Duration::from_secs(1800),
                expires_at: now + Duration::from_secs(1800),
                is_soft_degraded_failover: false,
                is_confirmed: true,
            },
        ];
        // Case 1: Single 125ms latency spike on smoothly departed P2 & P3 -> MUST preserve BOTH.
        let mut drained: HashSet<String> = ["Relay-P2".to_string(), "Relay-P3".to_string()]
            .into_iter()
            .collect();
        let jitter_samples = vec![
            sample("Relay-P1", Some(18), false),
            sample("Relay-P2", Some(125), false),
            sample("Relay-P3", Some(130), false),
        ];
        let kept_jitter = filter_hold_drain_targets_for_smooth_return_grace(
            vec!["Relay-P2".to_string(), "Relay-P3".to_string()],
            &jitter_samples,
            &mut drained,
            &graces,
        );
        assert!(
            kept_jitter.is_empty(),
            "concurrent smooth-return grace records must protect BOTH departed relays on jitter"
        );
        assert!(
            !drained.contains("Relay-P2") && !drained.contains("Relay-P3"),
            "skipped smoothly departed relays must be removed from drained set"
        );

        // Case 2: Departed P2 actually timed out (`None`) or confirmed E2E blackhole -> MUST drain.
        let mut drained_dead: HashSet<String> = HashSet::new();
        let dead_samples = vec![
            sample("Relay-P1", Some(18), false),
            sample("Relay-P2", None, false),
        ];
        let kept_dead = filter_hold_drain_targets_for_smooth_return_grace(
            vec!["Relay-P2".to_string()],
            &dead_samples,
            &mut drained_dead,
            &graces,
        );
        assert_eq!(kept_dead, vec!["Relay-P2".to_string()]);

        let mut bh_sample = sample("Relay-P2", Some(25), true);
        bh_sample.e2e_blackhole = true;
        let kept_bh = filter_hold_drain_targets_for_smooth_return_grace(
            vec!["Relay-P2".to_string()],
            &[sample("Relay-P1", Some(18), false), bh_sample],
            &mut drained_dead,
            &graces,
        );
        assert_eq!(kept_bh, vec!["Relay-P2".to_string()]);

        // Case 3: Mild non-collapsed throughput dip (2.35M / 17.5M, 20ms) on gracefully departed P2
        //         MUST stay protected during grace and be removed from `drained_degraded_relays`.
        let mut drained_soft: HashSet<String> = ["Relay-P2".to_string()].into_iter().collect();
        let kept_soft = filter_hold_drain_targets_for_smooth_return_grace(
            vec!["Relay-P2".to_string()],
            &[sample("Relay-P1", Some(18), false), soft_degraded_sample("Relay-P2", 20)],
            &mut drained_soft,
            &graces,
        );
        assert!(
            kept_soft.is_empty(),
            "mild non-collapsed throughput dip must preserve live streams during grace window"
        );
        assert!(!drained_soft.contains("Relay-P2"));

        // Case 4: Once gracefully departed P2 deteriorates into throughput collapse (< 1.0 Mbps),
        //         it MUST immediately break through BOTH grace AND 120s anti-ping-pong cooldown!
        let mut drained_col: HashSet<String> = HashSet::new();
        let col_samples = vec![sample("Relay-P1", Some(18), false), sample("Relay-P2", Some(20), true)];
        let kept_col = filter_hold_drain_targets_for_smooth_return_grace(
            vec!["Relay-P2".to_string()],
            &col_samples,
            &mut drained_col,
            &graces,
        );
        assert_eq!(kept_col, vec!["Relay-P2".to_string()]);
        let after_cooldown = apply_hold_anti_pingpong_filter_with_hard_context(
            kept_col,
            &col_samples,
            &mut drained_col,
            Some(now - Duration::from_secs(30)),
            now,
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(
            after_cooldown,
            vec!["Relay-P2".to_string()],
            "throughput collapse MUST break through 120s Hold anti-ping-pong cooldown too"
        );

        // Case 5: Missing latency caused solely by an `Unknown` probe MUST NOT override grace or
        //         anti-ping-pong cooldown, whereas explicit `confirmed_failed` (even if unsampled)
        //         MUST break through immediately.
        let mut drained_unk: HashSet<String> = ["Relay-P2".to_string()].into_iter().collect();
        let unk_set = HashSet::from(["Relay-P2".to_string()]);
        let kept_unk = filter_hold_drain_targets_for_smooth_return_grace_with_context(
            vec!["Relay-P2".to_string()],
            &[sample("Relay-P1", Some(18), false), sample("Relay-P2", None, false)],
            &mut drained_unk,
            &graces,
            &HashSet::new(),
            &unk_set,
            &HashSet::new(),
        );
        assert!(kept_unk.is_empty(), "Unknown probe timeout must NOT break through grace");
        assert!(!drained_unk.contains("Relay-P2"));

        let mut drained_cf: HashSet<String> = HashSet::new();
        let cf_set = HashSet::from(["Relay-P2".to_string()]);
        let kept_cf = filter_hold_drain_targets_for_smooth_return_grace_with_context(
            vec!["Relay-P2".to_string()],
            &[sample("Relay-P1", Some(18), false)],
            &mut drained_cf,
            &graces,
            &cf_set,
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(kept_cf, vec!["Relay-P2".to_string()]);

        // Case 6: 5-minute soft-degraded failover grace (`is_soft_degraded_failover: true`):
        //         - Single 130ms spike stays protected;
        //         - 2 consecutive >=120ms ticks OR single >=500ms spike breaks through immediately;
        //         - Healthy 30m smooth-return grace (`is_soft_degraded_failover: false`) stays
        //           immune even to 2 consecutive 130ms spikes.
        let soft_graces = vec![
            crate::commands::PreAccelSmoothReturnGrace {
                id: 10,
                core_session_id: 1,
                departed_relay_name: "Relay-Soft".to_string(),
                new_relay_name: "Relay-P1".to_string(),
                started_at: now,
                grace_duration: crate::commands::PREACCEL_SOFT_FAILOVER_GRACE_DURATION,
                expires_at: now + crate::commands::PREACCEL_SOFT_FAILOVER_GRACE_DURATION,
                is_soft_degraded_failover: true,
                is_confirmed: true,
            },
            crate::commands::PreAccelSmoothReturnGrace {
                id: 11,
                core_session_id: 1,
                departed_relay_name: "Relay-HealthySmooth".to_string(),
                new_relay_name: "Relay-P1".to_string(),
                started_at: now,
                grace_duration: Duration::from_secs(1800),
                expires_at: now + Duration::from_secs(1800),
                is_soft_degraded_failover: false,
                is_confirmed: true,
            },
        ];
        let mut streaks: HashMap<u64, (u64, u32)> = HashMap::new();
        let spike_130 = vec![
            soft_degraded_sample("Relay-Soft", 130),
            sample("Relay-HealthySmooth", Some(130), false),
        ];
        let ov1 = update_grace_high_latency_streaks(&mut streaks, 1, &spike_130, &soft_graces);
        assert!(ov1.is_empty(), "single 130ms tick must not override soft failover grace");
        // Missing/Unknown sample in between MUST reset consecutive adjacency so non-adjacent
        // 130ms spikes do not falsely count as 2 consecutive rounds.
        let ov_gap = update_grace_high_latency_streaks(
            &mut streaks,
            2,
            &[sample("Relay-Soft", None, true)],
            &soft_graces,
        );
        assert!(ov_gap.is_empty());
        let ov_after_gap =
            update_grace_high_latency_streaks(&mut streaks, 3, &spike_130, &soft_graces);
        assert!(
            ov_after_gap.is_empty(),
            "non-adjacent 130ms across Unknown/missing sample must restart streak at 1"
        );
        // Skipped/aborted intermediate tick (tick_seq jumps 3 -> 5) MUST ALSO break adjacency!
        let ov_after_skip =
            update_grace_high_latency_streaks(&mut streaks, 5, &spike_130, &soft_graces);
        assert!(
            ov_after_skip.is_empty(),
            "non-adjacent 130ms across aborted intermediate tick (3 -> 5) must restart streak at 1"
        );
        // Truly adjacent completed tick (5 -> 6) triggers sustained override.
        let ov2 = update_grace_high_latency_streaks(&mut streaks, 6, &spike_130, &soft_graces);
        assert!(ov2.contains("Relay-Soft"), "2 adjacent >=120ms ticks must override soft failover grace");
        assert!(
            !ov2.contains("Relay-HealthySmooth"),
            "30m healthy smooth-return grace must stay immune to 130ms jitter"
        );
        // Recycled grace ID (same relay name, brand-new grace.id = 99) MUST NOT inherit old streak!
        let mut recycled = soft_graces.clone();
        recycled[0].id = 99;
        let ov_recycled =
            update_grace_high_latency_streaks(&mut streaks, 7, &spike_130, &recycled);
        assert!(
            ov_recycled.is_empty(),
            "new grace generation ID must start fresh streak instead of inheriting old grace streak"
        );
        streaks.clear();
        let extreme_550 = vec![soft_degraded_sample("Relay-Soft", 550)];
        let ov_ext =
            update_grace_high_latency_streaks(&mut streaks, 8, &extreme_550, &soft_graces);
        assert!(ov_ext.contains("Relay-Soft"), "single >=500ms extreme latency must immediately override soft grace");
    }

    #[test]
    fn fixed_selector_hold_safety_net_drains_collapsed_or_blackholed_but_spares_soft_low_speed() {
        let mut bh = soft_degraded_sample("Relay-BH", 22);
        bh.e2e_blackhole = true;
        let snapshot = PreAccelGuardSnapshot {
            select_target: "Relay-Active".to_string(),
            effective_relay_name: Some("Relay-Active".to_string()),
            fallback_group_now: None,
            samples: vec![
                sample("Relay-Active", Some(20), false),
                soft_degraded_sample("Relay-Soft", 22),
                sample("Relay-Collapsed", Some(24), true),
                bh,
                sample("Relay-Dead", None, false),
            ],
        };
        let mut drained = HashSet::new();
        let (targets, keep) = detect_zombie_relays_to_drain_after_tick_with_context(
            Some("Relay-Active"),
            &mut drained,
            &snapshot,
            &PreAccelGuardDecision::Hold,
            &[],
            &HashSet::new(),
            false,
        );
        assert_eq!(keep.as_deref(), Some("Relay-Active"));
        assert!(targets.contains(&"Relay-Collapsed".to_string()));
        assert!(targets.contains(&"Relay-BH".to_string()));
        assert!(targets.contains(&"Relay-Dead".to_string()));
        assert!(
            !targets.contains(&"Relay-Soft".to_string()),
            "fixed-selector Hold safety net must spare non-collapsed soft low-speed relays"
        );
    }

    #[test]
    fn guard_switch_partition_spares_soft_low_speed_and_drains_collapse_high_latency_or_blackhole() {
        let mut bh = soft_degraded_sample("Relay-BH", 22);
        bh.e2e_blackhole = true;
        let samples = vec![
            soft_degraded_sample("Relay-Soft", 20),
            sample("Relay-Collapsed", Some(20), true),
            soft_degraded_sample("Relay-HighLat", 140),
            bh,
            sample("Relay-Dead", None, false),
        ];
        let mut drained: HashSet<String> = [
            "Relay-Soft".to_string(),
            "Relay-Collapsed".to_string(),
            "Relay-HighLat".to_string(),
            "Relay-BH".to_string(),
            "Relay-Dead".to_string(),
        ]
        .into_iter()
        .collect();
        let (hard, soft) = partition_guard_switch_drain_targets(
            vec![
                "Relay-Soft".to_string(),
                "Relay-Collapsed".to_string(),
                "Relay-HighLat".to_string(),
                "Relay-BH".to_string(),
                "Relay-Dead".to_string(),
                PREACCEL_DEGRADED_DIRECT_TOKEN.to_string(),
            ],
            &samples,
            &HashSet::from(["Relay-Dead".to_string()]),
            &HashSet::new(),
            &mut drained,
        );
        assert_eq!(soft, vec!["Relay-Soft".to_string()]);
        assert!(!drained.contains("Relay-Soft"));
        assert_eq!(
            hard,
            vec![
                "Relay-Collapsed".to_string(),
                "Relay-HighLat".to_string(),
                "Relay-BH".to_string(),
                "Relay-Dead".to_string(),
                PREACCEL_DEGRADED_DIRECT_TOKEN.to_string(),
            ]
        );
    }

    #[test]
    fn e2e_blackhole_quarantine_invalidated_when_relay_seven_column_dial_identity_changes() {
        let now = Instant::now();
        let mut r_orig = PreAccelRelay {
            id: "relay-1".to_string(),
            name: "Ali-SH".to_string(),
            protocol: "anytls".to_string(),
            server: "203.0.113.10".to_string(),
            port: 443,
            password: "old-password".to_string(),
            sni: Some("a.example.com".to_string()),
            enabled: true,
            priority: 1,
            ..Default::default()
        };
        let mut st = PreAccelGuardState::default();
        st.mark_relay_e2e_blackhole(
            "Ali-SH".to_string(),
            Some(PreAccelGuardState::relay_dial_key(&r_orig)),
            now,
        );
        // Same 7-column identity on next tick MUST keep quarantine.
        let mut keys_same: HashMap<&str, String> = HashMap::new();
        keys_same.insert("Ali-SH", PreAccelGuardState::relay_dial_key(&r_orig));
        st.prune_e2e_blackholes_with_identities(now + Duration::from_secs(10), &keys_same);
        assert!(st.is_relay_e2e_blackholed("Ali-SH", now + Duration::from_secs(10)));

        // Hot-editing password/SNI on the SAME relay ID & compiled proxy name MUST immediately
        // evict the stale blackhole quarantine on the next tick.
        r_orig.password = "new-password".to_string();
        let mut keys_edited: HashMap<&str, String> = HashMap::new();
        keys_edited.insert("Ali-SH", PreAccelGuardState::relay_dial_key(&r_orig));
        st.prune_e2e_blackholes_with_identities(now + Duration::from_secs(20), &keys_edited);
        assert!(
            !st.is_relay_e2e_blackholed("Ali-SH", now + Duration::from_secs(20)),
            "hot-edited relay with new dial identity must NEVER inherit old E2E blackhole quarantine"
        );
    }

    #[tokio::test]
    async fn hold_drain_subsequent_chunk_never_deletes_relay_protected_in_chunk_one() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock controller");
        let port = listener.local_addr().expect("addr").port();

        // 17 connections: 16 on Relay-B (chunks 1 & 2) + 1 on Relay-A (chunk 3).
        // Smooth-return grace for Relay-A is published during chunk 1 DELETEs -> chunk 2 narrows
        // `remaining_faulty` from [B, A] to [B] -> chunk 3 sees NO further shrink yet MUST STILL
        // filter out `a-17` using `narrowed_allowed_ids` (exact R7 P1-4 regression test).
        let mut conns_json = Vec::new();
        for i in 1..=16 {
            conns_json.push(serde_json::json!({
                "id": format!("b-{i}"),
                "upload": 100,
                "download": 200,
                "start": "",
                "chains": ["Relay-B", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP, "TW-01", "AI"],
                "rule": "MATCH",
                "rulePayload": "",
                "metadata": {"network":"tcp","type":"TUN","sourceIP":"198.18.0.1","sourcePort":"50000","destinationIP":"198.51.100.1","destinationPort":"443","host":"example.com","process":"app.exe","processPath":""}
            }));
        }
        conns_json.push(serde_json::json!({
            "id": "a-17",
            "upload": 100,
            "download": 200,
            "start": "",
            "chains": ["Relay-A", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP, "TW-01", "AI"],
            "rule": "MATCH",
            "rulePayload": "",
            "metadata": {"network":"tcp","type":"TUN","sourceIP":"198.18.0.1","sourcePort":"50017","destinationIP":"198.51.100.2","destinationPort":"443","host":"example.org","process":"app.exe","processPath":""}
        }));
        let body_conns = serde_json::json!({
            "downloadTotal": 0,
            "uploadTotal": 0,
            "connections": conns_json,
            "memory": 0
        })
        .to_string();

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_hold_chunk_narrow_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("temp AppPaths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("mem db");
        let job_guard = Arc::new(
            catcloud_core::process_guard::JobGuard::new().expect("job guard"),
        );
        let mut raw_state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            Arc::clone(&job_guard),
        );
        raw_state.adapter = Arc::new(
            catcloud_core::core_adapter::MihomoAdapter::with_controller_endpoint(
                job_guard,
                "127.0.0.1",
                port,
                "secret-test",
            )
            .expect("mock controller adapter"),
        );
        let state = Arc::new(raw_state);
        let version = state.publish_test_routing_version();
        let state_for_srv = Arc::clone(&state);
        let deleted_ids = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let deleted_for_srv = Arc::clone(&deleted_ids);
        let grace_published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let grace_pub_srv = Arc::clone(&grace_published);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let body_c = body_conns.clone();
                let del_ref = Arc::clone(&deleted_for_srv);
                let st_ref = Arc::clone(&state_for_srv);
                let gp_ref = Arc::clone(&grace_pub_srv);
                tokio::spawn(async move {
                    let mut raw_bytes = Vec::with_capacity(1024);
                    let mut chunk = [0u8; 1024];
                    loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw_bytes.extend_from_slice(&chunk[..n]);
                        if raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") || raw_bytes.len() >= 8192 {
                            break;
                        }
                    }
                    let req = String::from_utf8_lossy(&raw_bytes);
                    let first = req.lines().next().unwrap_or_default().to_string();
                    if first.starts_with("GET /connections") {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body_c.len(),
                            body_c
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if let Some(rest) = first.strip_prefix("DELETE /connections/") {
                        let cid = rest.split_whitespace().next().unwrap_or_default().to_string();
                        if !gp_ref.swap(true, std::sync::atomic::Ordering::SeqCst) {
                            st_ref.record_preaccel_smooth_return_grace(
                                version.core_session_id,
                                "Relay-A".to_string(),
                                "Relay-P1".to_string(),
                            );
                        }
                        del_ref.lock().unwrap().push(cid);
                        let _ = sock
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let mut already_closed = HashSet::new();
        let hard_dead: HashMap<String, Option<Instant>> = HashMap::new();
        let healthy_aff = HashSet::new();
        let pass_out = close_guard_zombie_connections_once(
            &state,
            &["Relay-B".to_string(), "Relay-A".to_string()],
            Some("Relay-P1"),
            &healthy_aff,
            &mut already_closed,
            false,
            Some((
                version,
                state.routing_transition_seq_if_current(version).unwrap_or(0),
                &hard_dead,
            )),
            None,
        )
        .await;
        let closed = pass_out.closed;
        let skipped = pass_out.grace_or_version_skipped;
        srv.abort();

        let sent = deleted_ids.lock().unwrap().clone();
        assert_eq!(closed, 16, "only the 16 Relay-B connections should be closed; got sent={sent:?}");
        assert!(skipped.contains("Relay-A"));
        assert!(
            !sent.iter().any(|id| id == "a-17"),
            "chunk 3 MUST NOT DELETE Relay-A's protected connection a-17; got {sent:?}"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn subcase_3d_restore_auto_fallback_respects_exit_relay_inhibit_until_cleared() {
        let t0 = Instant::now();
        let mut state = PreAccelGuardState::default();
        // Guard previously pinned backup `Ali-HZ-443` after cross-cloud E2E proved `Ali-SH-443`
        // failed for the active exit. Now >10m has elapsed (10m blackhole TTL expired) and
        // `Ali-SH-443` probes 42ms green on domestic 204, while exit-relay backoff still inhibits it.
        state.pinned_backup_by_guard = Some("Ali-HZ-443".to_string());
        state.last_switch_at = Some(t0);
        let t1 = t0 + PREACCEL_GUARD_E2E_BLACKHOLE_TTL + Duration::from_secs(60);
        let fallback_order = vec!["Ali-SH-443".to_string(), "Ali-HZ-443".to_string()];
        let snap = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-443".to_string(),
            effective_relay_name: Some("Ali-HZ-443".to_string()),
            fallback_group_now: Some("Ali-SH-443".to_string()),
            samples: vec![
                RelayLiveSample {
                    proxy_name: "Ali-SH-443".to_string(),
                    live_delay_ms: Some(42),
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
                RelayLiveSample {
                    proxy_name: "Ali-HZ-443".to_string(),
                    live_delay_ms: Some(46),
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
            ],
        };
        let inhibited: HashSet<String> = ["Ali-SH-443".to_string()].into_iter().collect();

        // Two consecutive ticks while `Ali-SH-443` is inhibited for the active exit MUST Hold!
        for step in 0..3 {
            let dec = state.evaluate_with_full_context(
                &snap,
                &fallback_order,
                &fallback_order,
                false,
                &[],
                false,
                t1 + Duration::from_secs(45 * step),
                None,
                true,
                false,
                &inhibited,
            );
            assert_eq!(
                dec,
                PreAccelGuardDecision::Hold,
                "must stay pinned on Ali-HZ-443 while Ali-SH-443 is exit-inhibited (step {step})"
            );
        }
        assert_eq!(state.pinned_backup_by_guard.as_deref(), Some("Ali-HZ-443"));

        // Once the active exit switches away (or inhibition expires -> empty set), 2 healthy ticks
        // immediately restore `PREACCEL_FALLBACK_GROUP`!
        let empty = HashSet::new();
        let d1 = state.evaluate_with_full_context(
            &snap,
            &fallback_order,
            &fallback_order,
            false,
            &[],
            false,
            t1 + Duration::from_secs(180),
            None,
            true,
            false,
            &empty,
        );
        assert_eq!(d1, PreAccelGuardDecision::Hold);
        let d2 = state.evaluate_with_full_context(
            &snap,
            &fallback_order,
            &fallback_order,
            false,
            &[],
            false,
            t1 + Duration::from_secs(225),
            None,
            true,
            false,
            &empty,
        );
        assert!(
            matches!(
                d2,
                PreAccelGuardDecision::RestoreAutoFallback {
                    ref recovered_relay,
                    ..
                } if recovered_relay == "Ali-SH-443"
            ),
            "must restore auto fallback once inhibition clears, got {d2:?}"
        );
    }

    #[test]
    fn subcase_3d_blocks_restore_on_three_relays_lb_pool_and_direct_recovery_pins_clean_backup() {
        let t0 = Instant::now();
        let t1 = t0 + PREACCEL_GUARD_E2E_BLACKHOLE_TTL + Duration::from_secs(60);
        let fallback_order = vec![
            "Relay-A".to_string(),
            "Relay-B".to_string(),
            "Relay-C".to_string(),
        ];
        let samples = vec![
            RelayLiveSample {
                proxy_name: "Relay-A".to_string(),
                live_delay_ms: Some(25),
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
            RelayLiveSample {
                proxy_name: "Relay-B".to_string(),
                live_delay_ms: Some(30),
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
            RelayLiveSample {
                proxy_name: "Relay-C".to_string(),
                live_delay_ms: Some(35),
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
        ];
        let inhibited_a: HashSet<String> = ["Relay-A".to_string()].into_iter().collect();

        // 1. Non-LB 3-relay pool (A > B > C): pinned on C, A inhibited, inner fallback head = B.
        //    Releasing to auto fallback would let Mihomo rebound to A -> MUST Hold!
        let mut state_3 = PreAccelGuardState::default();
        state_3.pinned_backup_by_guard = Some("Relay-C".to_string());
        state_3.last_switch_at = Some(t0);
        let snap_3 = PreAccelGuardSnapshot {
            select_target: "Relay-C".to_string(),
            effective_relay_name: Some("Relay-C".to_string()),
            fallback_group_now: Some("Relay-B".to_string()),
            samples: samples.clone(),
        };
        for step in 0..3 {
            assert_eq!(
                state_3.evaluate_with_full_context(
                    &snap_3,
                    &fallback_order,
                    &fallback_order,
                    false,
                    &[],
                    false,
                    t1 + Duration::from_secs(45 * step),
                    None,
                    true,
                    false,
                    &inhibited_a,
                ),
                PreAccelGuardDecision::Hold,
                "3-relay pool with inhibited A higher than head B MUST NOT restore auto pool"
            );
        }

        // 2. LB mode with members [Relay-A, Relay-B], representative worst sample = Relay-B (<60ms),
        //    while Relay-A is inhibited: MUST Hold instead of releasing the whole LB pool!
        let mut state_lb = PreAccelGuardState::default();
        state_lb.pinned_backup_by_guard = Some("Relay-C".to_string());
        state_lb.last_switch_at = Some(t0);
        let lb_members = vec!["Relay-A".to_string(), "Relay-B".to_string()];
        for step in 0..3 {
            assert_eq!(
                state_lb.evaluate_with_full_context(
                    &snap_3,
                    &fallback_order,
                    &fallback_order,
                    true,
                    &lb_members,
                    false,
                    t1 + Duration::from_secs(45 * step),
                    None,
                    true,
                    false,
                    &inhibited_a,
                ),
                PreAccelGuardDecision::Hold,
                "LB pool containing inhibited Relay-A MUST NOT restore auto pool"
            );
        }

        // 2b. Hybrid pool `fallback.all = [LB(A, B), D, C]` (R3 P1-A):
        //     - Case i: `fallback_is_lb = true` (head=LB, A/B clean) while outer member D is
        //       inhibited -> MUST Hold!
        //     - Case ii: `fallback_is_lb = false` (head=D, D clean) while nested LB member A is
        //       inhibited -> MUST Hold!
        //     - Case iii: once inhibition clears, 2 healthy ticks restore `PREACCEL_FALLBACK_GROUP`.
        let hybrid_fallback_order = vec!["Relay-D".to_string(), "Relay-C".to_string()];
        let mut hybrid_samples = samples.clone();
        hybrid_samples.push(RelayLiveSample {
            proxy_name: "Relay-D".to_string(),
            live_delay_ms: Some(28),
            throughput_degraded: false,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        });
        let inhibited_d: HashSet<String> = ["Relay-D".to_string()].into_iter().collect();
        let mut state_hybrid_lb_head = PreAccelGuardState::default();
        state_hybrid_lb_head.pinned_backup_by_guard = Some("Relay-C".to_string());
        state_hybrid_lb_head.last_switch_at = Some(t0);
        let snap_hybrid_lb_head = PreAccelGuardSnapshot {
            select_target: "Relay-C".to_string(),
            effective_relay_name: Some("Relay-C".to_string()),
            fallback_group_now: Some("Relay-B".to_string()),
            samples: hybrid_samples.clone(),
        };
        for step in 0..3 {
            assert_eq!(
                state_hybrid_lb_head.evaluate_with_full_context(
                    &snap_hybrid_lb_head,
                    &hybrid_fallback_order,
                    &hybrid_fallback_order,
                    true,
                    &lb_members,
                    false,
                    t1 + Duration::from_secs(45 * step),
                    None,
                    true,
                    false,
                    &inhibited_d,
                ),
                PreAccelGuardDecision::Hold,
                "hybrid pool with LB head MUST Hold when outer fallback member D is inhibited"
            );
        }
        let mut state_hybrid_outer_head = PreAccelGuardState::default();
        state_hybrid_outer_head.pinned_backup_by_guard = Some("Relay-C".to_string());
        state_hybrid_outer_head.last_switch_at = Some(t0);
        let snap_hybrid_outer_head = PreAccelGuardSnapshot {
            select_target: "Relay-C".to_string(),
            effective_relay_name: Some("Relay-C".to_string()),
            fallback_group_now: Some("Relay-D".to_string()),
            samples: hybrid_samples,
        };
        for step in 0..3 {
            assert_eq!(
                state_hybrid_outer_head.evaluate_with_full_context(
                    &snap_hybrid_outer_head,
                    &hybrid_fallback_order,
                    &hybrid_fallback_order,
                    false,
                    &lb_members,
                    false,
                    t1 + Duration::from_secs(45 * step),
                    None,
                    true,
                    false,
                    &inhibited_a,
                ),
                PreAccelGuardDecision::Hold,
                "hybrid pool with outer D head MUST Hold when nested LB member A is inhibited"
            );
        }
        let empty_set = HashSet::new();
        assert_eq!(
            state_hybrid_outer_head.evaluate_with_full_context(
                &snap_hybrid_outer_head,
                &hybrid_fallback_order,
                &hybrid_fallback_order,
                false,
                &lb_members,
                false,
                t1 + Duration::from_secs(180),
                None,
                true,
                false,
                &empty_set,
            ),
            PreAccelGuardDecision::Hold
        );
        assert!(matches!(
            state_hybrid_outer_head.evaluate_with_full_context(
                &snap_hybrid_outer_head,
                &hybrid_fallback_order,
                &hybrid_fallback_order,
                false,
                &lb_members,
                false,
                t1 + Duration::from_secs(225),
                None,
                true,
                false,
                &empty_set,
            ),
            PreAccelGuardDecision::RestoreAutoFallback { .. }
        ));

        // 3. Case 1 DIRECT recovery when Relay-A (pool head) is exit-inhibited: must pin clean
        //    uninhibited Relay-B directly rather than releasing the whole pool containing A!
        let mut state_direct = PreAccelGuardState::default();
        state_direct.degraded_to_direct_by_guard = true;
        state_direct.last_switch_at = Some(t0);
        let snap_direct = PreAccelGuardSnapshot {
            select_target: "DIRECT".to_string(),
            effective_relay_name: None,
            fallback_group_now: Some("Relay-A".to_string()),
            samples: samples.clone(),
        };
        let dec = state_direct.evaluate_with_full_context(
            &snap_direct,
            &fallback_order,
            &fallback_order,
            false,
            &[],
            false,
            t1,
            None,
            true,
            false,
            &inhibited_a,
        );
        assert!(
            matches!(
                dec,
                PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Relay-B"
            ),
            "DIRECT recovery should pin uninhibited Relay-B instead of releasing inhibited pool, got {dec:?}"
        );

        // 4. Reverse order (P1-2): A > B > C, pinned on C, head = A (healthy), B is inhibited.
        //    Releasing to auto fallback would let Mihomo fall onto B whenever A jitters -> MUST Hold!
        let inhibited_b: HashSet<String> = ["Relay-B".to_string()].into_iter().collect();
        let mut state_rev = PreAccelGuardState::default();
        state_rev.pinned_backup_by_guard = Some("Relay-C".to_string());
        state_rev.last_switch_at = Some(t0);
        let snap_rev = PreAccelGuardSnapshot {
            select_target: "Relay-C".to_string(),
            effective_relay_name: Some("Relay-C".to_string()),
            fallback_group_now: Some("Relay-A".to_string()),
            samples: samples.clone(),
        };
        for step in 0..3 {
            assert_eq!(
                state_rev.evaluate_with_full_context(
                    &snap_rev,
                    &fallback_order,
                    &fallback_order,
                    false,
                    &[],
                    false,
                    t1 + Duration::from_secs(45 * step),
                    None,
                    true,
                    false,
                    &inhibited_b,
                ),
                PreAccelGuardDecision::Hold,
                "3-relay pool with inhibited B below head A MUST NOT restore auto pool"
            );
        }

        // 5. DIRECT recovery early branch (P1-3): fallback head Relay-C is faulty, Relay-A (25ms,
        //    ranked ahead) is inhibited, Relay-B (30ms) is uninhibited -> MUST pin Relay-B!
        let mut state_dir_faulty_head = PreAccelGuardState::default();
        state_dir_faulty_head.degraded_to_direct_by_guard = true;
        state_dir_faulty_head.last_switch_at = Some(t0);
        let snap_dir_faulty_head = PreAccelGuardSnapshot {
            select_target: "DIRECT".to_string(),
            effective_relay_name: None,
            fallback_group_now: Some("Relay-C".to_string()),
            samples: vec![
                RelayLiveSample {
                    proxy_name: "Relay-A".to_string(),
                    live_delay_ms: Some(25),
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
                RelayLiveSample {
                    proxy_name: "Relay-B".to_string(),
                    live_delay_ms: Some(30),
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
                RelayLiveSample {
                    proxy_name: "Relay-C".to_string(),
                    live_delay_ms: None,
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
            ],
        };
        let dec_early = state_dir_faulty_head.evaluate_with_full_context(
            &snap_dir_faulty_head,
            &fallback_order,
            &fallback_order,
            false,
            &[],
            false,
            t1,
            None,
            true,
            false,
            &inhibited_a,
        );
        assert!(
            matches!(
                dec_early,
                PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Relay-B"
            ),
            "DIRECT early faulty-head branch must prefer uninhibited Relay-B over inhibited Relay-A, got {dec_early:?}"
        );

        // 6. Pending selector late reconciliation idempotency (P1-4):
        let rt = crate::watchdog::chain_runtime::ChainRuntime::default();
        let pin_info = crate::watchdog::chain_runtime::PendingSelectorInhibit {
            attempt_id: 0,
            expected_target: "Ali-HZ-443".into(),
            departed_relay_name: "Ali-SH-443".into(),
            entry_key: "hk-ip4.example.com:14000".into(),
            relay_dial_keys: vec!["relay-sh@fp1".into()],
            recorded_at: Instant::now(),
        };
        rt.mark_selector_write_with_inhibit(7, "Ali-HZ-443", Some(pin_info));
        assert_eq!(rt.pending_selector(7).as_deref(), Some("Ali-HZ-443"));
        // Resolving wrong target leaves slot intact; resolving exact target yields payload ONCE.
        assert!(rt.resolve_selector(7, "Other-Relay").is_none());
        let first = rt.resolve_selector(7, "Ali-HZ-443");
        assert!(first.is_some());
        assert_eq!(
            first.unwrap().entry_key,
            "hk-ip4.example.com:14000"
        );
        // Repeat resolve is strictly idempotent -> None.
        assert!(rt.resolve_selector(7, "Ali-HZ-443").is_none());
        assert!(rt.pending_selector(7).is_none());
    }

    #[test]
    fn hold_and_degrade_to_direct_never_promote_unknown_probe_outcomes_to_global_fault() {
        let samples = vec![
            RelayLiveSample {
                proxy_name: "Relay-A".into(),
                live_delay_ms: Some(25),
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
            RelayLiveSample {
                proxy_name: "Relay-B".into(),
                live_delay_ms: None,
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
            RelayLiveSample {
                proxy_name: "Relay-C".into(),
                live_delay_ms: None,
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
        ];
        let confirmed_failed: HashSet<String> = HashSet::from(["Relay-C".to_string()]);
        let unknown_relays: HashSet<String> = HashSet::from(["Relay-B".to_string()]);
        let mut drained: HashSet<String> =
            HashSet::from(["Relay-B".to_string(), "Relay-C".to_string()]);

        // Idle backup Relay-B with pure Unknown MUST be stripped (and removed from drained set),
        // while positively confirmed Relay-C remains eligible.
        let filtered = filter_unconfirmed_unknown_hold_targets(
            vec!["Relay-B".into(), "Relay-C".into()],
            &samples,
            &confirmed_failed,
            &unknown_relays,
            &mut drained,
        );
        assert_eq!(filtered, vec!["Relay-C".to_string()]);
        assert!(!drained.contains("Relay-B"));
        assert!(drained.contains("Relay-C"));

        // DegradeToDirect protection:
        // 1. All-pool Unknown (confirmed_failed empty) -> blocked.
        assert!(should_block_degrade_to_direct_on_unknown(
            Some("Relay-A"),
            &HashSet::new(),
            &HashSet::from(["Relay-A".to_string(), "Relay-B".to_string()]),
        ));
        // 2. Active relay is Unknown while idle backup Relay-C is ConfirmedFailure -> blocked.
        assert!(should_block_degrade_to_direct_on_unknown(
            Some("Relay-B"),
            &confirmed_failed,
            &unknown_relays,
        ));
        // 2b. Unreadable active relay (`None`) while Unknown exists -> blocked fail-closed!
        assert!(should_block_degrade_to_direct_on_unknown(
            None,
            &confirmed_failed,
            &unknown_relays,
        ));
        // 3. Active relay is ConfirmedFailure (positive control) -> allowed!
        assert!(!should_block_degrade_to_direct_on_unknown(
            Some("Relay-C"),
            &confirmed_failed,
            &HashSet::new(),
        ));

        // R6 C/D/F regressions:
        // 4. Unsampled active relay (e.g. omitted from partial member list) MUST block DegradeToDirect
        //    and MUST NOT be considered a confirmed faulty cleanup target!
        assert!(should_block_degrade_to_direct_without_active_fault(
            Some("Relay-Unsampled"),
            &samples,
            &confirmed_failed,
            &HashSet::new(),
        ));
        assert!(!is_relay_confirmed_faulty_for_cleanup(
            "Relay-Unsampled",
            &samples,
            &confirmed_failed,
            &HashSet::new(),
        ));
        assert!(!should_block_degrade_to_direct_without_active_fault(
            Some("Relay-C"),
            &samples,
            &confirmed_failed,
            &unknown_relays,
        ));

        // 5. Subcase 3a SwitchToBackup on pure-Unknown, unsampled, OR Unknown + historical
        //    soft `throughput_degraded` active relay -> blocked; confirmed failure -> allowed.
        assert!(should_block_switch_to_backup_on_unknown(
            Some("Relay-B"),
            "Relay-B",
            &samples,
            &confirmed_failed,
            &unknown_relays,
        ));
        assert!(
            should_block_switch_to_backup_on_unknown(
                Some("Relay-Unsampled"),
                "Relay-Unsampled",
                &samples,
                &confirmed_failed,
                &HashSet::new(),
            ),
            "unsampled active relay must NOT be force-switched away by Subcase 3a"
        );
        let soft_degraded_unknown_samples = vec![RelayLiveSample {
            proxy_name: "Relay-SoftUnk".into(),
            live_delay_ms: None,
            throughput_degraded: true,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        }];
        let soft_unk_set = HashSet::from(["Relay-SoftUnk".to_string()]);
        assert!(
            should_block_switch_to_backup_on_unknown(
                Some("Relay-SoftUnk"),
                "Relay-SoftUnk",
                &soft_degraded_unknown_samples,
                &HashSet::new(),
                &soft_unk_set,
            ),
            "historical soft throughput_degraded MUST NOT authorize Subcase 3a when 204 probe is Unknown"
        );
        assert!(!should_block_switch_to_backup_on_unknown(
            Some("Relay-C"),
            "Relay-C",
            &samples,
            &confirmed_failed,
            &unknown_relays,
        ));

        // 5b. Active LB DegradeToDirect protection (R7 P1-3 & R8 P2-1): unexpanded/empty LB, any
        //     unsampled #9+ LB member, OR an Unknown LB member carrying only soft `throughput_degraded`
        //     MUST block DegradeToDirect!
        assert!(should_block_degrade_to_direct_for_active_lb(
            true,
            false,
            &[],
            &samples,
            &confirmed_failed,
            &HashSet::new(),
        ));
        assert!(should_block_degrade_to_direct_for_active_lb(
            true,
            true,
            &["Relay-C".to_string(), "Relay-9-Unsampled".to_string()],
            &samples,
            &confirmed_failed,
            &HashSet::new(),
        ));
        let mut lb_mixed_samples = samples.clone();
        lb_mixed_samples.push(soft_degraded_unknown_samples[0].clone());
        assert!(
            should_block_degrade_to_direct_for_active_lb(
                true,
                true,
                &["Relay-C".to_string(), "Relay-SoftUnk".to_string()],
                &lb_mixed_samples,
                &confirmed_failed,
                &soft_unk_set,
            ),
            "active LB with an Unknown + soft-degraded member MUST block DegradeToDirect"
        );
        assert!(!should_block_degrade_to_direct_for_active_lb(
            true,
            true,
            &["Relay-C".to_string()],
            &samples,
            &confirmed_failed,
            &HashSet::new(),
        ));

        // 5c. End-to-end R8 P1-4 parser -> destination coverage -> unpin decision tests:
        //     Case 1: `now=A, all=[]` (self-contradictory empty list) -> incomplete -> Hold pin;
        //     Case 2: `now=A, all=["Relay-B"]` (`now` omitted from `all`) -> incomplete -> Hold pin;
        //     Case 3: `now=A, all=["Relay-A","Relay-B","Relay-C-Hidden"]` -> complete & contains C -> Hold pin;
        //     Case 4: `now=A, all=["Relay-A","Relay-B"]` -> complete & excludes C -> RestoreAutoFallback after 2 rounds!
        let t0 = Instant::now();
        let pin_snap = PreAccelGuardSnapshot {
            select_target: "Relay-B".into(),
            effective_relay_name: Some("Relay-B".into()),
            fallback_group_now: Some("Relay-A".into()),
            samples: vec![
                RelayLiveSample {
                    proxy_name: "Relay-A".into(),
                    live_delay_ms: Some(25),
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
                RelayLiveSample {
                    proxy_name: "Relay-B".into(),
                    live_delay_ms: Some(30),
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
            ],
        };
        let inhibited_c: HashSet<String> = HashSet::from(["Relay-C-Hidden".to_string()]);
        let run_unpin_case = |fb_json: serde_json::Value| -> PreAccelGuardDecision {
            let fb_info = parse_controller_proxy_group_body(&fb_json).expect("valid JSON object");
            let incomplete = fallback_pool_coverage_incomplete(Some(&fb_info), None);
            let fb_order: Vec<String> = if fb_info.all_valid {
                fb_info
                    .all
                    .iter()
                    .filter(|n| !is_control_proxy_entry(n))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let mut pin_guard = PreAccelGuardState::default();
            pin_guard.pinned_backup_by_guard = Some("Relay-B".into());
            pin_guard.last_switch_at = Some(t0 - Duration::from_secs(300));
            let mut last = PreAccelGuardDecision::Hold;
            for _ in 0..PREACCEL_GUARD_RECOVERY_ROUNDS {
                last = pin_guard.evaluate_with_full_context(
                    &pin_snap,
                    &fb_order,
                    &["Relay-A".into(), "Relay-B".into()],
                    false,
                    &[],
                    incomplete,
                    t0,
                    None,
                    true,
                    false,
                    &inhibited_c,
                );
            }
            last
        };
        assert_eq!(
            run_unpin_case(serde_json::json!({ "now": "Relay-A", "all": [] })),
            PreAccelGuardDecision::Hold,
            "now=A with all=[] is self-contradictory and must retain healthy pin"
        );
        assert_eq!(
            run_unpin_case(serde_json::json!({ "now": "Relay-A", "all": ["Relay-B"] })),
            PreAccelGuardDecision::Hold,
            "now=A missing from all=[B] is incomplete and must retain healthy pin"
        );
        assert_eq!(
            run_unpin_case(serde_json::json!({ "now": "Relay-A", "all": ["Relay-A", "Relay-B", "Relay-C-Hidden"] })),
            PreAccelGuardDecision::Hold,
            "complete pool containing inhibited C must retain healthy pin"
        );
        assert!(
            matches!(
                run_unpin_case(serde_json::json!({ "now": "Relay-A", "all": ["Relay-A", "Relay-B"] })),
                PreAccelGuardDecision::RestoreAutoFallback { .. }
            ),
            "complete pool excluding inhibited C with healthy head A must restore auto fallback"
        );

        // 5d. End-to-end R9 P1 & P2 parser -> semantic consistency -> active LB DIRECT & nested LB unpin:
        //     - Contradictory active LB (`now="Relay-C-Hidden", all=["Relay-C"]`) -> semantically inconsistent -> blocks DIRECT!
        //     - Malformed `now` (`now=123, all=["Relay-C"]`) -> `now_valid=false` -> blocks BOTH active LB DIRECT and nested LB unpin!
        //     - Valid headless Mihomo LB (`all=["Relay-A","Relay-B"]`, no `now` or `now=null`) -> consistent -> allows unpin when clean, allows DIRECT only when every listed member is confirmed hard-failed!
        let lb_contradict = parse_controller_proxy_group_body(&serde_json::json!({
            "now": "Relay-9-Hidden",
            "all": ["Relay-C"]
        }))
        .expect("object parses");
        assert!(!group_members_semantically_consistent(&lb_contradict));
        assert!(should_block_degrade_to_direct_for_active_lb(
            true,
            group_members_semantically_consistent(&lb_contradict),
            &lb_contradict.all,
            &samples,
            &confirmed_failed,
            &HashSet::new(),
        ));

        let lb_bad_now = parse_controller_proxy_group_body(&serde_json::json!({
            "now": 123,
            "all": ["Relay-C"]
        }))
        .expect("object parses");
        assert!(!lb_bad_now.now_valid);
        assert!(!group_members_semantically_consistent(&lb_bad_now));
        assert!(should_block_degrade_to_direct_for_active_lb(
            true,
            group_members_semantically_consistent(&lb_bad_now),
            &lb_bad_now.all,
            &samples,
            &confirmed_failed,
            &HashSet::new(),
        ));

        let fb_with_lb = parse_controller_proxy_group_body(&serde_json::json!({
            "now": "Relay-A",
            "all": ["Relay-A", "Relay-B", PREACCEL_LB_GROUP]
        }))
        .expect("object parses");
        let lb_headless = parse_controller_proxy_group_body(&serde_json::json!({
            "all": ["Relay-A", "Relay-B"]
        }))
        .expect("object parses");
        let lb_named_ok = parse_controller_proxy_group_body(&serde_json::json!({
            "now": "Relay-A",
            "all": ["Relay-A", "Relay-B"]
        }))
        .expect("object parses");
        assert!(
            fallback_pool_coverage_incomplete(Some(&fb_with_lb), Some(&lb_bad_now)),
            "malformed non-string LB `now` must mark destination coverage incomplete"
        );
        assert!(
            fallback_pool_coverage_incomplete(Some(&fb_with_lb), Some(&lb_contradict)),
            "self-contradictory LB `now` not in `all` must mark destination coverage incomplete"
        );
        assert!(
            !fallback_pool_coverage_incomplete(Some(&fb_with_lb), Some(&lb_headless)),
            "valid headless Mihomo load-balance group (`now` absent) must be accepted as complete"
        );
        assert!(
            !fallback_pool_coverage_incomplete(Some(&fb_with_lb), Some(&lb_named_ok)),
            "valid named LB head inside `all` must be accepted as complete"
        );

        // 5e. End-to-end R10 P2 2-round evaluator checks under BOTH empty AND non-empty exit
        //     inhibition sets: malformed/contradictory nested LB MUST retain healthy pin even
        //     when exit inhibition set is empty, whereas valid headless (absent or explicit `null`
        //     `now`) and valid named LB head restore auto-fallback cleanly!
        let lb_null_now = parse_controller_proxy_group_body(&serde_json::json!({
            "now": null,
            "all": ["Relay-A", "Relay-B"]
        }))
        .expect("object parses");
        assert!(lb_null_now.now_valid);
        assert!(group_members_semantically_consistent(&lb_null_now));

        let run_nested_lb_unpin =
            |lb_info: &ControllerProxyGroupInfo, inhib: &HashSet<String>| -> PreAccelGuardDecision {
                let incomplete = fallback_pool_coverage_incomplete(Some(&fb_with_lb), Some(lb_info));
                let lb_vec: Vec<String> = if group_members_semantically_consistent(lb_info) {
                    lb_info
                        .all
                        .iter()
                        .filter(|n| !is_control_proxy_entry(n))
                        .cloned()
                        .collect()
                } else {
                    Vec::new()
                };
                let mut g = PreAccelGuardState::default();
                g.pinned_backup_by_guard = Some("Relay-B".into());
                g.last_switch_at = Some(t0 - Duration::from_secs(300));
                let mut last = PreAccelGuardDecision::Hold;
                for _ in 0..PREACCEL_GUARD_RECOVERY_ROUNDS {
                    last = g.evaluate_with_full_context(
                        &pin_snap,
                        &["Relay-A".into(), "Relay-B".into()],
                        &["Relay-A".into(), "Relay-B".into()],
                        false,
                        &lb_vec,
                        incomplete,
                        t0,
                        None,
                        true,
                        false,
                        inhib,
                    );
                }
                last
            };
        let empty_inhib = HashSet::new();
        for inhib in [&empty_inhib, &inhibited_c] {
            assert_eq!(
                run_nested_lb_unpin(&lb_bad_now, inhib),
                PreAccelGuardDecision::Hold,
                "malformed nested LB now MUST retain healthy pin regardless of inhibition set"
            );
            assert_eq!(
                run_nested_lb_unpin(&lb_contradict, inhib),
                PreAccelGuardDecision::Hold,
                "contradictory nested LB now MUST retain healthy pin regardless of inhibition set"
            );
            assert!(
                matches!(
                    run_nested_lb_unpin(&lb_headless, inhib),
                    PreAccelGuardDecision::RestoreAutoFallback { .. }
                ),
                "valid headless LB (absent `now`) MUST allow healthy restore"
            );
            assert!(
                matches!(
                    run_nested_lb_unpin(&lb_null_now, inhib),
                    PreAccelGuardDecision::RestoreAutoFallback { .. }
                ),
                "valid headless LB (explicit `null` `now`) MUST allow healthy restore"
            );
            assert!(
                matches!(
                    run_nested_lb_unpin(&lb_named_ok, inhib),
                    PreAccelGuardDecision::RestoreAutoFallback { .. }
                ),
                "valid named LB head inside `all` MUST allow healthy restore"
            );
        }

        // 6. Controller proxy JSON structural validation (R6 F):
        //    Non-object JSON -> None; malformed non-string dialer-proxy -> dialer_proxy_valid=false;
        //    absent/null/string dialer-proxy -> dialer_proxy_valid=true; malformed `all` -> all_valid=false.
        assert!(parse_controller_proxy_group_body(&serde_json::json!(["not", "an", "object"])).is_none());
        let bad_dialer = parse_controller_proxy_group_body(&serde_json::json!({
            "now": "A",
            "all": ["A", "B"],
            "dialer-proxy": 12345
        }))
        .expect("object parses");
        assert!(!bad_dialer.dialer_proxy_valid);
        assert!(bad_dialer.all_valid);

        let bad_all = parse_controller_proxy_group_body(&serde_json::json!({
            "now": "A",
            "all": ["A", 42],
            "dialer-proxy": null
        }))
        .expect("object parses");
        assert!(!bad_all.all_valid);
        assert!(bad_all.dialer_proxy_valid);
        assert!(bad_all.dialer_proxy.is_none());

        let good_empty_all = parse_controller_proxy_group_body(&serde_json::json!({
            "now": "A",
            "all": [],
            "dialer-proxy": "⚡ 国内预加速入口"
        }))
        .expect("object parses");
        assert!(good_empty_all.all_valid);
        assert!(good_empty_all.dialer_proxy_valid);
        assert_eq!(good_empty_all.dialer_proxy.as_deref(), Some("⚡ 国内预加速入口"));
    }

    #[test]
    fn partition_guard_switch_drain_targets_keeps_mild_degraded_with_unknown_rtt_in_soft_grace() {
        let mild_unknown = RelayLiveSample {
            proxy_name: "Relay-Mild-Unknown".into(),
            live_delay_ms: None,
            throughput_degraded: true,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        let collapsed_unknown = RelayLiveSample {
            proxy_name: "Relay-Collapsed-Unknown".into(),
            live_delay_ms: None,
            throughput_degraded: true,
            throughput_collapsed: true,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        let samples = vec![mild_unknown, collapsed_unknown];
        let unknown_relays: HashSet<String> = [
            "Relay-Mild-Unknown".to_string(),
            "Relay-Collapsed-Unknown".to_string(),
        ]
        .into_iter()
        .collect();
        let mut drained: HashSet<String> = [
            "Relay-Mild-Unknown".to_string(),
            "Relay-Collapsed-Unknown".to_string(),
        ]
        .into_iter()
        .collect();

        let (hard, soft) = partition_guard_switch_drain_targets(
            vec![
                "Relay-Mild-Unknown".into(),
                "Relay-Collapsed-Unknown".into(),
            ],
            &samples,
            &HashSet::new(),
            &unknown_relays,
            &mut drained,
        );
        assert_eq!(
            soft,
            vec!["Relay-Mild-Unknown".to_string()],
            "mild non-collapsed throughput degradation with Unknown RTT must stay in soft grace"
        );
        assert_eq!(
            hard,
            vec!["Relay-Collapsed-Unknown".to_string()],
            "collapsed relay must still enter hard drain even when RTT is Unknown"
        );
        assert!(!drained.contains("Relay-Mild-Unknown"));
    }

    #[test]
    fn fallback_inner_direct_escapes_deadlock_in_case1_and_case3() {
        let now = Instant::now();
        let healthy_relay = RelayLiveSample {
            proxy_name: "Relay-SH".into(),
            live_delay_ms: Some(28),
            throughput_degraded: false,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        let order = vec!["Relay-SH".to_string()];
        let empty = HashSet::new();

        // 1. Case 1 (outer DIRECT recovery) while Mihomo inner fallback is STILL DIRECT:
        //    MUST SwitchToBackup directly onto Relay-SH rather than RestoreAutoFallback into DIRECT!
        let mut g1 = PreAccelGuardState::default();
        g1.degraded_to_direct_by_guard = true;
        let snap1 = PreAccelGuardSnapshot {
            select_target: "DIRECT".into(),
            effective_relay_name: None,
            fallback_group_now: None,
            samples: vec![healthy_relay.clone()],
        };
        let d1 = g1.evaluate_with_full_context_and_inner_direct(
            &snap1,
            &order,
            &order,
            false,
            &[],
            false,
            true,
            now,
            None,
            false,
            false,
            &empty,
        );
        assert!(
            matches!(d1, PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Relay-SH"),
            "Case 1 must pin healthy relay instead of restoring into inner-DIRECT fallback, got {d1:?}"
        );

        // 2. Case 3 (outer PREACCEL_FALLBACK_GROUP, inner fallback STILL DIRECT):
        //    MUST escape DIRECT via SwitchToBackup instead of stalling forever in Hold!
        let mut g3 = PreAccelGuardState::default();
        g3.pending_degraded_direct_teardown = true;
        let snap3 = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.into(),
            effective_relay_name: None,
            fallback_group_now: None,
            samples: vec![healthy_relay],
        };
        let d3 = g3.evaluate_with_full_context_and_inner_direct(
            &snap3,
            &order,
            &order,
            false,
            &[],
            false,
            true,
            now,
            None,
            false,
            false,
            &empty,
        );
        assert!(
            matches!(d3, PreAccelGuardDecision::SwitchToBackup { ref from_target, ref to_relay, .. } if from_target == "DIRECT" && to_relay == "Relay-SH"),
            "Case 3 must escape PREACCEL_FALLBACK_GROUP -> DIRECT deadlock, got {d3:?}"
        );
    }

    #[tokio::test]
    async fn settle_restore_fallback_reverts_restore_flag_on_confirmed_direct_and_unreadable() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-restore-fourstate-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard = std::sync::Arc::new(
            catcloud_core::process_guard::JobGuard::new().expect("job guard"),
        );
        let state = AppState::new(paths, catcloud_core::models::AppConfig::default(), storage, job_guard);
        // Simulate an active core session (`core_session_id >= 1`) so transitional `session == 0`
        // slot guards do not reject pending selector queueing.
        let mut ver = state.routing_snapshot().0;
        ver.core_session_id = 1;
        let aff = HashSet::new();
        let prev_ts = Instant::now() - Duration::from_secs(300);

        // 1. ConfirmedDirect: reverts premature last_switch_was_restore & last_switch_at, sets
        //    pending_degraded_direct_teardown, keeps degraded_direct=true, returns Noop.
        let mut guard = PreAccelGuardState {
            last_switch_at: Some(Instant::now()),
            last_switch_was_restore: true,
            ..Default::default()
        };
        let out_direct = settle_restore_fallback_inner_state(
            &state,
            ver,
            &mut guard,
            PostRestoreInnerState::ConfirmedDirect,
            crate::watchdog::chain_runtime::RestorePriorDirectKind::GuardOuterDirect,
            true,
            Some(prev_ts),
            false,
            &aff,
            Instant::now(),
            0,
            0,
        )
        .await;
        assert_eq!(out_direct, PreAccelGuardTickOutcome::Noop);
        assert!(!guard.last_switch_was_restore);
        assert_eq!(guard.last_switch_at, Some(prev_ts));
        assert!(guard.pending_degraded_direct_teardown);
        assert!(state.chain_runtime.last_known_degraded_direct());
        guard.reset();
        assert!(
            !guard.pending_degraded_direct_teardown,
            "PreAccelGuardState::reset must clear pending_degraded_direct_teardown across sessions"
        );

        // 2. Unreadable: likewise reverts restore flag & queues bounded retry plan!
        let mut guard2 = PreAccelGuardState {
            last_switch_at: Some(Instant::now()),
            last_switch_was_restore: true,
            ..Default::default()
        };
        let out_unreadable = settle_restore_fallback_inner_state(
            &state,
            ver,
            &mut guard2,
            PostRestoreInnerState::Unreadable,
            crate::watchdog::chain_runtime::RestorePriorDirectKind::GuardOuterDirect,
            true,
            Some(prev_ts),
            false,
            &aff,
            Instant::now(),
            0,
            0,
        )
        .await;
        assert_eq!(out_unreadable, PreAccelGuardTickOutcome::Noop);
        assert!(!guard2.last_switch_was_restore);
        assert_eq!(guard2.last_switch_at, Some(prev_ts));
        assert!(guard2.pending_degraded_direct_teardown);
        assert_eq!(
            state.chain_runtime.pending_selector(ver.core_session_id).as_deref(),
            Some(PREACCEL_FALLBACK_GROUP)
        );
        // R7 regression (F1): LB worst-member change among still-active `{Relay-A, Relay-B}`
        // MUST NOT enqueue still-active `Relay-A` as a departed zombie target!
        let mut drained = HashSet::new();
        let lb_snap = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.into(),
            effective_relay_name: Some("Relay-B".into()),
            fallback_group_now: Some("Relay-B".into()),
            samples: vec![
                RelayLiveSample {
                    proxy_name: "Relay-A".into(),
                    live_delay_ms: Some(180),
                    e2e_blackhole: false,
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                },
                RelayLiveSample {
                    proxy_name: "Relay-B".into(),
                    live_delay_ms: Some(220),
                    e2e_blackhole: false,
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                },
            ],
        };
        let active_lb = vec!["Relay-A".to_string(), "Relay-B".to_string()];
        let (lb_targets, _) = detect_zombie_relays_to_drain_after_tick_with_context(
            Some("Relay-A"),
            &mut drained,
            &lb_snap,
            &PreAccelGuardDecision::Hold,
            &active_lb,
            &HashSet::new(),
            false,
        );
        assert!(
            !lb_targets.iter().any(|t| t == "Relay-A"),
            "still-active LB member `Relay-A` MUST NOT be targeted for zombie drain when only LB worst member changed, got {lb_targets:?}"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn r9_direct_recovery_domestic_window_rotates_on_hold_and_respects_manual_direct() {
        let all_relays: Vec<String> = (0..10).map(|i| format!("Relay-{i}")).collect();
        let mut guard = PreAccelGuardState {
            degraded_to_direct_by_guard: true,
            ..Default::default()
        };
        let now = Instant::now();
        // Tick 1 (domestic_cursor = 0): first 8 relays all time out domestically -> evaluate returns Hold.
        let win0 = select_direct_recovery_domestic_window(&all_relays, true, guard.direct_recovery_domestic_cursor);
        assert_eq!(win0, (0..8).map(|i| format!("Relay-{i}")).collect::<Vec<_>>());
        let snap0 = PreAccelGuardSnapshot {
            select_target: "DIRECT".into(),
            effective_relay_name: None,
            fallback_group_now: None,
            samples: win0
                .iter()
                .map(|name| RelayLiveSample {
                    proxy_name: name.clone(),
                    live_delay_ms: None,
                    e2e_blackhole: false,
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                })
                .collect(),
        };
        let dec0 = guard.evaluate_with_full_context_and_inner_direct(
            &snap0,
            &all_relays,
            &all_relays,
            false,
            &[],
            false,
            false,
            now,
            None,
            false,
            false,
            &HashSet::new(),
        );
        assert_eq!(dec0, PreAccelGuardDecision::Hold);
        // Simulate `Hold` domestic cursor advance (leaving E2E cursor untouched).
        guard.direct_recovery_domestic_cursor = guard.direct_recovery_domestic_cursor.wrapping_add(1);
        assert_eq!(guard.direct_recovery_domestic_cursor, 1);
        assert_eq!(guard.direct_recovery_e2e_cursor, 0);

        // Tick 2 (domestic_cursor = 1): window wraps across tail relays Relay-8 & Relay-9!
        let win1 = select_direct_recovery_domestic_window(&all_relays, true, guard.direct_recovery_domestic_cursor);
        assert!(win1.iter().any(|r| r == "Relay-8") && win1.iter().any(|r| r == "Relay-9"));
        let snap1 = PreAccelGuardSnapshot {
            select_target: "DIRECT".into(),
            effective_relay_name: None,
            fallback_group_now: None,
            samples: win1
                .iter()
                .map(|name| RelayLiveSample {
                    proxy_name: name.clone(),
                    live_delay_ms: if name == "Relay-8" || name == "Relay-9" {
                        Some(38)
                    } else {
                        None
                    },
                    e2e_blackhole: false,
                    throughput_degraded: false,
                    throughput_collapsed: false,
                    low_down_debouncing: false,
                })
                .collect(),
        };
        let dec1 = guard.evaluate_with_full_context_and_inner_direct(
            &snap1,
            &all_relays,
            &all_relays,
            false,
            &[],
            false,
            false,
            now + Duration::from_secs(125),
            None,
            false,
            false,
            &HashSet::new(),
        );
        assert!(
            matches!(
                dec1,
                PreAccelGuardDecision::RestoreAutoFallback { ref recovered_relay, .. }
                    if recovered_relay == "Relay-8" || recovered_relay == "Relay-9"
            ),
            "Tick 2 MUST escape DIRECT via rotated tail relay, got {dec1:?}"
        );
        // Also verify faulty `fallback_group_now` head picks `SwitchToBackup` onto rotated tail.
        let mut guard_sw = PreAccelGuardState {
            degraded_to_direct_by_guard: true,
            direct_recovery_domestic_cursor: 1,
            ..Default::default()
        };
        let snap1_faulty_head = PreAccelGuardSnapshot {
            fallback_group_now: Some("Relay-0".into()),
            ..snap1
        };
        let dec1_switch = guard_sw.evaluate_with_full_context_and_inner_direct(
            &snap1_faulty_head,
            &all_relays,
            &all_relays,
            false,
            &[],
            false,
            false,
            now + Duration::from_secs(125),
            None,
            false,
            false,
            &HashSet::new(),
        );
        assert!(
            matches!(
                dec1_switch,
                PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. }
                    if to_relay == "Relay-8" || to_relay == "Relay-9"
            ),
            "Tick 2 with faulty fallback head MUST SwitchToBackup onto rotated tail relay, got {dec1_switch:?}"
        );

        // Explicit manual DIRECT (`in_direct_recovery_sampling == false`) MUST NOT rotate window.
        let manual_win = select_direct_recovery_domestic_window(&all_relays, false, 3);
        assert_eq!(manual_win, (0..8).map(|i| format!("Relay-{i}")).collect::<Vec<_>>());
    }

    #[test]
    fn r9_degrade_to_direct_unknown_affinity_does_not_precache_concrete_relays() {
        let mut real_drained = HashSet::new();
        let snap_fault = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.into(),
            effective_relay_name: Some("Relay-Dead".into()),
            fallback_group_now: Some("Relay-Dead".into()),
            samples: vec![RelayLiveSample {
                proxy_name: "Relay-Dead".into(),
                live_delay_ms: None,
                e2e_blackhole: false,
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
            }],
        };
        // Tick 1: affinity protection domain unknown -> DegradeToDirect runs detection against a
        // scratch clone so `real_drained` is NOT pre-populated with `Relay-Dead`.
        let mut scratch_drained = real_drained.clone();
        let dec_degrade = PreAccelGuardDecision::DegradeToDirect {
            from_target: "Relay-Dead".into(),
            reason: "全池中转不可达".into(),
        };
        let (targets1, _) = detect_zombie_relays_to_drain_after_tick_with_context(
            Some("Relay-Dead"),
            &mut scratch_drained,
            &snap_fault,
            &dec_degrade,
            &[],
            &HashSet::new(),
            false,
        );
        assert!(targets1.iter().any(|r| r == "Relay-Dead"));
        assert!(
            !real_drained.contains("Relay-Dead"),
            "unknown affinity DegradeToDirect MUST NOT cache concrete Relay-Dead in real drained set"
        );

        // Tick 2: affinity query recovers while `Relay-Dead` is still faulty on DIRECT Hold ->
        // safety net MUST still pick `Relay-Dead` to sweep broken affinity connections!
        let snap_hold = PreAccelGuardSnapshot {
            select_target: "DIRECT".into(),
            effective_relay_name: None,
            fallback_group_now: None,
            samples: vec![RelayLiveSample {
                proxy_name: "Relay-Dead".into(),
                live_delay_ms: None,
                e2e_blackhole: false,
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
            }],
        };
        let (targets2, _) = detect_zombie_relays_to_drain_after_tick_with_context(
            None,
            &mut real_drained,
            &snap_hold,
            &PreAccelGuardDecision::Hold,
            &[],
            &HashSet::new(),
            false,
        );
        assert!(
            targets2.iter().any(|r| r == "Relay-Dead"),
            "once affinity recovers, Relay-Dead MUST remain eligible for full-scope sweep; got {targets2:?}"
        );
    }

    #[tokio::test]
    async fn r9_drain_aba_transition_unchanged_sets_sticky_abort_without_settling() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let body_conns = serde_json::json!({
            "downloadTotal": 0,
            "uploadTotal": 0,
            "connections": [{
                "id": "z-1",
                "upload": 100,
                "download": 200,
                "start": "",
                "chains": ["Relay-Faulty", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP, "TW-01", "AI"],
                "rule": "MATCH",
                "rulePayload": "",
                "metadata": {"network":"tcp","type":"TUN","sourceIP":"198.18.0.1","sourcePort":"51000","destinationIP":"198.51.100.1","destinationPort":"443","host":"example.com","process":"app.exe","processPath":""}
            }],
            "memory": 0
        })
        .to_string();

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r9_aba_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let mut raw_state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            Arc::clone(&job_guard),
        );
        raw_state.adapter = Arc::new(
            catcloud_core::core_adapter::MihomoAdapter::with_controller_endpoint(
                job_guard,
                "127.0.0.1",
                port,
                "secret-r9",
            )
            .expect("adapter"),
        );
        let state = Arc::new(raw_state);
        let version = state.publish_test_routing_version();
        let st_srv = Arc::clone(&state);
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count_srv = Arc::clone(&accept_count);
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept /connections");
            accept_count_srv.fetch_add(1, Ordering::SeqCst);

            // Drain full HTTP request headers until `\r\n\r\n` to prevent Windows loopback RST (10054).
            let mut req_buf = Vec::with_capacity(512);
            let mut tmp = [0u8; 256];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&tmp[..n]);
                        if req_buf.len() >= 8192 {
                            break;
                        }
                    }
                }
            }

            // Hold `transitioning = true` deterministically across pass-1 evaluation until notified.
            st_srv.set_test_routing_transitioning(true);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_conns.len(),
                body_conns
            );
            sock.write_all(resp.as_bytes()).await.expect("write /connections");
            let _ = sock.shutdown().await;

            // Deterministically complete `RoutingUpdate::Unchanged` (`transitioning -> false`)
            // only after pass-1 sticky abort has been observed, without any wall-clock sleep race.
            let _ = release_rx.await;
            st_srv.set_test_routing_transitioning(false);
        });

        let hard_dead: HashMap<String, Option<Instant>> = HashMap::new();
        let outcome = drain_guard_zombie_connections_for_faulty_relays(
            &state,
            &["Relay-Faulty".to_string()],
            Some("Relay-Keep"),
            &HashSet::new(),
            "r9-aba-test",
            false,
            true, // `always_second_pass = true`: proves sticky abort skips pass 2!
            &[],
            Some((version, &hard_dead)),
            None,
            None,
        )
        .await;

        // Prove pass 1 genuinely observed mid-flight `transitioning == true` (never degenerated into R10).
        assert!(
            !state.is_routing_version(version),
            "pass 1 must observe in-flight transitioning == true before Unchanged completion"
        );
        let _ = release_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .expect("mock server join timeout")
            .expect("mock server task");

        assert!(
            state.is_routing_version(version),
            "simulated RoutingUpdate::Unchanged must restore exact TopologyVersion"
        );
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "sticky pass-1 version_aborted MUST prevent pass 2 even with always_second_pass = true"
        );
        assert!(
            outcome.aborted_by_version_or_shutdown,
            "transient VersionInvalid during pass 1 MUST set sticky aborted_by_version_or_shutdown even under Unchanged ABA"
        );
        assert!(
            outcome.settled_concrete_relays.is_empty(),
            "aborted drain MUST NOT report Relay-Faulty as settled"
        );
        assert_eq!(outcome.closed, 0);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn r10_guard_ownership_seq_protects_newer_direct_and_respects_newer_manual_clear() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r10_ownership_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = std::sync::Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );
        let ver1 = state.publish_test_routing_version();
        // 1. Earlier user selection emits a delayed clear-pin request in session 1.
        state.request_preaccel_guard_clear_pin();
        let (old_seq, old_sid) = state.take_preaccel_guard_clear_pin().expect("clear req");
        assert_eq!(old_sid, ver1.core_session_id);

        // 2. Same-session newer automatic DIRECT commitment gets a strictly larger ownership seq.
        let same_sess_auto_seq = state.next_preaccel_guard_ownership_seq();
        assert!(same_sess_auto_seq > old_seq);
        assert!(
            !should_clear_guard_local_ownership(old_seq, old_sid, same_sess_auto_seq, ver1.core_session_id),
            "delayed same-session clear_pin MUST NOT wipe newer automatic DIRECT ownership"
        );

        // 3. Cross-session newer automatic DIRECT commitment (session 2) is also immune to session 1 clear.
        let ver2 = state.publish_test_routing_version();
        assert!(ver2.core_session_id > ver1.core_session_id);
        let next_sess_auto_seq = state.next_preaccel_guard_ownership_seq();
        assert!(
            !should_clear_guard_local_ownership(old_seq, old_sid, next_sess_auto_seq, ver2.core_session_id),
            "delayed older-session clear_pin MUST NOT wipe newer session's automatic DIRECT ownership"
        );

        // 4. Genuine newer manual selection in session 2 receives a higher sequence and clears cleanly,
        //    AND `has_pending_preaccel_guard_clear_pin_after(tick_start)` blocks stale guard commits.
        let tick_start = state.current_preaccel_guard_ownership_seq();
        state.request_preaccel_guard_clear_pin();
        assert!(
            state.has_pending_preaccel_guard_clear_pin_after(tick_start),
            "concurrent manual selection MUST abort older guard commit before writing controller"
        );
        let (new_seq, new_sid) = state.take_preaccel_guard_clear_pin().expect("newer req");
        assert!(
            should_clear_guard_local_ownership(new_seq, new_sid, next_sess_auto_seq, ver2.core_session_id),
            "genuine newer manual selection MUST take precedence and clear guard ownership"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn r10_drain_detects_complete_unchanged_transition_strictly_between_point_checks() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let empty_conns = serde_json::json!({
            "downloadTotal": 0,
            "uploadTotal": 0,
            "connections": [],
            "memory": 0
        })
        .to_string();

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r10_tseq_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let mut raw_state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            Arc::clone(&job_guard),
        );
        raw_state.adapter = Arc::new(
            catcloud_core::core_adapter::MihomoAdapter::with_controller_endpoint(
                job_guard,
                "127.0.0.1",
                port,
                "secret-r10",
            )
            .expect("adapter"),
        );
        let state = Arc::new(raw_state);
        let version = state.publish_test_routing_version();
        let st_srv = Arc::clone(&state);

        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                // Complete transition (`true -> false`, Unchanged) strictly INSIDE `list_connections`
                // BEFORE returning, so EVERY point-in-time `is_routing_version(version)` sees `true`!
                st_srv.set_test_routing_transitioning(true);
                st_srv.set_test_routing_transitioning(false);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    empty_conns.len(),
                    empty_conns
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let hard_dead: HashMap<String, Option<Instant>> = HashMap::new();
        let outcome = drain_guard_zombie_connections_for_faulty_relays(
            &state,
            &["Relay-Faulty".to_string()],
            Some("Relay-Keep"),
            &HashSet::new(),
            "r10-transition-seq-test",
            false,
            false,
            &[],
            Some((version, &hard_dead)),
            None,
            None,
        )
        .await;
        srv.abort();
        assert!(state.is_routing_version(version));
        assert!(
            outcome.aborted_by_version_or_shutdown,
            "monotonic routing_transition_seq MUST catch complete Unchanged transition between point checks"
        );
        assert!(
            outcome.settled_concrete_relays.is_empty(),
            "empty sweep crossing a transition MUST NOT mark Relay-Faulty settled"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn r11_reconcile_selector_manual_supersede_and_name_mismatch_never_claim_ownership_or_rebuild_grace() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let current_now = Arc::new(Mutex::new("DIRECT".to_string()));
        let now_srv = Arc::clone(&current_now);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let now_val = now_srv.lock().unwrap().clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let body = serde_json::json!({
                        "name": PREACCEL_SELECT_GROUP,
                        "now": now_val,
                        "all": [PREACCEL_FALLBACK_GROUP, "Relay-X", "Relay-B", "Relay-C", "DIRECT"]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r11_reconcile_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );
        let ver = state.publish_test_routing_version();
        let sid = ver.core_session_id;
        let http_client = reqwest::Client::new();
        let controller = cross_cloud::Controller {
            client: &http_client,
            host: "127.0.0.1",
            port,
            secret: "secret-r11",
        };
        let mut guard = PreAccelGuardState::default();

        // Scenario 1: Same-session stale PendingSelectorPlan superseded by newer manual selection
        // (`clear_pin` + cleared graces) while controller reads `Relay-C` (or `DIRECT`).
        // Must NEVER reconstruct revoked 30m grace, claim DIRECT/pin ownership, or mint higher seq!
        *current_now.lock().unwrap() = "Relay-C".to_string();
        let plan_origin_seq = state.current_preaccel_guard_ownership_seq();
        let gid = state
            .reserve_preaccel_smooth_return_grace(sid, "Relay-B".to_string(), "Relay-X".to_string())
            .expect("reserve grace");
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            "Relay-X",
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: plan_origin_seq,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: vec![crate::watchdog::chain_runtime::OwnedPendingGrace {
                    departed_relay_name: "Relay-B".to_string(),
                    grace_id: gid,
                    is_soft_degraded_failover: false,
                    dial_fingerprint: None,
                }],
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        // Simulate newer explicit manual selection clearing graces and consuming clear_pin first.
        state.clear_preaccel_smooth_return_grace();
        state.request_preaccel_guard_clear_pin();
        let (manual_seq, _) = state.take_preaccel_guard_clear_pin().expect("clear pin");
        guard.ownership_seq = manual_seq;
        guard.ownership_session_id = sid;
        let resolved = reconcile_selector(&state, controller, &mut guard, "Relay-X").await;
        assert!(resolved);
        assert!(!guard.degraded_to_direct_by_guard);
        assert!(guard.pinned_backup_by_guard.is_none());
        assert_eq!(guard.ownership_seq, manual_seq);
        assert!(
            state
                .snapshot_active_preaccel_smooth_return_graces(sid, Instant::now())
                .is_empty(),
            "superseded plan MUST NOT reconstruct revoked 30m grace for Relay-B -> Relay-C"
        );

        // Scenario 2: Unsuperseded plan expected `Relay-X`, but controller actually shows external
        // manual `DIRECT` (`name != expected`). Must NEVER claim `degraded_to_direct_by_guard` or
        // mint a higher ownership_seq, and unrelated existing confirmed grace stays intact!
        *current_now.lock().unwrap() = "DIRECT".to_string();
        let unrelated_gid = state
            .record_preaccel_smooth_return_grace(sid, "Relay-Unrelated".to_string(), "Relay-Z".to_string())
            .expect("unrelated grace");
        let seq_before_mismatch = state.current_preaccel_guard_ownership_seq();
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            "Relay-X",
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: seq_before_mismatch,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        let guard_seq_before = guard.ownership_seq;
        let resolved2 = reconcile_selector(&state, controller, &mut guard, "Relay-X").await;
        assert!(resolved2);
        assert!(
            !guard.degraded_to_direct_by_guard,
            "name == DIRECT != expected MUST NOT claim automatic DIRECT ownership"
        );
        assert!(guard.pinned_backup_by_guard.is_none());
        assert_eq!(guard.ownership_seq, guard_seq_before);
        assert!(
            state
                .snapshot_active_preaccel_smooth_return_graces(sid, Instant::now())
                .iter()
                .any(|g| g.id == unrelated_gid),
            "unexpected external DIRECT landing MUST NOT wipe unrelated confirmed graces"
        );

        // Scenario 3: Genuine guard DIRECT degradation (`name == expected == "DIRECT"` and not
        // superseded) DOES claim `degraded_to_direct_by_guard` and mints a strictly higher seq.
        let seq_for_direct = state.current_preaccel_guard_ownership_seq();
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            "DIRECT",
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: seq_for_direct,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        let resolved3 = reconcile_selector(&state, controller, &mut guard, "DIRECT").await;
        srv.abort();
        assert!(resolved3);
        assert!(guard.degraded_to_direct_by_guard);
        assert!(guard.ownership_seq > guard_seq_before);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn r11_emergency_pinned_backup_and_delayed_clear_pin_monotonic_invariants() {
        use std::sync::Arc;
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r11_em_seq_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );
        let ver = state.publish_test_routing_version();
        let sid = ver.core_session_id;

        // 1. Emergency backup handoff records its origin ownership seq; a newer manual selection
        //    (even for the SAME relay name, already consumed from the clear_pin slot!) advances
        //    `last_manual_clear_pin_seq() > em_origin_seq`, rejecting stale emergency takeover.
        let em_origin_seq = state.current_preaccel_guard_ownership_seq();
        state.chain_runtime.record_emergency_pinned_backup_with_seq(
            sid,
            em_origin_seq,
            "Relay-B".to_string(),
            "Relay-A".to_string(),
        );
        state.request_preaccel_guard_clear_pin();
        let (manual_seq, _) = state.take_preaccel_guard_clear_pin().expect("clear pin");
        let (handoff_id1, peek_seq, peek_backup, _) = state
            .chain_runtime
            .peek_emergency_pinned_backup_with_seq(sid)
            .expect("peek handoff");
        assert!(handoff_id1 > 0);
        assert_eq!(peek_seq, em_origin_seq);
        assert_eq!(peek_backup, "Relay-B");
        assert!(
            state.last_manual_clear_pin_seq() > peek_seq,
            "consumed newer manual selection MUST still supersede stale emergency handoff"
        );
        assert_eq!(state.last_manual_clear_pin_seq(), manual_seq);

        // Same-name newer emergency handoff gets a distinct `handoff_id`; clearing by old
        // `handoff_id1` MUST NOT accidentally delete the newer replacement handoff!
        let newer_em_seq = state.current_preaccel_guard_ownership_seq();
        state.chain_runtime.record_emergency_pinned_backup_with_seq(
            sid,
            newer_em_seq,
            "Relay-B".to_string(),
            "Relay-C".to_string(),
        );
        state
            .chain_runtime
            .clear_emergency_pinned_backup_by_id(sid, handoff_id1);
        let (handoff_id2, peek_seq2, peek_backup2, peek_dep2) = state
            .chain_runtime
            .peek_emergency_pinned_backup_with_seq(sid)
            .expect("newer same-name handoff MUST survive stale handoff_id clear");
        assert!(handoff_id2 > handoff_id1);
        assert_eq!(peek_seq2, newer_em_seq);
        assert_eq!(peek_backup2, "Relay-B");
        assert_eq!(peek_dep2, "Relay-C");

        // 2. Comparing against single-threaded `guard_baseline` catches concurrent manual selection
        //    even after another thread already advanced the global ownership seq!
        let guard_baseline = manual_seq;
        state.request_preaccel_guard_clear_pin();
        assert!(
            state.has_pending_preaccel_guard_clear_pin_after(guard_baseline),
            "single-threaded guard baseline MUST detect concurrent manual selection"
        );

        // 3. Delayed older same-session clear_pin MUST NOT clear newer automatic DIRECT ownership
        //    OR shared `owed_degraded_direct_teardown` written by control plane AFTER clear_pin!
        let (old_clear_seq, old_clear_sid) = state.take_preaccel_guard_clear_pin().expect("old");
        let ctrl_debt_seq = state.next_preaccel_guard_ownership_seq();
        assert!(ctrl_debt_seq > old_clear_seq);
        state
            .chain_runtime
            .mark_owed_degraded_direct_teardown_with_seq(sid, ctrl_debt_seq);
        state
            .chain_runtime
            .clear_owed_degraded_direct_teardown_up_to_seq(old_clear_sid, old_clear_seq);
        assert!(
            state.chain_runtime.has_owed_degraded_direct_teardown(sid),
            "delayed earlier same-session clear_pin MUST NOT wipe newer control-plane DIRECT teardown debt"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn r12_guard_reset_preserves_manual_watermark_and_allows_subsequent_failover() {
        use std::sync::Arc;
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r12_reset_wm_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );
        let ver = state.publish_test_routing_version();
        let sid = ver.core_session_id;
        let mut guard = PreAccelGuardState {
            pinned_backup_by_guard: Some("Relay-Old".to_string()),
            degraded_to_direct_by_guard: true,
            ..Default::default()
        };

        // 1. User makes an explicit manual selection; watchdog consumes clear_pin.
        state.request_preaccel_guard_clear_pin();
        let (m1, sid1) = state.take_preaccel_guard_clear_pin().expect("clear 1");
        assert!(should_clear_guard_local_ownership(
            m1,
            sid1,
            guard.ownership_seq,
            guard.ownership_session_id
        ));
        guard.ownership_seq = m1;
        guard.ownership_session_id = sid1;
        guard.pinned_backup_by_guard = None;
        guard.degraded_to_direct_by_guard = false;

        // 2. Transient controller disconnect / Direct mode / preaccel toggle calls `guard.reset()`.
        //    Route ownership clears, yet `ownership_seq` MUST remain >= m1 so subsequent genuine
        //    automatic failovers are NOT permanently starved!
        guard.reset();
        assert!(guard.pinned_backup_by_guard.is_none());
        assert!(!guard.degraded_to_direct_by_guard);
        assert_eq!(guard.ownership_seq, m1);
        assert!(
            !state.has_pending_preaccel_guard_clear_pin_after(guard.ownership_seq),
            "guard.reset() MUST NOT starve future automatic failovers after a consumed manual selection"
        );

        // 3. A genuinely NEW manual selection mid-sampling STILL blocks stale guard writes!
        let baseline_at_sample_start = guard.ownership_seq;
        state.request_preaccel_guard_clear_pin();
        assert!(
            state.has_pending_preaccel_guard_clear_pin_after(baseline_at_sample_start),
            "new mid-sampling manual selection MUST still block stale guard commit"
        );
        let _ = sid;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn r12_landed_other_unowned_plan_and_cross_manual_merge_and_inner_unreadable_expiry() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        // mode: "direct", "manual_single", or "fallback_inner_500"
        let mode = Arc::new(Mutex::new("direct".to_string()));
        let mode_srv = Arc::clone(&mode);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cur_mode = mode_srv.lock().unwrap().clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or_default();
                    let is_select = first.contains(PREACCEL_SELECT_GROUP)
                        || first.contains("%E5%9B%BD%E5%86%85")
                        || first.contains("%e5%9b%bd%e5%86%85");
                    let resp = match cur_mode.as_str() {
                        "direct" => {
                            let body = serde_json::json!({
                                "name": PREACCEL_SELECT_GROUP,
                                "now": "DIRECT",
                                "all": [PREACCEL_FALLBACK_GROUP, "Relay-B", "Relay-Manual", "DIRECT"]
                            })
                            .to_string();
                            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
                        }
                        "manual_single" => {
                            let body = serde_json::json!({
                                "name": PREACCEL_SELECT_GROUP,
                                "now": "Relay-Manual",
                                "all": [PREACCEL_FALLBACK_GROUP, "Relay-B", "Relay-Manual", "DIRECT"]
                            })
                            .to_string();
                            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
                        }
                        _ => {
                            if is_select {
                                let body = serde_json::json!({
                                    "name": PREACCEL_SELECT_GROUP,
                                    "now": PREACCEL_FALLBACK_GROUP,
                                    "all": [PREACCEL_FALLBACK_GROUP, "Relay-B", "DIRECT"]
                                })
                                .to_string();
                                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
                            } else {
                                // Inner fallback returns 500 -> PostRestoreInnerState::Unreadable
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                            }
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r12_p1_suite_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );
        let ver = state.publish_test_routing_version();
        let sid = ver.core_session_id;
        let http_client = reqwest::Client::new();
        let controller = cross_cloud::Controller {
            client: &http_client,
            host: "127.0.0.1",
            port,
            secret: "secret-r12",
        };
        let mut guard = PreAccelGuardState::default();

        // Test A (P1-2): `CtrlUnownedSettlement` (from `LandedOther`) with external `DIRECT` or
        // external single `Relay-Manual` MUST NEVER claim ownership, mint seq, or wipe unrelated grace!
        let unrelated_gid = state
            .record_preaccel_smooth_return_grace(sid, "Relay-Keep".to_string(), "Relay-B".to_string())
            .expect("unrelated grace");
        let seq_a = state.current_preaccel_guard_ownership_seq();
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            "DIRECT",
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlUnownedSettlement,
                origin_ownership_seq: seq_a,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        assert!(reconcile_selector(&state, controller, &mut guard, "DIRECT").await);
        assert!(!guard.degraded_to_direct_by_guard);
        assert!(guard.pinned_backup_by_guard.is_none());
        assert_eq!(guard.ownership_seq, 0);
        assert!(
            state
                .snapshot_active_preaccel_smooth_return_graces(sid, Instant::now())
                .iter()
                .any(|g| g.id == unrelated_gid),
            "CtrlUnownedSettlement MUST NOT wipe unrelated confirmed graces even when outer is DIRECT"
        );

        *mode.lock().unwrap() = "manual_single".to_string();
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            "Relay-Manual",
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlUnownedSettlement,
                origin_ownership_seq: seq_a,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        assert!(reconcile_selector(&state, controller, &mut guard, "Relay-Manual").await);
        assert!(guard.pinned_backup_by_guard.is_none());
        assert_eq!(guard.ownership_seq, 0);

        // Test B (P1-3): Same-session plan merge across a manual-selection boundary MUST NOT
        // launder pre-manual grace `Relay-A` into a post-manual plan, while preserving P1's own grace!
        let p0_seq = state.current_preaccel_guard_ownership_seq();
        let gid_a = state
            .reserve_preaccel_smooth_return_grace(sid, "Relay-A".to_string(), "Relay-B".to_string())
            .expect("gid a");
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: p0_seq,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: vec![crate::watchdog::chain_runtime::OwnedPendingGrace {
                    departed_relay_name: "Relay-A".to_string(),
                    grace_id: gid_a,
                    is_soft_degraded_failover: false,
                    dial_fingerprint: None,
                }],
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: true,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        // Explicit user manual selection clears graces and advances manual watermark!
        state.clear_preaccel_smooth_return_grace();
        state.request_preaccel_guard_clear_pin();
        let (manual_wm, _) = state.take_preaccel_guard_clear_pin().expect("clear");
        guard.ownership_seq = manual_wm;
        guard.ownership_session_id = sid;
        // Subsequent post-manual plan P1 in the SAME session carries its own grace `gid_b`:
        let gid_b = state
            .reserve_preaccel_soft_failover_grace(sid, "Relay-D".to_string(), PREACCEL_FALLBACK_GROUP.to_string())
            .expect("gid b");
        let (_, superseded) = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: manual_wm,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: vec![crate::watchdog::chain_runtime::OwnedPendingGrace {
                    departed_relay_name: "Relay-D".to_string(),
                    grace_id: gid_b,
                    is_soft_degraded_failover: true,
                    dial_fingerprint: None,
                }],
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        assert!(
            superseded.contains(&gid_a),
            "pre-manual grace MUST be dropped & returned as superseded across manual boundary"
        );
        let merged_after_manual = state
            .chain_runtime
            .resolve_selector_with_plan(sid, PREACCEL_FALLBACK_GROUP)
            .expect("p1");
        assert_eq!(merged_after_manual.owned_graces.len(), 1);
        assert_eq!(merged_after_manual.owned_graces[0].grace_id, gid_b);
        assert!(!merged_after_manual.owed_direct_teardown);

        // Same-epoch merge (no manual selection in between) STILL preserves both graces!
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            PREACCEL_FALLBACK_GROUP,
            merged_after_manual,
        );
        let gid_e = state
            .reserve_preaccel_soft_failover_grace(sid, "Relay-E".to_string(), PREACCEL_FALLBACK_GROUP.to_string())
            .expect("gid e");
        let (_, sup_same) = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: manual_wm,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: vec![crate::watchdog::chain_runtime::OwnedPendingGrace {
                    departed_relay_name: "Relay-E".to_string(),
                    grace_id: gid_e,
                    is_soft_degraded_failover: true,
                    dial_fingerprint: None,
                }],
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        assert!(sup_same.is_empty());
        let merged_same = state
            .chain_runtime
            .resolve_selector_with_plan(sid, PREACCEL_FALLBACK_GROUP)
            .expect("same epoch");
        assert_eq!(merged_same.owned_graces.len(), 2);

        // Test C (P1-4): Outer fallback readable + inner 500 Unreadable hitting 3-attempt expiry
        // MUST check manual supersede and NEVER resurrect superseded DIRECT debt or hard-drain debt!
        *mode.lock().unwrap() = "fallback_inner_500".to_string();
        let pre_inner_seq = state.current_preaccel_guard_ownership_seq();
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::GuardRestore,
                origin_ownership_seq: pre_inner_seq,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: vec![crate::watchdog::chain_runtime::PendingHardDrainEntry {
                    relay_name: "Relay-StaleHard".to_string(),
                    was_active_before: true,
                    observed_at: Instant::now(),
                    dial_fingerprint: None,
                }],
                restore_prior_direct:
                    crate::watchdog::chain_runtime::RestorePriorDirectKind::GuardOuterDirect,
                owed_direct_teardown: true,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        // Newer manual selection supersedes the stale GuardRestore plan!
        state.request_preaccel_guard_clear_pin();
        let (m2, _) = state.take_preaccel_guard_clear_pin().expect("clear 2");
        guard.ownership_seq = m2;
        guard.pending_degraded_direct_teardown = false;
        state
            .chain_runtime
            .clear_owed_degraded_direct_teardown_up_to_seq(sid, m2);
        // Run 3 unreadable inner attempts to trigger bounded expiration release:
        assert!(!reconcile_selector(&state, controller, &mut guard, PREACCEL_FALLBACK_GROUP).await);
        assert!(!reconcile_selector(&state, controller, &mut guard, PREACCEL_FALLBACK_GROUP).await);
        assert!(reconcile_selector(&state, controller, &mut guard, PREACCEL_FALLBACK_GROUP).await);
        assert!(
            !guard.pending_degraded_direct_teardown,
            "superseded inner-unreadable expired plan MUST NOT resurrect local DIRECT debt"
        );
        assert!(
            !state.chain_runtime.has_owed_degraded_direct_teardown(sid),
            "superseded inner-unreadable expired plan MUST NOT resurrect shared DIRECT debt"
        );
        assert!(
            state.chain_runtime.take_deferred_hard_drain_debt(sid).is_none(),
            "superseded inner-unreadable expired plan MUST NOT enqueue stale hard-drain debt"
        );

        // Contrast: genuine NON-superseded inner-unreadable expired plan DOES preserve DIRECT debt!
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::GuardRestore,
                origin_ownership_seq: m2,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct:
                    crate::watchdog::chain_runtime::RestorePriorDirectKind::GuardOuterDirect,
                owed_direct_teardown: true,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        assert!(!reconcile_selector(&state, controller, &mut guard, PREACCEL_FALLBACK_GROUP).await);
        assert!(!reconcile_selector(&state, controller, &mut guard, PREACCEL_FALLBACK_GROUP).await);
        assert!(reconcile_selector(&state, controller, &mut guard, PREACCEL_FALLBACK_GROUP).await);
        assert!(guard.pending_degraded_direct_teardown);
        assert!(state.chain_runtime.has_owed_degraded_direct_teardown(sid));

        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn r12_routing_transition_seq_if_current_and_drain_after_switch_abort_preserves_grace() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r12_tseq_abort_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let mut raw_state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            Arc::clone(&job_guard),
        );
        raw_state.adapter = Arc::new(
            catcloud_core::core_adapter::MihomoAdapter::with_controller_endpoint(
                job_guard,
                "127.0.0.1",
                port,
                "secret-r12-tseq",
            )
            .expect("adapter"),
        );
        let state = Arc::new(raw_state);
        let ver = state.publish_test_routing_version();
        let sid = ver.core_session_id;

        // 1. In-flight transition MUST fail `routing_transition_seq_if_current` atomically.
        state.set_test_routing_transitioning(true);
        assert!(
            state.routing_transition_seq_if_current(ver).is_none(),
            "in-flight transition MUST NOT issue a valid start transition seq"
        );
        state.set_test_routing_transitioning(false);
        let start_tseq = state
            .routing_transition_seq_if_current(ver)
            .expect("valid when idle");
        assert!(state.is_routing_version_with_transition_seq(ver, start_tseq));

        // 2. When `cached_runtime.running == false`, BOTH `is_routing_version_with_transition_seq`
        //    and `routing_transition_seq_if_current` MUST return false/None!
        {
            let mut rt = state.cached_runtime.write().unwrap();
            rt.running = false;
        }
        assert!(state.routing_transition_seq_if_current(ver).is_none());
        assert!(!state.is_routing_version_with_transition_seq(ver, start_tseq));
        {
            let mut rt = state.cached_runtime.write().unwrap();
            rt.running = true;
        }

        // 3. `drain_after_switch` experiencing a complete `Unchanged` transition between checks
        //    MUST report `aborted == true` even with `closed == 0` so outer grace stays intact!
        let grace_gid = state
            .record_preaccel_smooth_return_grace(sid, "Relay-Old".to_string(), "Relay-New".to_string())
            .expect("grace");
        let st_srv = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st_inner = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or_default();
                    let body = if first.contains("/connections") {
                        // Complete Unchanged transition inside `list_connections`!
                        st_inner.set_test_routing_transitioning(true);
                        st_inner.set_test_routing_transitioning(false);
                        serde_json::json!({
                            "downloadTotal": 0,
                            "uploadTotal": 0,
                            "connections": [],
                            "memory": 0
                        })
                        .to_string()
                    } else {
                        serde_json::json!({
                            "name": PREACCEL_SELECT_GROUP,
                            "now": "Relay-New",
                            "all": [PREACCEL_FALLBACK_GROUP, "Relay-Old", "Relay-New", "DIRECT"]
                        })
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let http_client = reqwest::Client::new();
        let controller = cross_cloud::Controller {
            client: &http_client,
            host: "127.0.0.1",
            port,
            secret: "secret-r12-tseq",
        };
        let frozen = old_sessions::FrozenGlobal::default();
        let res = frozen
            .drain_after_switch(
                &state,
                controller,
                ver,
                Some(start_tseq),
                "Relay-Old",
                "Relay-New",
                chrono::Utc::now(),
            )
            .await;
        srv.abort();
        assert_eq!(res.closed, 0);
        assert!(
            res.aborted,
            "complete Unchanged transition inside drain_after_switch MUST report aborted=true"
        );
        // Because `res.aborted == true`, outer caller MUST NOT retire Relay-Old's confirmed grace!
        if !res.aborted && state.is_routing_version_with_transition_seq(ver, start_tseq) {
            state.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                sid,
                &["Relay-Old".to_string()],
                Instant::now(),
            );
        }
        assert!(
            state
                .snapshot_active_preaccel_smooth_return_graces(sid, Instant::now())
                .iter()
                .any(|g| g.id == grace_gid),
            "departed relay's confirmed grace MUST survive an aborted post-switch drain"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn r13_post_manual_handoff_and_plan_preserved_when_guard_has_unapplied_clear_pin() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let current_now = Arc::new(Mutex::new("Relay-B".to_string()));
        let now_srv = Arc::clone(&current_now);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let now_val = now_srv.lock().unwrap().clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let body = serde_json::json!({
                        "name": PREACCEL_SELECT_GROUP,
                        "now": now_val,
                        "all": [PREACCEL_FALLBACK_GROUP, "Relay-A", "Relay-B", "Relay-C", "DIRECT"]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r13_post_manual_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );
        let ver = state.publish_test_routing_version();
        let sid = ver.core_session_id;
        let http_client = reqwest::Client::new();
        let controller = cross_cloud::Controller {
            client: &http_client,
            host: "127.0.0.1",
            port,
            secret: "secret-r13",
        };

        // Direction 1 (R12 P1): Guard saw empty clear_pin at `G = 0`, paused; user performed manual
        // selection M = 1 (still unconsumed in clear slot!); THEN control plane created a valid
        // post-manual plan at `Q = M = 1` protecting departed Relay-A (`gid_new`).
        // Calling real `reconcile_selector` with lagging `guard.ownership_seq == 0` MUST drain M
        // onto `guard` first and CONFIRM Relay-A's post-manual protection instead of revoking it!
        let mut guard = PreAccelGuardState {
            pinned_backup_by_guard: Some("Relay-OldStalePin".to_string()),
            ownership_seq: 0,
            ownership_session_id: sid,
            ..Default::default()
        };
        // Manual selection M happens while guard still has `ownership_seq = 0`:
        state.request_preaccel_guard_clear_pin();
        let m_seq = state.last_manual_clear_pin_seq();
        assert!(m_seq > guard.ownership_seq);
        // Post-manual control-plane operation creates valid soft grace & PendingSelectorPlan at Q = m_seq:
        let gid_new = state
            .reserve_preaccel_soft_failover_grace(sid, "Relay-A".to_string(), "Relay-B".to_string())
            .expect("reserve post-manual grace");
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            "Relay-B",
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: m_seq,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: vec![crate::watchdog::chain_runtime::OwnedPendingGrace {
                    departed_relay_name: "Relay-A".to_string(),
                    grace_id: gid_new,
                    is_soft_degraded_failover: true,
                    dial_fingerprint: None,
                }],
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        // Guard resumes with UNAPPLIED M (`guard.ownership_seq == 0`)!
        assert!(reconcile_selector(&state, controller, &mut guard, "Relay-B").await);
        assert_eq!(
            guard.pinned_backup_by_guard.as_deref(),
            Some("Relay-B"),
            "valid post-manual CtrlReload emergency pin MUST be claimed even when guard had unapplied M"
        );
        assert!(guard.ownership_seq > m_seq);
        assert!(
            state
                .snapshot_active_preaccel_smooth_return_graces(sid, Instant::now())
                .iter()
                .any(|g| g.id == gid_new && g.departed_relay_name == "Relay-A" && g.new_relay_name == "Relay-B"),
            "post-manual Relay-A grace MUST be confirmed onto Relay-B, NEVER revoked because of lagging guard seq"
        );

        // Direction 2 (Opposite): Stale pre-manual plan `Q < M2` MUST still be revoked & never claim!
        let stale_q = state.current_preaccel_guard_ownership_seq();
        let gid_stale = state
            .reserve_preaccel_soft_failover_grace(sid, "Relay-A".to_string(), "Relay-B".to_string())
            .expect("reserve stale grace");
        let _ = state.chain_runtime.mark_selector_write_with_plan(
            sid,
            "Relay-B",
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: stale_q,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: vec![crate::watchdog::chain_runtime::OwnedPendingGrace {
                    departed_relay_name: "Relay-A".to_string(),
                    grace_id: gid_stale,
                    is_soft_degraded_failover: true,
                    dial_fingerprint: None,
                }],
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        // Newer manual selection M2 > stale_q clears graces and leaves clear_pin pending!
        state.clear_preaccel_smooth_return_grace();
        state.request_preaccel_guard_clear_pin();
        let m2_seq = state.last_manual_clear_pin_seq();
        assert!(m2_seq > stale_q);
        assert!(reconcile_selector(&state, controller, &mut guard, "Relay-B").await);
        assert!(
            guard.pinned_backup_by_guard.is_none(),
            "stale pre-manual plan Q < M2 MUST clear old pin and MUST NOT reclaim Relay-B"
        );
        assert_eq!(guard.ownership_seq, m2_seq);
        assert!(
            state
                .snapshot_active_preaccel_smooth_return_graces(sid, Instant::now())
                .is_empty(),
            "stale pre-manual plan Q < M2 MUST NOT reconstruct revoked graces"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn r13_drain_after_switch_unresolved_close_error_aborts_and_hold_debt_seq_preserves_newer_d2() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r13_p2_suite_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let mut raw_state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            Arc::clone(&job_guard),
        );
        raw_state.adapter = Arc::new(
            catcloud_core::core_adapter::MihomoAdapter::with_controller_endpoint(
                job_guard,
                "127.0.0.1",
                port,
                "secret-r13-p2",
            )
            .expect("adapter"),
        );
        let state = Arc::new(raw_state);
        let ver = state.publish_test_routing_version();
        let sid = ver.core_session_id;
        let switch_tseq = state
            .routing_transition_seq_if_current(ver)
            .expect("tseq");

        // Part A (R12 P2-A): Both passes return a matching old connection on `Relay-Old`, and
        // `DELETE /connections/conn-stuck` returns HTTP 500 (non-NotFound error!) without timing
        // out the 1500ms budget or changing routing version -> `drain_after_switch` MUST return
        // `aborted == true` so outer confirmed grace for `Relay-Old` stays intact!
        let grace_gid = state
            .record_preaccel_smooth_return_grace(sid, "Relay-Old".to_string(), "Relay-New".to_string())
            .expect("grace");
        let old_start = (chrono::Utc::now() - chrono::Duration::seconds(10)).to_rfc3339();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let start_ts = old_start.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or_default();
                    let resp = if first.starts_with("DELETE ") {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if first.contains("/connections") {
                        let body = serde_json::json!({
                            "downloadTotal": 0,
                            "uploadTotal": 0,
                            "connections": [{
                                "id": "conn-stuck",
                                "upload": 100,
                                "download": 100,
                                "start": start_ts,
                                "chains": ["Relay-Old", PREACCEL_SELECT_GROUP],
                                "metadata": {
                                    "type": "Inner",
                                    "host": "example.test",
                                    "destinationPort": "443",
                                    "destinationIP": "203.0.113.50"
                                }
                            }],
                            "memory": 0
                        })
                        .to_string();
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
                    } else {
                        let body = serde_json::json!({
                            "name": PREACCEL_SELECT_GROUP,
                            "now": "Relay-New",
                            "all": [PREACCEL_FALLBACK_GROUP, "Relay-Old", "Relay-New", "DIRECT"]
                        })
                        .to_string();
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let http_client = reqwest::Client::new();
        let controller = cross_cloud::Controller {
            client: &http_client,
            host: "127.0.0.1",
            port,
            secret: "secret-r13-p2",
        };
        let frozen = old_sessions::FrozenGlobal::default();
        let res = frozen
            .drain_after_switch(
                &state,
                controller,
                ver,
                Some(switch_tseq),
                "Relay-Old",
                "Relay-New",
                chrono::Utc::now(),
            )
            .await;
        srv.abort();
        assert_eq!(res.closed, 0);
        assert!(
            res.aborted,
            "unresolved non-NotFound DELETE failure in second pass MUST report aborted=true"
        );
        if !res.aborted && state.is_routing_version_with_transition_seq(ver, switch_tseq) {
            state.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                sid,
                &["Relay-Old".to_string()],
                Instant::now(),
            );
        }
        assert!(
            state
                .snapshot_active_preaccel_smooth_return_graces(sid, Instant::now())
                .iter()
                .any(|g| g.id == grace_gid),
            "departed relay's confirmed grace MUST remain intact when second-pass DELETE fails"
        );

        // Part B (R12 P2-B): Old Hold observes shared DIRECT debt D1 (seq1); before Hold clears
        // shared slot, control plane records newer DIRECT debt D2 (seq2 > seq1) in same session;
        // Hold clears with `clear_owed_degraded_direct_teardown_if_at_most(sid, seq1)` -> D2 MUST survive!
        let seq_d1 = state.next_preaccel_guard_ownership_seq();
        state
            .chain_runtime
            .mark_owed_degraded_direct_teardown_with_seq(sid, seq_d1);
        let observed_before_drain = state
            .chain_runtime
            .peek_owed_degraded_direct_teardown_seq(sid)
            .expect("D1 seq");
        assert_eq!(observed_before_drain, seq_d1);
        // Concurrent control plane writes newer D2 in the same session!
        let seq_d2 = state.next_preaccel_guard_ownership_seq();
        assert!(seq_d2 > seq_d1);
        state
            .chain_runtime
            .mark_owed_degraded_direct_teardown_with_seq(sid, seq_d2);
        // Old Hold finishes settling D1 and retires ONLY `<= observed_before_drain`:
        state
            .chain_runtime
            .clear_owed_degraded_direct_teardown_if_at_most(sid, observed_before_drain);
        assert_eq!(
            state
                .chain_runtime
                .peek_owed_degraded_direct_teardown_seq(sid),
            Some(seq_d2),
            "settling old DIRECT debt D1 MUST NEVER wipe newer control-plane DIRECT debt D2"
        );
        // Settling D2 with `<= seq_d2` clears cleanly:
        state
            .chain_runtime
            .clear_owed_degraded_direct_teardown_if_at_most(sid, seq_d2);
        assert!(!state.chain_runtime.has_owed_degraded_direct_teardown(sid));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn subcase_3b_high_latency_switch_enables_global_return_inhibit_blocks_flash_green_rebound_and_never_deadlocks() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-subcase3b-global-inhibit-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard =
            std::sync::Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let app_state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );

        let sh_relay = PreAccelRelay {
            id: "relay-sh".into(),
            name: "Ali-SH-443".into(),
            server: "sh.example.invalid".into(),
            port: 443,
            priority: 1,
            enabled: true,
            ..Default::default()
        };
        let hz_relay = PreAccelRelay {
            id: "relay-hz".into(),
            name: "Ali-HZ-443".into(),
            server: "hz.example.invalid".into(),
            port: 443,
            priority: 2,
            enabled: true,
            ..Default::default()
        };
        let gz_relay = PreAccelRelay {
            id: "relay-gz".into(),
            name: "Ali-GZ-443".into(),
            server: "gz.example.invalid".into(),
            port: 443,
            priority: 3,
            enabled: true,
            ..Default::default()
        };
        let relays = vec![sh_relay.clone(), hz_relay, gz_relay];
        let lookup = build_compiled_relay_lookup(&relays);
        let sh_dk = PreAccelGuardState::relay_dial_key(&sh_relay);
        let fallback_two = vec!["Ali-SH-443".to_string(), "Ali-HZ-443".to_string()];
        let fallback_three = vec![
            "Ali-SH-443".to_string(),
            "Ali-HZ-443".to_string(),
            "Ali-GZ-443".to_string(),
        ];
        let empty_entries: HashSet<String> = HashSet::new();

        // 1. Subcase 3b: 2 consecutive rounds of high latency (280ms >= 120ms) on `Ali-SH-443`
        //    switches to `Ali-HZ-443` (26ms < 60ms) with `inhibit_global_return == true`.
        let t0 = Instant::now();
        let mut guard = PreAccelGuardState::default();
        let snap_sh_high = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-443".to_string()),
            fallback_group_now: Some("Ali-SH-443".to_string()),
            samples: vec![
                sample("Ali-SH-443", Some(280), false),
                sample("Ali-HZ-443", Some(26), false),
            ],
        };
        assert_eq!(
            guard.evaluate_with_full_context(
                &snap_sh_high,
                &fallback_two,
                &fallback_two,
                false,
                &[],
                false,
                t0,
                None,
                true,
                false,
                &HashSet::new(),
            ),
            PreAccelGuardDecision::Hold
        );
        let t_switch = t0 + Duration::from_secs(45);
        let dec_3b = guard.evaluate_with_full_context(
            &snap_sh_high,
            &fallback_two,
            &fallback_two,
            false,
            &[],
            false,
            t_switch,
            None,
            true,
            false,
            &HashSet::new(),
        );
        assert!(
            matches!(
                dec_3b,
                PreAccelGuardDecision::SwitchToBackup {
                    ref from_target,
                    ref to_relay,
                    to_relay_delay_ms: 26,
                    inhibit_global_return: true,
                    ..
                } if from_target == "Ali-SH-443" && to_relay == "Ali-HZ-443"
            ),
            "Subcase 3b must emit SwitchToBackup with inhibit_global_return=true, got {dec_3b:?}"
        );

        // Non-high-latency failovers (Subcase 3a timeout / Subcase 3c throughput) keep false.
        let mut guard_3a = PreAccelGuardState::default();
        let snap_3a = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-443".to_string()),
            fallback_group_now: Some("Ali-SH-443".to_string()),
            samples: vec![
                sample("Ali-SH-443", None, false),
                sample("Ali-HZ-443", Some(26), false),
            ],
        };
        assert!(matches!(
            guard_3a.evaluate(&snap_3a, t0),
            PreAccelGuardDecision::SwitchToBackup {
                inhibit_global_return: false,
                ..
            }
        ));
        let mut guard_3c = PreAccelGuardState::default();
        let snap_3c = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-SH-443".to_string()),
            fallback_group_now: Some("Ali-SH-443".to_string()),
            samples: vec![
                sample("Ali-SH-443", Some(20), true),
                sample("Ali-HZ-443", Some(26), false),
            ],
        };
        assert!(matches!(
            guard_3c.evaluate(&snap_3c, t0),
            PreAccelGuardDecision::SwitchToBackup {
                inhibit_global_return: false,
                ..
            }
        ));

        // 2. Persist global `"*"` inhibition (as done by immediate confirm or late reconcile):
        //    after >120s cooldown, even when `Ali-SH-443` flashes green (<60ms) for multiple
        //    consecutive rounds, Subcase 3d stays pinned on `Ali-HZ-443` and never rebounds!
        let (strikes1, dur1) = app_state.record_preaccel_exit_relay_inhibit(
            commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            &sh_dk,
            t_switch,
        );
        assert_eq!((strikes1, dur1), (1, commands::PREACCEL_EXIT_RELAY_INHIBIT_STEP1));

        let resolve_inhibited_names = |now: Instant| -> HashSet<String> {
            let dks = app_state.snapshot_inhibited_relay_dial_keys_for_entries(&empty_entries, now);
            lookup
                .iter()
                .filter(|(_, r)| dks.contains(&PreAccelGuardState::relay_dial_key(r)))
                .map(|(name, _)| name.clone())
                .collect()
        };

        let snap_sh_flash_green = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-443".to_string(),
            effective_relay_name: Some("Ali-HZ-443".to_string()),
            fallback_group_now: Some("Ali-SH-443".to_string()),
            samples: vec![
                sample("Ali-SH-443", Some(22), false),
                sample("Ali-HZ-443", Some(28), false),
            ],
        };
        for step in 0..3 {
            let t_tick = t_switch + Duration::from_secs(125 + 45 * step);
            let inhibited = resolve_inhibited_names(t_tick);
            assert!(inhibited.contains("Ali-SH-443"));
            let dec = guard.evaluate_with_full_context(
                &snap_sh_flash_green,
                &fallback_two,
                &fallback_two,
                false,
                &[],
                false,
                t_tick,
                None,
                true,
                false,
                &inhibited,
            );
            assert_eq!(
                dec,
                PreAccelGuardDecision::Hold,
                "must stay locked on Ali-HZ-443 when Ali-SH-443 flashes green under 20m global inhibit (step {step})"
            );
        }
        assert_eq!(guard.pinned_backup_by_guard.as_deref(), Some("Ali-HZ-443"));

        // 3a. Soft fallback on 2-relay pool: if pinned `Ali-HZ-443` itself times out while
        //     `Ali-SH-443` is globally inhibited (and only reachable relay), MUST escape to
        //     `Ali-SH-443` instead of deadlocking!
        let t_backup_fault = t_switch + Duration::from_secs(260);
        let inhibited_now = resolve_inhibited_names(t_backup_fault);
        let mut guard_two_escape = guard.clone();
        let snap_hz_timeout_two = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-443".to_string(),
            effective_relay_name: Some("Ali-HZ-443".to_string()),
            fallback_group_now: Some("Ali-SH-443".to_string()),
            samples: vec![
                sample("Ali-SH-443", Some(22), false),
                sample("Ali-HZ-443", None, false),
            ],
        };
        let dec_two_escape = guard_two_escape.evaluate_with_full_context(
            &snap_hz_timeout_two,
            &fallback_two,
            &fallback_two,
            false,
            &[],
            false,
            t_backup_fault,
            None,
            true,
            false,
            &inhibited_now,
        );
        assert!(
            matches!(
                dec_two_escape,
                PreAccelGuardDecision::SwitchToBackup {
                    ref from_target,
                    ref to_relay,
                    inhibit_global_return: false,
                    ..
                } if from_target == "Ali-HZ-443" && to_relay == "Ali-SH-443"
            ),
            "2-relay pool must soft-fallback to inhibited Ali-SH-443 when pinned Ali-HZ-443 times out, got {dec_two_escape:?}"
        );

        // 3b. 3-relay pool: when pinned `Ali-HZ-443` times out while `Ali-SH-443` is inhibited and
        //     `Ali-GZ-443` is uninhibited, MUST prefer uninhibited `Ali-GZ-443` over `Ali-SH-443`!
        let mut guard_three_escape = guard.clone();
        let snap_hz_timeout_three = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-443".to_string(),
            effective_relay_name: Some("Ali-HZ-443".to_string()),
            fallback_group_now: Some("Ali-SH-443".to_string()),
            samples: vec![
                sample("Ali-SH-443", Some(22), false),
                sample("Ali-HZ-443", None, false),
                sample("Ali-GZ-443", Some(35), false),
            ],
        };
        let dec_three_escape = guard_three_escape.evaluate_with_full_context(
            &snap_hz_timeout_three,
            &fallback_three,
            &fallback_three,
            false,
            &[],
            false,
            t_backup_fault,
            None,
            true,
            false,
            &inhibited_now,
        );
        assert!(
            matches!(
                dec_three_escape,
                PreAccelGuardDecision::SwitchToBackup {
                    ref from_target,
                    ref to_relay,
                    inhibit_global_return: false,
                    ..
                } if from_target == "Ali-HZ-443" && to_relay == "Ali-GZ-443"
            ),
            "3-relay pool must prefer uninhibited Ali-GZ-443 over inhibited Ali-SH-443, got {dec_three_escape:?}"
        );

        // 3c. 2-relay pool high-latency backup escape: if pinned `Ali-HZ-443` itself hits 2
        //     consecutive high-latency rounds while `Ali-SH-443` is inhibited (<60ms), MUST soft
        //     fallback to `Ali-SH-443` with `inhibit_global_return == true` instead of deadlocking!
        let mut guard_two_high_lat = guard.clone();
        let snap_hz_high_two = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-443".to_string(),
            effective_relay_name: Some("Ali-HZ-443".to_string()),
            fallback_group_now: Some("Ali-SH-443".to_string()),
            samples: vec![
                sample("Ali-SH-443", Some(22), false),
                sample("Ali-HZ-443", Some(280), false),
            ],
        };
        assert_eq!(
            guard_two_high_lat.evaluate_with_full_context(
                &snap_hz_high_two,
                &fallback_two,
                &fallback_two,
                false,
                &[],
                false,
                t_backup_fault,
                None,
                true,
                false,
                &inhibited_now,
            ),
            PreAccelGuardDecision::Hold
        );
        let dec_two_high_escape = guard_two_high_lat.evaluate_with_full_context(
            &snap_hz_high_two,
            &fallback_two,
            &fallback_two,
            false,
            &[],
            false,
            t_backup_fault + Duration::from_secs(45),
            None,
            true,
            false,
            &inhibited_now,
        );
        assert!(
            matches!(
                dec_two_high_escape,
                PreAccelGuardDecision::SwitchToBackup {
                    ref from_target,
                    ref to_relay,
                    inhibit_global_return: true,
                    ..
                } if from_target == "Ali-HZ-443" && to_relay == "Ali-SH-443"
            ),
            "2-relay pool must soft-fallback when pinned backup sustains high latency, got {dec_two_high_escape:?}"
        );

        // 4. After 20m global inhibition expires, 2 consecutive healthy rounds (<60ms) smoothly
        //    restore `PREACCEL_FALLBACK_GROUP`.
        let t_expired =
            t_switch + commands::PREACCEL_EXIT_RELAY_INHIBIT_STEP1 + Duration::from_secs(5);
        let inhibited_after_expiry = resolve_inhibited_names(t_expired);
        assert!(inhibited_after_expiry.is_empty());
        assert_eq!(
            guard.evaluate_with_full_context(
                &snap_sh_flash_green,
                &fallback_two,
                &fallback_two,
                false,
                &[],
                false,
                t_expired,
                None,
                true,
                false,
                &inhibited_after_expiry,
            ),
            PreAccelGuardDecision::Hold
        );
        let dec_restore = guard.evaluate_with_full_context(
            &snap_sh_flash_green,
            &fallback_two,
            &fallback_two,
            false,
            &[],
            false,
            t_expired + Duration::from_secs(45),
            None,
            true,
            false,
            &inhibited_after_expiry,
        );
        assert!(
            matches!(
                dec_restore,
                PreAccelGuardDecision::RestoreAutoFallback {
                    ref from_target,
                    ref recovered_relay,
                    ..
                } if from_target == "Ali-HZ-443" && recovered_relay == "Ali-SH-443"
            ),
            "must restore auto fallback after global inhibition expires, got {dec_restore:?}"
        );

        // 5. Explicit manual selection (`request_preaccel_guard_clear_pin`) clears active `"*"`
        //    inhibition immediately even mid-window.
        let _ = app_state.record_preaccel_exit_relay_inhibit(
            commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            &sh_dk,
            t_expired,
        );
        assert!(!resolve_inhibited_names(t_expired + Duration::from_secs(10)).is_empty());
        app_state.request_preaccel_guard_clear_pin();
        assert!(resolve_inhibited_names(t_expired + Duration::from_secs(10)).is_empty());

        // 6. Deferred reconciliation idempotency for high-latency global `"*"` inhibition:
        //    only the matching `expected_target` consumes the pending `"*"` payload once.
        let rt = crate::watchdog::chain_runtime::ChainRuntime::default();
        let pending_global_inhibit = crate::watchdog::chain_runtime::PendingSelectorInhibit {
            attempt_id: 0,
            expected_target: "Ali-HZ-443".into(),
            departed_relay_name: "Ali-SH-443".into(),
            entry_key: commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
            relay_dial_keys: vec![sh_dk.clone()],
            recorded_at: Instant::now(),
        };
        rt.mark_selector_write_with_inhibit(9, "Ali-HZ-443", Some(pending_global_inhibit));
        assert!(rt.resolve_selector(9, "Ali-GZ-443").is_none());
        let resolved_once = rt
            .resolve_selector(9, "Ali-HZ-443")
            .expect("matching target must consume deferred global inhibit once");
        assert_eq!(
            resolved_once.entry_key,
            commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY
        );
        assert_eq!(resolved_once.relay_dial_keys, vec![sh_dk]);
        assert!(rt.resolve_selector(9, "Ali-HZ-443").is_none());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn ordinary_e2e_backup_ranking_prefers_uninhibited_over_globally_inhibited_and_keeps_two_relay_escape() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-e2e-inhibit-rank-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard =
            std::sync::Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let app_state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );

        let p1 = PreAccelRelay {
            id: "relay-p1".into(),
            name: "P1-GlobalInhibited".into(),
            server: "p1.example.invalid".into(),
            port: 443,
            priority: 1,
            enabled: true,
            last_probe_ms: Some(15.0),
            ..Default::default()
        };
        let p2 = PreAccelRelay {
            id: "relay-p2".into(),
            name: "P2-ActiveFaulty".into(),
            server: "p2.example.invalid".into(),
            port: 443,
            priority: 2,
            enabled: true,
            last_probe_ms: Some(25.0),
            ..Default::default()
        };
        let p3 = PreAccelRelay {
            id: "relay-p3".into(),
            name: "P3-CleanBackup".into(),
            server: "p3.example.invalid".into(),
            port: 443,
            priority: 3,
            enabled: true,
            last_probe_ms: Some(38.0),
            ..Default::default()
        };
        let relays = vec![p1.clone(), p2.clone(), p3.clone()];
        let lookup = build_compiled_relay_lookup(&relays);
        let fallback_order = vec![
            "P1-GlobalInhibited".to_string(),
            "P2-ActiveFaulty".to_string(),
            "P3-CleanBackup".to_string(),
        ];

        // Record global `"*"` high-latency return inhibition on P1.
        let t0 = Instant::now();
        let p1_dk = PreAccelGuardState::relay_dial_key(&p1);
        let _ = app_state.record_preaccel_exit_relay_inhibit(
            commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            &p1_dk,
            t0,
        );
        let version = app_state.routing_snapshot().0;
        let inhibited = resolve_inhibited_return_relay_names(
            &app_state,
            version,
            &lookup,
            t0 + Duration::from_secs(10),
            false,
        );
        assert!(inhibited.contains("P1-GlobalInhibited"));
        assert!(!inhibited.contains("P3-CleanBackup"));

        // 1. 3-relay pool (P1 globally inhibited, P2 active faulty, P3 clean uninhibited):
        //    ordinary/wave E2E backup ranking must place P3 strictly ahead of higher-priority,
        //    lower-RTT globally inhibited P1.
        let samples_three = vec![
            sample("P1-GlobalInhibited", Some(15), false),
            sample("P2-ActiveFaulty", Some(25), false),
            sample("P3-CleanBackup", Some(38), false),
        ];
        let guard = PreAccelGuardState::default();
        let e2e_now = t0 + Duration::from_secs(10);
        let mut ranked_three: Vec<&RelayLiveSample> = samples_three
            .iter()
            .filter(|s| {
                s.proxy_name != "P2-ActiveFaulty"
                    && s.live_delay_ms.is_some()
                    && !s.e2e_blackhole
                    && cross_cloud::backup_allowed(&guard, &s.proxy_name, e2e_now)
            })
            .collect();
        ranked_three.sort_by(|left, right| {
            compare_backup_relay_samples_with_inhibit(
                left,
                right,
                &lookup,
                &fallback_order,
                &samples_three,
                &inhibited,
            )
        });
        let ordered_three: Vec<&str> = ranked_three
            .iter()
            .map(|s| s.proxy_name.as_str())
            .collect();
        assert_eq!(
            ordered_three,
            vec!["P3-CleanBackup", "P1-GlobalInhibited"],
            "uninhibited P3 must rank ahead of globally inhibited P1 during ordinary/wave E2E review"
        );

        // 2. 2-relay pool (P1 globally inhibited, P2 active faulty): P1 must remain in the ranked
        //    backup list as the last-resort escape path without deadlocking.
        let samples_two = vec![
            sample("P1-GlobalInhibited", Some(15), false),
            sample("P2-ActiveFaulty", Some(25), false),
        ];
        let mut ranked_two: Vec<&RelayLiveSample> = samples_two
            .iter()
            .filter(|s| {
                s.proxy_name != "P2-ActiveFaulty"
                    && s.live_delay_ms.is_some()
                    && !s.e2e_blackhole
                    && cross_cloud::backup_allowed(&guard, &s.proxy_name, e2e_now)
            })
            .collect();
        ranked_two.sort_by(|left, right| {
            compare_backup_relay_samples_with_inhibit(
                left,
                right,
                &lookup,
                &fallback_order[..2],
                &samples_two,
                &inhibited,
            )
        });
        let ordered_two: Vec<&str> = ranked_two.iter().map(|s| s.proxy_name.as_str()).collect();
        assert_eq!(
            ordered_two,
            vec!["P1-GlobalInhibited"],
            "2-relay pool must keep globally inhibited P1 as fallback escape candidate"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn pending_inhibit_settlement_uses_observed_at_240s_window_and_commits_all_matching_deduped() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-inhibit-settle-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard =
            std::sync::Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let app_state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );

        let t_recorded = Instant::now();
        let sh_dk = "relay-sh@fp-v1".to_string();
        let hk_entry = "hk.example.invalid:443".to_string();
        let empty_entries: HashSet<String> = HashSet::new();
        let hk_entries: HashSet<String> = HashSet::from([hk_entry.clone()]);

        // 1. Delayed reconciliation window strictly follows frozen `reconcile_observed_at` up to
        //    240s (covering the 180s unreadable-plan retry tolerance): 135s and 240s commit cleanly,
        //    while 241s expires; active carriers and mismatched targets are skipped.
        let delayed_global = crate::watchdog::chain_runtime::PendingSelectorInhibit {
            attempt_id: 1,
            expected_target: "Ali-HZ-443".into(),
            departed_relay_name: "Ali-SH-443".into(),
            entry_key: commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
            relay_dial_keys: vec![sh_dk.clone()],
            recorded_at: t_recorded,
        };
        let active_hz = HashSet::from(["Ali-HZ-443"]);
        let committed_135s = commit_pending_selector_inhibitions(
            &app_state,
            std::slice::from_ref(&delayed_global),
            "Ali-HZ-443",
            &active_hz,
            t_recorded + Duration::from_secs(135),
        );
        assert_eq!(committed_135s.len(), 1);
        assert!(committed_135s[0].is_global);
        assert_eq!(committed_135s[0].strikes, 1);
        assert_eq!(
            committed_135s[0].duration,
            commands::PREACCEL_EXIT_RELAY_INHIBIT_STEP1
        );
        assert!(
            app_state
                .snapshot_inhibited_relay_dial_keys_for_entries(
                    &empty_entries,
                    t_recorded + Duration::from_secs(140)
                )
                .contains(&sh_dk),
            "135s delayed reconciliation must commit global inhibit within 240s observed_at window"
        );

        app_state.clear_all_preaccel_exit_relay_inhibits();
        let committed_240s = commit_pending_selector_inhibitions(
            &app_state,
            std::slice::from_ref(&delayed_global),
            "Ali-HZ-443",
            &active_hz,
            t_recorded + PREACCEL_PENDING_INHIBIT_CONFIRM_WINDOW,
        );
        assert_eq!(committed_240s.len(), 1);
        app_state.clear_all_preaccel_exit_relay_inhibits();
        let committed_241s = commit_pending_selector_inhibitions(
            &app_state,
            std::slice::from_ref(&delayed_global),
            "Ali-HZ-443",
            &active_hz,
            t_recorded + PREACCEL_PENDING_INHIBIT_CONFIRM_WINDOW + Duration::from_secs(1),
        );
        assert!(
            committed_241s.is_empty(),
            "inhibition older than 240s at observed_at must be dropped"
        );
        // Active carrier guard: if departed relay is still carrying traffic, skip inhibition.
        let active_sh = HashSet::from(["Ali-SH-443"]);
        assert!(
            commit_pending_selector_inhibitions(
                &app_state,
                std::slice::from_ref(&delayed_global),
                "Ali-HZ-443",
                &active_sh,
                t_recorded + Duration::from_secs(10),
            )
            .is_empty()
        );

        // 2. Immediate confirmation commits ALL matching `expected_target == target` inhibitions
        //    merged in `PendingSelectorPlan` (never `.find()` first-only), while deduplicating
        //    identical `(entry_key, relay_dial_key)` pairs so strikes never double-escalate.
        app_state.clear_all_preaccel_exit_relay_inhibits();
        let rt = crate::watchdog::chain_runtime::ChainRuntime::default();
        let (_, _) = rt.mark_selector_write_with_plan(
            7,
            "Ali-HZ-443",
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: 0,
                inhibitions: vec![
                    crate::watchdog::chain_runtime::PendingSelectorInhibit {
                        attempt_id: 0,
                        expected_target: "Ali-HZ-443".into(),
                        departed_relay_name: "Ali-SH-443".into(),
                        entry_key: hk_entry.clone(),
                        relay_dial_keys: vec![sh_dk.clone()],
                        recorded_at: t_recorded,
                    },
                    // Different expected_target must NOT be committed when confirming Ali-HZ-443.
                    crate::watchdog::chain_runtime::PendingSelectorInhibit {
                        attempt_id: 0,
                        expected_target: "Ali-GZ-443".into(),
                        departed_relay_name: "Ali-SH-443".into(),
                        entry_key: "jp.example.invalid:443".into(),
                        relay_dial_keys: vec!["relay-other@fp-v1".into()],
                        recorded_at: t_recorded,
                    },
                ],
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(t_recorded),
            },
        );
        let (attempt2, _) = rt.mark_selector_write_with_plan(
            7,
            "Ali-HZ-443",
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: 0,
                inhibitions: vec![
                    crate::watchdog::chain_runtime::PendingSelectorInhibit {
                        attempt_id: 0,
                        expected_target: "Ali-HZ-443".into(),
                        departed_relay_name: "Ali-SH-443".into(),
                        entry_key: commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
                        relay_dial_keys: vec![sh_dk.clone()],
                        recorded_at: t_recorded,
                    },
                    // Duplicate per-exit entry in same round must deduplicate without raising strikes to 2.
                    crate::watchdog::chain_runtime::PendingSelectorInhibit {
                        attempt_id: 0,
                        expected_target: "Ali-HZ-443".into(),
                        departed_relay_name: "Ali-SH-443".into(),
                        entry_key: hk_entry.clone(),
                        relay_dial_keys: vec![sh_dk.clone()],
                        recorded_at: t_recorded,
                    },
                ],
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(t_recorded),
            },
        );
        let resolved_plan = rt
            .resolve_selector_attempt(7, "Ali-HZ-443", attempt2)
            .expect("immediate confirm must consume merged pending plan");
        let confirmed_inhibits: Vec<_> = resolved_plan
            .inhibitions
            .into_iter()
            .filter(|inh| inh.expected_target == "Ali-HZ-443")
            .collect();
        assert_eq!(
            confirmed_inhibits.len(),
            3,
            "merged plan retains both per-exit and global inhibitions targeting Ali-HZ-443"
        );
        let committed_all = commit_pending_selector_inhibitions(
            &app_state,
            &confirmed_inhibits,
            "Ali-HZ-443",
            &active_hz,
            t_recorded + Duration::from_secs(2),
        );
        assert_eq!(
            committed_all.len(),
            2,
            "both global and per-exit inhibitions must commit while same-round duplicate deduplicates"
        );
        assert!(committed_all.iter().all(|c| c.strikes == 1));
        assert!(committed_all.iter().any(|c| c.is_global));
        assert!(committed_all.iter().any(|c| !c.is_global));
        let t_check = t_recorded + Duration::from_secs(30);
        assert!(
            app_state
                .snapshot_inhibited_relay_dial_keys_for_entries(&empty_entries, t_check)
                .contains(&sh_dk)
        );
        assert!(app_state.has_any_active_per_exit_preaccel_relay_inhibit(t_check));
        assert!(
            app_state
                .snapshot_inhibited_relay_dial_keys_for_entries(&hk_entries, t_check)
                .contains(&sh_dk)
        );
        let jp_entries: HashSet<String> = HashSet::from(["jp.example.invalid:443".to_string()]);
        assert!(
            !app_state
                .snapshot_inhibited_relay_dial_keys_for_entries(&jp_entries, t_check)
                .contains("relay-other@fp-v1"),
            "non-matching expected_target inhibition must NOT be committed"
        );
        let suffix = format_committed_inhibit_clauses(&committed_all, "；");
        assert!(suffix.contains("已对高延迟中转「Ali-SH-443」启用 20 分钟回切抑制（第 1 次）"));
        assert!(suffix.contains("已对中转「Ali-SH-443」在当前出口启用 20 分钟回切抑制（第 1 次）"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn pending_global_inhibit_at_150s_survives_plan_handoff_and_settles_identically_to_direct_settlement()
    {
        assert_eq!(
            PREACCEL_PENDING_INHIBIT_CONFIRM_WINDOW,
            crate::watchdog::chain_runtime::PENDING_SELECTOR_INHIBIT_WINDOW
        );
        assert_eq!(
            PREACCEL_PENDING_INHIBIT_CONFIRM_WINDOW,
            Duration::from_secs(240)
        );

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-inhibit-handoff-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard =
            std::sync::Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let app_state = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );

        let r_sh = PreAccelRelay {
            id: "relay-sh".into(),
            name: "Ali-SH-443".into(),
            server: "sh.example.invalid".into(),
            port: 443,
            priority: 1,
            enabled: true,
            ..Default::default()
        };
        let r_bj = PreAccelRelay {
            id: "relay-bj".into(),
            name: "Ali-BJ-443".into(),
            server: "bj.example.invalid".into(),
            port: 443,
            priority: 2,
            enabled: true,
            ..Default::default()
        };
        let r_expired = PreAccelRelay {
            id: "relay-expired".into(),
            name: "Ali-Old-443".into(),
            server: "old.example.invalid".into(),
            port: 443,
            priority: 3,
            enabled: true,
            ..Default::default()
        };
        let r_hz = PreAccelRelay {
            id: "relay-hz".into(),
            name: "Ali-HZ-443".into(),
            server: "hz.example.invalid".into(),
            port: 443,
            priority: 4,
            enabled: true,
            ..Default::default()
        };
        let sh_dk = PreAccelGuardState::relay_dial_key(&r_sh);
        let bj_dk = PreAccelGuardState::relay_dial_key(&r_bj);
        let expired_dk = PreAccelGuardState::relay_dial_key(&r_expired);
        let relays = vec![r_sh, r_bj, r_expired, r_hz];
        let lookup = build_compiled_relay_lookup(&relays);

        let now = Instant::now();
        let t_150s = now
            .checked_sub(Duration::from_secs(150))
            .expect("monotonic clock uptime >= 150s");
        let t_245s = now
            .checked_sub(PREACCEL_PENDING_INHIBIT_CONFIRM_WINDOW + Duration::from_secs(5))
            .expect("monotonic clock uptime >= 245s");

        let build_initial_plan = || crate::watchdog::chain_runtime::PendingSelectorPlan {
            attempt_id: 0,
            origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::GuardSwitch,
            origin_ownership_seq: 5,
            inhibitions: vec![
                // Existing 150s global `"*"` inhibition (strictly between 120s and 240s).
                crate::watchdog::chain_runtime::PendingSelectorInhibit {
                    attempt_id: 0,
                    expected_target: "Ali-HZ-443".into(),
                    departed_relay_name: "Ali-SH-443".into(),
                    entry_key: commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
                    relay_dial_keys: vec![sh_dk.clone()],
                    recorded_at: t_150s,
                },
                // Same target/entry_key with a distinct relay dial key must not be swallowed.
                crate::watchdog::chain_runtime::PendingSelectorInhibit {
                    attempt_id: 0,
                    expected_target: "Ali-HZ-443".into(),
                    departed_relay_name: "Ali-BJ-443".into(),
                    entry_key: commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
                    relay_dial_keys: vec![bj_dk.clone()],
                    recorded_at: t_150s,
                },
                // Over-240s inhibition must still expire in both direct and handoff paths.
                crate::watchdog::chain_runtime::PendingSelectorInhibit {
                    attempt_id: 0,
                    expected_target: "Ali-HZ-443".into(),
                    departed_relay_name: "Ali-Old-443".into(),
                    entry_key: commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
                    relay_dial_keys: vec![expired_dk.clone()],
                    recorded_at: t_245s,
                },
            ],
            pending_quarantines: Vec::new(),
            owned_graces: Vec::new(),
            hard_drain_entries: Vec::new(),
            restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
            owed_direct_teardown: false,
            drain_retry_count: 0,
            created_at: Some(t_150s),
        };

        let active_hz = HashSet::from(["Ali-HZ-443"]);
        let empty_entries: HashSet<String> = HashSet::new();
        let version = app_state.routing_snapshot().0;

        // 1. Direct settlement of the original plan without handoff.
        let rt_direct = crate::watchdog::chain_runtime::ChainRuntime::default();
        let (direct_attempt, _) =
            rt_direct.mark_selector_write_with_plan(11, "Ali-HZ-443", build_initial_plan());
        let direct_plan = rt_direct
            .resolve_selector_attempt(11, "Ali-HZ-443", direct_attempt)
            .expect("resolve direct pending plan");
        let observed_at = Instant::now();
        let check_at = observed_at + Duration::from_secs(10);
        let direct_committed = commit_pending_selector_inhibitions(
            &app_state,
            &direct_plan.inhibitions,
            "Ali-HZ-443",
            &active_hz,
            observed_at,
        );
        let direct_protected_keys =
            app_state.snapshot_inhibited_relay_dial_keys_for_entries(&empty_entries, check_at);
        let direct_protected_names =
            resolve_inhibited_return_relay_names(&app_state, version, &lookup, check_at, false);

        // 2. Same-session legal handoff to a follow-up plan carrying NO new inhibitions, followed
        //    by settlement via `commit_pending_selector_inhibitions`.
        app_state.clear_all_preaccel_exit_relay_inhibits();
        let rt_handoff = crate::watchdog::chain_runtime::ChainRuntime::default();
        let (orig_attempt, _) =
            rt_handoff.mark_selector_write_with_plan(11, "Ali-HZ-443", build_initial_plan());
        let (handoff_attempt, _) = rt_handoff.mark_selector_write_with_plan(
            11,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: 5,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(now),
            },
        );
        let handoff_plan = rt_handoff
            .resolve_selector_attempt(11, PREACCEL_FALLBACK_GROUP, handoff_attempt)
            .expect("resolve handed-off pending plan");
        assert_eq!(
            handoff_plan.inhibitions.len(),
            2,
            "150s global inhibitions must survive same-session handoff while >240s inhibition expires"
        );
        assert!(handoff_plan.inhibitions.iter().all(|inh| {
            inh.attempt_id == orig_attempt
                && inh.expected_target == "Ali-HZ-443"
                && inh.entry_key == commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY
                && inh.recorded_at == t_150s
        }));
        let handoff_committed = commit_pending_selector_inhibitions(
            &app_state,
            &handoff_plan.inhibitions,
            "Ali-HZ-443",
            &active_hz,
            observed_at,
        );
        let handoff_protected_keys =
            app_state.snapshot_inhibited_relay_dial_keys_for_entries(&empty_entries, check_at);
        let handoff_protected_names =
            resolve_inhibited_return_relay_names(&app_state, version, &lookup, check_at, false);

        assert_eq!(
            handoff_committed, direct_committed,
            "legal handoff must yield identical committed inhibitions to direct settlement"
        );
        assert_eq!(
            handoff_protected_keys, direct_protected_keys,
            "legal handoff must yield identical protected dial keys to direct settlement"
        );
        assert_eq!(
            handoff_protected_names, direct_protected_names,
            "legal handoff must yield identical protected relay names to direct settlement"
        );
        assert!(handoff_protected_keys.contains(&sh_dk));
        assert!(handoff_protected_keys.contains(&bj_dk));
        assert!(
            !handoff_protected_keys.contains(&expired_dk),
            "inhibition older than 240s must remain excluded"
        );
        assert_eq!(
            handoff_protected_names,
            HashSet::from(["Ali-SH-443".to_string(), "Ali-BJ-443".to_string()])
        );

        // 3. Crossing a manual high-watermark MUST still drop prior 150s inhibitions on handoff.
        app_state.clear_all_preaccel_exit_relay_inhibits();
        let rt_manual = crate::watchdog::chain_runtime::ChainRuntime::default();
        let _ = rt_manual.mark_selector_write_with_plan(11, "Ali-HZ-443", build_initial_plan());
        rt_manual.advance_manual_clear_seq(6);
        let (post_manual_attempt, _) = rt_manual.mark_selector_write_with_plan(
            11,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: 6,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(now),
            },
        );
        let post_manual_plan = rt_manual
            .resolve_selector_attempt(11, PREACCEL_FALLBACK_GROUP, post_manual_attempt)
            .expect("resolve post-manual plan");
        assert!(
            post_manual_plan.inhibitions.is_empty(),
            "pre-manual 150s inhibition MUST be discarded across manual high-watermark"
        );
        let post_manual_committed = commit_pending_selector_inhibitions(
            &app_state,
            &post_manual_plan.inhibitions,
            "Ali-HZ-443",
            &active_hz,
            observed_at,
        );
        assert!(post_manual_committed.is_empty());
        assert!(
            app_state
                .snapshot_inhibited_relay_dial_keys_for_entries(&empty_entries, check_at)
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn v0325_e2e_blackhole_released_only_by_newer_bidirectional_healthy_throughput_version() {
        let t0 = Instant::now();
        let mut hz = PreAccelRelay {
            id: "relay-hz".to_string(),
            name: "Ali-HZ-443".to_string(),
            protocol: "anytls".to_string(),
            server: "203.0.113.10".to_string(),
            port: 443,
            password: "secret".to_string(),
            enabled: true,
            priority: 1,
            last_probe_ms: Some(48.0),
            last_up_mbps: Some(23.0),
            last_down_mbps: Some(11.3),
            ..Default::default()
        };
        let dk = PreAccelGuardState::relay_dial_key(&hz);
        let mut keys = HashMap::new();
        keys.insert("Ali-HZ-443", dk.clone());

        let mut st = PreAccelGuardState::default();
        st.mark_relay_e2e_blackhole_with_throughput_version(
            "Ali-HZ-443".to_string(),
            Some(dk.clone()),
            5,
            t0,
        );

        // 1. Same throughput version (e.g. RTT-only probe or pre-blackhole stale speed): MUST stay quarantined.
        let lookup = HashMap::from([("Ali-HZ-443".to_string(), &hz)]);
        let ver_same = HashMap::from([("relay-hz".to_string(), 5u64)]);
        st.prune_e2e_blackholes_with_recovery(
            t0 + Duration::from_secs(30),
            &keys,
            &lookup,
            &ver_same,
            &HashSet::new(),
        );
        assert!(st.is_relay_e2e_blackholed("Ali-HZ-443", t0 + Duration::from_secs(30)));

        // 2. Newer throughput version while under low-down debounce observation: MUST stay quarantined.
        let ver_newer = HashMap::from([("relay-hz".to_string(), 6u64)]);
        let debouncing = HashSet::from(["relay-hz".to_string()]);
        st.prune_e2e_blackholes_with_recovery(
            t0 + Duration::from_secs(60),
            &keys,
            &lookup,
            &ver_newer,
            &debouncing,
        );
        assert!(st.is_relay_e2e_blackholed("Ali-HZ-443", t0 + Duration::from_secs(60)));

        // 3. Newer throughput version with degraded speed (< 3.0 Mbps): MUST stay quarantined.
        hz.last_down_mbps = Some(2.4);
        let lookup_deg = HashMap::from([("Ali-HZ-443".to_string(), &hz)]);
        st.prune_e2e_blackholes_with_recovery(
            t0 + Duration::from_secs(90),
            &keys,
            &lookup_deg,
            &ver_newer,
            &HashSet::new(),
        );
        assert!(st.is_relay_e2e_blackholed("Ali-HZ-443", t0 + Duration::from_secs(90)));

        // 4. Newer throughput version with healthy bidirectional speed (>= 3.0 Mbps) and non-debouncing:
        //    MUST release blackhole quarantine immediately.
        hz.last_down_mbps = Some(11.3);
        let lookup_ok = HashMap::from([("Ali-HZ-443".to_string(), &hz)]);
        st.prune_e2e_blackholes_with_recovery(
            t0 + Duration::from_secs(105),
            &keys,
            &lookup_ok,
            &ver_newer,
            &HashSet::new(),
        );
        assert!(
            !st.is_relay_e2e_blackholed("Ali-HZ-443", t0 + Duration::from_secs(105)),
            "fresh post-quarantine bidirectional healthy probe must release E2E blackhole quarantine"
        );
    }

    #[test]
    fn v0325_two_relay_pool_blackhole_rescue_breaks_deadlock_after_cooldown_and_clears_target() {
        let t0 = Instant::now();
        let mut st = PreAccelGuardState::default();
        let hz_bh = RelayLiveSample {
            proxy_name: "Ali-HZ-443".to_string(),
            live_delay_ms: Some(48),
            throughput_degraded: true,
            throughput_collapsed: true,
            low_down_debouncing: false,
            e2e_blackhole: true,
        };
        let sh_ok = RelayLiveSample {
            proxy_name: "Ali-SH-443".to_string(),
            live_delay_ms: Some(50),
            throughput_degraded: false,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        // Step 1: HZ hits E2E blackhole -> switches to SH and quarantines HZ for 10m.
        let snap_t0 = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-443".to_string()),
            fallback_group_now: Some("Ali-HZ-443".to_string()),
            samples: vec![hz_bh.clone(), sh_ok.clone()],
        };
        assert!(matches!(
            st.evaluate_with_fallback_context(&snap_t0, &[], false, t0),
            PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Ali-SH-443"
        ));

        // Step 2: Inside 120s cooldown (t0 + 60s), even if SH fails (delay=None), MUST Hold to
        // prevent immediate ping-pong back onto just-departed HZ.
        let sh_dead = RelayLiveSample {
            proxy_name: "Ali-SH-443".to_string(),
            live_delay_ms: None,
            throughput_degraded: false,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        let snap_sh_dead = PreAccelGuardSnapshot {
            select_target: "Ali-SH-443".to_string(),
            effective_relay_name: Some("Ali-SH-443".to_string()),
            fallback_group_now: Some("Ali-HZ-443".to_string()),
            samples: vec![hz_bh.clone(), sh_dead.clone()],
        };
        assert_eq!(
            st.evaluate_with_fallback_context(&snap_sh_dead, &[], false, t0 + Duration::from_secs(60)),
            PreAccelGuardDecision::Hold
        );

        // Step 3: After 120s cooldown (t0 + 130s), if SH is still HEALTHY, RestoreAutoFallback
        // MUST STILL Hold (never bounce back to quarantined HZ while active SH is healthy).
        let snap_sh_healthy = PreAccelGuardSnapshot {
            select_target: "Ali-SH-443".to_string(),
            effective_relay_name: Some("Ali-SH-443".to_string()),
            fallback_group_now: Some("Ali-HZ-443".to_string()),
            samples: vec![hz_bh.clone(), sh_ok],
        };
        assert_eq!(
            st.evaluate_with_fallback_context(&snap_sh_healthy, &[], false, t0 + Duration::from_secs(130)),
            PreAccelGuardDecision::Hold
        );

        // Step 4: After 120s cooldown (t0 + 135s), SH fails hard (delay=None) with zero regular
        // non-blackholed backups left -> MUST escape to reachable HZ AND clear HZ's stale blackhole!
        assert!(matches!(
            st.evaluate_with_fallback_context(&snap_sh_dead, &[], false, t0 + Duration::from_secs(135)),
            PreAccelGuardDecision::SwitchToBackup { ref from_target, ref to_relay, .. }
                if from_target == "Ali-SH-443" && to_relay == "Ali-HZ-443"
        ));
        assert!(
            !st.is_relay_e2e_blackholed("Ali-HZ-443", t0 + Duration::from_secs(135)),
            "successful last-resort rescue switch must clear stale blackhole flag on landing relay"
        );

        // Step 5: Next tick (t0 + 180s) with HZ active and healthy MUST Hold (never self-destruct).
        let hz_live = RelayLiveSample {
            proxy_name: "Ali-HZ-443".to_string(),
            live_delay_ms: Some(46),
            throughput_degraded: false,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        let snap_after_rescue = PreAccelGuardSnapshot {
            select_target: "Ali-HZ-443".to_string(),
            effective_relay_name: Some("Ali-HZ-443".to_string()),
            fallback_group_now: Some("Ali-HZ-443".to_string()),
            samples: vec![hz_live, sh_dead],
        };
        assert_eq!(
            st.evaluate_with_fallback_context(&snap_after_rescue, &[], false, t0 + Duration::from_secs(180)),
            PreAccelGuardDecision::Hold
        );
    }

    #[test]
    fn v0325_clear_e2e_blackhole_if_matches_preserves_recreated_relay_generation() {
        let now = Instant::now();
        let mut st = PreAccelGuardState::default();
        st.mark_relay_e2e_blackhole_with_throughput_version(
            "Ali-HZ-443".to_string(),
            Some("relay-hz@new-gen".to_string()),
            9,
            now,
        );
        // Stale confirmation carrying an old dial identity MUST NOT erase the newer generation.
        st.clear_relay_e2e_blackhole_if_matches("Ali-HZ-443", Some("relay-hz@old-gen"));
        assert!(st.is_relay_e2e_blackholed("Ali-HZ-443", now));
        // Matching dial identity cleanly removes both quarantine and version baseline.
        st.clear_relay_e2e_blackhole_if_matches("Ali-HZ-443", Some("relay-hz@new-gen"));
        assert!(!st.is_relay_e2e_blackholed("Ali-HZ-443", now));
        assert!(!st.e2e_blackhole_throughput_versions.contains_key("Ali-HZ-443"));
    }

    #[test]
    fn v0325_subcase_3a_e2e_verified_rescue_allowed_only_when_no_regular_backup_and_cooldown_elapsed() {
        let t0 = Instant::now();
        let mut st = PreAccelGuardState::default();
        st.mark_relay_e2e_blackhole("Ali-HZ-443".to_string(), None, t0);
        st.last_switch_at = Some(t0);
        st.last_departed_relay = Some("Ali-HZ-443".to_string());

        let hz_bh = RelayLiveSample {
            proxy_name: "Ali-HZ-443".to_string(),
            live_delay_ms: Some(45),
            throughput_degraded: true,
            throughput_collapsed: true,
            low_down_debouncing: false,
            e2e_blackhole: true,
        };
        let sh_bh = RelayLiveSample {
            proxy_name: "Ali-SH-443".to_string(),
            live_delay_ms: Some(50),
            throughput_degraded: true,
            throughput_collapsed: true,
            low_down_debouncing: false,
            e2e_blackhole: true,
        };
        let tx_clean = RelayLiveSample {
            proxy_name: "Tencent-SH-443".to_string(),
            live_delay_ms: Some(40),
            throughput_degraded: false,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };

        // Case A: Regular non-blackholed backup C exists -> MUST NOT accept quarantined HZ even if nominated.
        let snap_with_c = PreAccelGuardSnapshot {
            select_target: "Ali-SH-443".to_string(),
            effective_relay_name: Some("Ali-SH-443".to_string()),
            fallback_group_now: Some("Ali-HZ-443".to_string()),
            samples: vec![hz_bh.clone(), sh_bh.clone(), tx_clean],
        };
        assert_eq!(
            st.evaluate_with_e2e_backup(
                &snap_with_c,
                &[],
                &[],
                false,
                t0 + Duration::from_secs(130),
                Some("Ali-HZ-443"),
                true,
            ),
            PreAccelGuardDecision::Hold
        );

        // Case B: 2-relay pool (no regular backup) inside 120s cooldown -> MUST Hold.
        let snap_two_only = PreAccelGuardSnapshot {
            select_target: "Ali-SH-443".to_string(),
            effective_relay_name: Some("Ali-SH-443".to_string()),
            fallback_group_now: Some("Ali-HZ-443".to_string()),
            samples: vec![hz_bh, sh_bh],
        };
        assert_eq!(
            st.evaluate_with_e2e_backup(
                &snap_two_only,
                &[],
                &[],
                false,
                t0 + Duration::from_secs(60),
                Some("Ali-HZ-443"),
                true,
            ),
            PreAccelGuardDecision::Hold
        );

        // Case C: 2-relay pool after 120s cooldown with live-verified HZ -> MUST allow rescue switch.
        assert!(matches!(
            st.evaluate_with_e2e_backup(
                &snap_two_only,
                &[],
                &[],
                false,
                t0 + Duration::from_secs(130),
                Some("Ali-HZ-443"),
                true,
            ),
            PreAccelGuardDecision::SwitchToBackup { ref to_relay, .. } if to_relay == "Ali-HZ-443"
        ));
    }

    #[test]
    fn v0326_suspect_e2e_starvation_bypass_and_tightened_cadences() {
        assert_eq!(PREACCEL_GUARD_SUSPECT_E2E_MIN_INTERVAL, Duration::from_secs(90));
        assert_eq!(PREACCEL_GUARD_E2E_VERIFY_INTERVAL, Duration::from_secs(240));
        assert_eq!(
            PREACCEL_GUARD_SUSPECT_E2E_STARVATION_BYPASS,
            Duration::from_secs(45)
        );

        let t0 = Instant::now();
        // Before 45s of high-throughput suppression, lightweight suspect-E2E yields gracefully.
        assert!(!suspect_e2e_may_bypass_high_throughput(
            t0,
            t0 + Duration::from_secs(44)
        ));
        // Once suppressed >= 45s (e.g. continuous local DIRECT download), grant one bounded slot.
        assert!(suspect_e2e_may_bypass_high_throughput(
            t0,
            t0 + Duration::from_secs(45)
        ));
        // Independent 90s suspect-E2E throttle remains enforced after a completed check (with recent
        // routine check within 45s so only the suspect-E2E gate is under test).
        let recent_routine = Some(t0 + Duration::from_secs(70));
        assert!(!should_run_preaccel_guard_check_with_signals(
            true,
            true,
            false,
            false,
            true,
            false,
            false,
            false,
            recent_routine,
            None,
            None,
            Some(t0),
            t0 + Duration::from_secs(89),
        ));
        assert!(should_run_preaccel_guard_check_with_signals(
            true,
            true,
            false,
            false,
            true,
            false,
            false,
            false,
            recent_routine,
            None,
            None,
            Some(t0),
            t0 + Duration::from_secs(90),
        ));
    }

    #[test]
    fn domestic_probe_batch_bufferbloat_requires_common_mode_all_relays_and_uplink_burst() {
        let empty = HashSet::new();
        let all_high = vec![
            RelayLiveSample {
                proxy_name: "SH-443".into(),
                live_delay_ms: Some(540),
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
            RelayLiveSample {
                proxy_name: "HZ-443".into(),
                live_delay_ms: Some(610),
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
        ];
        // Common-mode high RTT across ALL reachable domestic relays during uplink burst -> suppress.
        assert!(is_domestic_probe_batch_uplink_bufferbloat(
            &all_high, &empty, &empty, true
        ));
        // Without uplink contamination -> NEVER suppress.
        assert!(!is_domestic_probe_batch_uplink_bufferbloat(
            &all_high, &empty, &empty, false
        ));
        // Single-relay degradation while backup stays fast (35ms) -> differential fault, NEVER suppress.
        let mut differential = all_high.clone();
        differential[1].live_delay_ms = Some(35);
        assert!(!is_domestic_probe_batch_uplink_bufferbloat(
            &differential,
            &empty,
            &empty,
            true
        ));
        // Confirmed failure or E2E blackhole -> NEVER suppress.
        let failed: HashSet<String> = ["SH-443".to_string()].into_iter().collect();
        assert!(!is_domestic_probe_batch_uplink_bufferbloat(
            &all_high, &failed, &empty, true
        ));
        let mut blackhole = all_high.clone();
        blackhole[0].e2e_blackhole = true;
        assert!(!is_domestic_probe_batch_uplink_bufferbloat(
            &blackhole, &empty, &empty, true
        ));
    }

    #[test]
    fn inactive_global_relay_observer_classifies_upload_only_bidirectional_quiet_and_protects_scope()
    {
        let now_utc = chrono::DateTime::parse_from_rfc3339("2026-12-21T15:15:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mk = |id: &str, chains: Vec<&str>, start: &str, up: u64, down: u64| ActiveConnection {
            id: id.into(),
            chains: chains.into_iter().map(str::to_string).collect(),
            start: start.into(),
            upload: up,
            download: down,
            ..Default::default()
        };
        let global = PREACCEL_SELECT_GROUP;
        let aff = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}host-a");

        let before = vec![
            // Active upload-only telemetry stream (191 MiB up, 0 down delta) -> MUST classify ActiveUploadOnly.
            mk("c-up", vec!["HZ-Old", global], "2026-12-21T22:26:00+08:00", 191_000_000, 230_000),
            // Active bidirectional stream -> ActiveBidirectional.
            mk("c-bi", vec!["HZ-Old", global], "2026-12-21T14:27:00Z", 10_000, 50_000),
            // Truly quiet stream (0 up / 0 down delta) -> QuietObserved (still read-only!).
            mk("c-quiet", vec!["HZ-Old", global], "2026-12-21T14:28:00Z", 5_000, 5_000),
            // Counter regressed -> unknown_or_newborn + counter_regressed (no saturating_sub masking).
            mk("c-reg", vec!["HZ-Old", global], "2026-12-21T14:30:00Z", 9_000, 9_000),
            // Invalid & future timestamps -> unknown_start (never epoch fallback).
            mk("c-badts", vec!["HZ-Old", global], "not-rfc3339", 100, 100),
            mk("c-fut", vec!["HZ-Old", global], "2026-12-21T15:25:00Z", 100, 100),
            // Protected scopes that MUST be excluded: active carrier, LB member, affinity, DIRECT.
            mk("c-act", vec!["SH-Active", global], "2026-12-21T14:20:00Z", 100, 100),
            mk("c-lb", vec!["LB-Active", global], "2026-12-21T14:20:00Z", 100, 100),
            mk("c-aff", vec!["HZ-Old", &aff, global], "2026-12-21T14:20:00Z", 100, 100),
            mk("c-dir", vec!["DIRECT", global], "2026-12-21T14:20:00Z", 100, 100),
        ];
        let after = vec![
            mk("c-up", vec!["HZ-Old", global], "2026-12-21T22:26:00+08:00", 191_500_000, 230_000),
            mk("c-bi", vec!["HZ-Old", global], "2026-12-21T14:27:00Z", 10_000, 55_000),
            mk("c-quiet", vec!["HZ-Old", global], "2026-12-21T14:28:00Z", 5_000, 5_000),
            mk("c-reg", vec!["HZ-Old", global], "2026-12-21T14:30:00Z", 8_000, 9_000),
            mk("c-badts", vec!["HZ-Old", global], "not-rfc3339", 100, 100),
            mk("c-fut", vec!["HZ-Old", global], "2026-12-21T15:25:00Z", 100, 100),
            mk("c-new", vec!["HZ-Old", global], "2026-12-21T15:14:50Z", 10, 10),
            mk("c-act", vec!["SH-Active", global], "2026-12-21T14:20:00Z", 100, 100),
            mk("c-lb", vec!["LB-Active", global], "2026-12-21T14:20:00Z", 100, 100),
            mk("c-aff", vec!["HZ-Old", &aff, global], "2026-12-21T14:20:00Z", 100, 100),
            mk("c-dir", vec!["DIRECT", global], "2026-12-21T14:20:00Z", 100, 100),
        ];
        let known: HashSet<String> = ["SH-Active", "HZ-Old", "LB-Active"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let active: HashSet<String> = ["SH-Active", "LB-Active"]
            .into_iter()
            .map(str::to_string)
            .collect();

        let obs = classify_inactive_global_relay_connections(&before, &after, &known, &active, now_utc);
        assert_eq!(obs.len(), 1);
        let hz = obs.get("HZ-Old").expect("HZ-Old observation");
        assert_eq!(hz.total_matched, 7);
        assert_eq!(hz.active_upload_only, 1);
        assert_eq!(hz.active_bidirectional, 1);
        assert_eq!(hz.quiet_observed, 3); // c-quiet + c-badts + c-fut had 0 delta
        assert_eq!(hz.unknown_or_newborn, 2); // c-reg + c-new
        assert_eq!(hz.counter_regressed, 1);
        assert_eq!(hz.unknown_start, 2); // c-badts + c-fut
        // 22:26:00+08:00 == 14:26:00Z -> 49 minutes = 2940s before 15:15:00Z.
        assert_eq!(hz.oldest_trusted_age_secs, Some(2940));
    }

    #[test]
    fn subcase_3d_pre_vetoes_pin_when_recent_same_batch_full_speed_pair_exonerates_healthy_primary()
    {
        let t0 = Instant::now();
        let fallback_order = vec!["Ali-SH-AnyTLS".to_string(), "Ali-HZ-AnyTLS".to_string()];
        let backup_order = fallback_order.clone();
        let empty_inhibited = HashSet::new();
        let snap_demote_healthy = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", Some(44), false),
                sample("Ali-HZ-AnyTLS", Some(46), false),
            ],
        };

        // 1. Both relays verified full-speed in the same background batch within 45s AND primary is
        //    healthy (<60ms, non-faulty) -> MUST Hold (prevents 04:53:21 collateral pin!).
        let mut st_veto = PreAccelGuardState {
            last_observed_actual_relay: Some("Ali-SH-AnyTLS".to_string()),
            ..Default::default()
        };
        let dec_veto = st_veto.evaluate_with_full_context_and_demotion_evidence(
            &snap_demote_healthy,
            &fallback_order,
            &backup_order,
            false,
            &[],
            false,
            false,
            t0,
            None,
            true,
            false,
            &empty_inhibited,
            true,
        );
        assert_eq!(dec_veto, PreAccelGuardDecision::Hold);
        assert!(st_veto.pinned_backup_by_guard.is_none());

        // 2. Without recent same-batch full-speed evidence (`false`) -> preserves legacy flash-green pin.
        let mut st_legacy = PreAccelGuardState {
            last_observed_actual_relay: Some("Ali-SH-AnyTLS".to_string()),
            ..Default::default()
        };
        let dec_legacy = st_legacy.evaluate_with_full_context_and_demotion_evidence(
            &snap_demote_healthy,
            &fallback_order,
            &backup_order,
            false,
            &[],
            false,
            false,
            t0,
            None,
            true,
            false,
            &empty_inhibited,
            false,
        );
        assert!(matches!(
            dec_legacy,
            PreAccelGuardDecision::SwitchToBackup {
                ref from_target,
                ref to_relay,
                ..
            } if from_target == "Ali-SH-AnyTLS" && to_relay == "Ali-HZ-AnyTLS"
        ));

        // 3. Even WITH `recent_full_speed_pair = true`, if primary ACTUALLY probes faulty right now
        //    (e.g. None / >=120ms / e2e_blackhole), MUST pin immediately (never delay real faults!).
        let mut st_real_fault = PreAccelGuardState {
            last_observed_actual_relay: Some("Ali-SH-AnyTLS".to_string()),
            ..Default::default()
        };
        let snap_primary_dead = PreAccelGuardSnapshot {
            select_target: PREACCEL_FALLBACK_GROUP.to_string(),
            effective_relay_name: Some("Ali-HZ-AnyTLS".to_string()),
            fallback_group_now: Some("Ali-HZ-AnyTLS".to_string()),
            samples: vec![
                sample("Ali-SH-AnyTLS", None, false),
                sample("Ali-HZ-AnyTLS", Some(46), false),
            ],
        };
        let dec_fault = st_real_fault.evaluate_with_full_context_and_demotion_evidence(
            &snap_primary_dead,
            &fallback_order,
            &backup_order,
            false,
            &[],
            false,
            false,
            t0,
            None,
            true,
            false,
            &empty_inhibited,
            true,
        );
        assert!(matches!(
            dec_fault,
            PreAccelGuardDecision::SwitchToBackup {
                ref from_target,
                ref to_relay,
                ..
            } if from_target == "Ali-SH-AnyTLS" && to_relay == "Ali-HZ-AnyTLS"
        ));
    }

    #[test]
    fn independent_group_only_per_exit_inhibit_does_not_block_primary_relay_return() {
        use std::sync::Arc;
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };
        use catcloud_core::models::{
            AppConfig, MultiGroup, PreAccelRelay, ProxyNode, RouteTargetMode, SubscriptionRecord,
        };
        use catcloud_core::paths::AppPaths;
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::storage::Storage;

        let dir = std::env::temp_dir().join(format!(
            "catcloud-p104-guard-inhibit-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let storage = Storage::open_in_memory().unwrap();

        let sub = SubscriptionRecord {
            id: "sub-1".into(),
            name: "Sub-1".into(),
            enabled: true,
            ..Default::default()
        };
        let n_primary = ProxyNode {
            id: "n-primary".into(),
            sub_id: "sub-1".into(),
            name: "Primary Exit".into(),
            server: "198.51.100.10".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_indep = ProxyNode {
            id: "n-indep".into(),
            sub_id: "sub-1".into(),
            name: "Indep Exit".into(),
            server: "198.51.100.20".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let mut grp_primary = MultiGroup::default();
        grp_primary.id = "grp-primary".into();
        grp_primary.name = "主路组".into();
        grp_primary.member_node_ids = vec!["n-primary".into()];
        grp_primary.active_node_id = Some("n-primary".into());

        // Rule-bearing independent group with a DIFFERENT physical entry `198.51.100.20:443`.
        let mut grp_indep = MultiGroup::default();
        grp_indep.id = "grp-indep".into();
        grp_indep.name = "规则独立组".into();
        grp_indep.independent_routing = true;
        grp_indep.match_rules = vec!["DOMAIN-SUFFIX,service.example.invalid".into()];
        grp_indep.member_node_ids = vec!["n-indep".into()];
        grp_indep.active_node_id = Some("n-indep".into());

        storage.upsert_subscription(&sub).unwrap();
        storage.upsert_node(&n_primary).unwrap();
        storage.upsert_node(&n_indep).unwrap();
        storage.upsert_multi_group(&grp_primary).unwrap();
        storage.upsert_multi_group(&grp_indep).unwrap();

        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.active_group_id = Some("grp-primary".into());
        let app_state =
            commands::AppState::new(paths, cfg, storage, Arc::new(JobGuard::new().unwrap()));

        let mut topo = CompiledRoutingTopology::default();
        topo.group_names.insert("grp-primary".into(), "主路组".into());
        topo.group_names
            .insert("grp-indep".into(), "规则独立组".into());
        topo.select_group_ids.insert("grp-primary".into());
        topo.select_group_ids.insert("grp-indep".into());
        topo.group_members
            .insert("grp-primary".into(), vec!["n-primary".into()]);
        topo.group_members
            .insert("grp-indep".into(), vec!["n-indep".into()]);
        topo.bindings
            .insert("n-primary".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings
            .insert("n-indep".into(), CompiledDialerBinding::GlobalPreAccel);
        app_state.publish_test_topology(topo.clone());
        let version = app_state.routing_snapshot().0;

        let relay_pref = PreAccelRelay {
            id: "r-pref".into(),
            name: "Relay-Pref".into(),
            server: "192.0.2.10".into(),
            port: 443,
            priority: 1,
            enabled: true,
            ..Default::default()
        };
        let relay_wide_bad = PreAccelRelay {
            id: "r-wide".into(),
            name: "Relay-Wide".into(),
            server: "192.0.2.20".into(),
            port: 443,
            priority: 2,
            enabled: true,
            ..Default::default()
        };
        let relays = vec![relay_pref.clone(), relay_wide_bad.clone()];
        let lookup = build_compiled_relay_lookup(&relays);
        let pref_dk = PreAccelGuardState::relay_dial_key(&relay_pref);
        let wide_dk = PreAccelGuardState::relay_dial_key(&relay_wide_bad);
        let t0 = Instant::now();

        // 1. Only independent group entry `198.51.100.20:443` has per-exit inhibition on `r-pref`:
        //    primary return MUST NOT be blocked from `Relay-Pref`, while relay-wide (`*`) still blocks `Relay-Wide`.
        let _ = app_state.record_preaccel_exit_relay_inhibit("198.51.100.20:443", &pref_dk, t0);
        let _ = app_state.record_preaccel_exit_relay_inhibit(
            commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            &wide_dk,
            t0,
        );
        let inhibited = resolve_inhibited_return_relay_names(
            &app_state,
            version,
            &lookup,
            t0 + Duration::from_secs(5),
            true,
        );
        assert!(
            !inhibited.contains("Relay-Pref"),
            "independent-group-only per-exit inhibit MUST NOT block primary route return to Relay-Pref: {inhibited:?}"
        );
        assert!(
            inhibited.contains("Relay-Wide"),
            "confirmed relay-wide inhibit MUST still block primary route return"
        );

        // 2. Primary route's OWN physical entry `198.51.100.10:443` inhibited on `r-pref` MUST block primary return!
        let _ = app_state.record_preaccel_exit_relay_inhibit("198.51.100.10:443", &pref_dk, t0);
        let inhibited_primary = resolve_inhibited_return_relay_names(
            &app_state,
            version,
            &lookup,
            t0 + Duration::from_secs(5),
            true,
        );
        assert!(
            inhibited_primary.contains("Relay-Pref"),
            "primary entry per-exit inhibit MUST still block primary return"
        );

        // 3. When primary and independent group share the same physical entry (`198.51.100.20:443`),
        //    an inhibition on that shared entry naturally blocks primary return too.
        app_state.clear_all_preaccel_exit_relay_inhibits();
        let _ = app_state.record_preaccel_exit_relay_inhibit("198.51.100.20:443", &pref_dk, t0);
        {
            let db = app_state.storage.lock().unwrap();
            let mut shared_primary = grp_primary.clone();
            shared_primary.member_node_ids = vec!["n-indep".into()];
            shared_primary.active_node_id = Some("n-indep".into());
            db.upsert_multi_group(&shared_primary).unwrap();
        }
        topo.group_members
            .insert("grp-primary".into(), vec!["n-indep".into()]);
        app_state.publish_test_topology(topo);
        let ver_shared = app_state.routing_snapshot().0;
        let inhibited_shared = resolve_inhibited_return_relay_names(
            &app_state,
            ver_shared,
            &lookup,
            t0 + Duration::from_secs(5),
            true,
        );
        assert!(
            inhibited_shared.contains("Relay-Pref"),
            "shared physical entry between primary and independent group MUST still protect primary"
        );

        drop(app_state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn affinity_degraded_direct_zombie_selector_filters_exact_group_age_and_cap() {
        let observed_at = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:10Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let old_ts = "2026-06-01T12:00:05Z"; // 5s before observed_at (< observed_at - 2s) -> ELIGIBLE
        let boundary_ts = "2026-06-01T12:00:08Z"; // exactly observed_at - 2s -> PROTECTED
        let fresh_ts = "2026-06-01T12:00:09Z"; // 1s before observed_at -> PROTECTED

        let group_a = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Relay-A");
        let group_b = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Relay-B");
        let mut recovered = HashMap::new();
        recovered.insert(group_a.clone(), observed_at);

        let mk_conn = |id: &str, chains: &[&str], start: &str| ActiveConnection {
            id: id.to_string(),
            chains: chains.iter().map(|s| s.to_string()).collect(),
            start: start.to_string(),
            ..Default::default()
        };

        let conns = vec![
            // 1. Stale degraded DIRECT Inner tunnel on recovered affinity group A -> MUST select.
            mk_conn("c-stale-a", &["DIRECT", &group_a], old_ts),
            // 2. Ordinary domestic DIRECT connection (no affinity group) -> MUST NOT kill.
            mk_conn("c-plain-direct", &["DIRECT"], old_ts),
            // 3. Global preaccel degraded DIRECT -> owned by global drain, NOT this affinity selector.
            mk_conn(
                "c-global-direct",
                &["DIRECT", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
                old_ts,
            ),
            // 4. Unrecovered affinity group B still degraded on DIRECT -> MUST NOT kill.
            mk_conn("c-unrecovered-b", &["DIRECT", &group_b], old_ts),
            // 5. Healthy cross-cloud backup relay flow on group A -> MUST NOT kill.
            mk_conn("c-healthy-r2", &["Relay-B", &group_a], old_ts),
            // 6. Connection at exact `observed_at - 2s` boundary -> MUST NOT kill (TOCTOU guard).
            mk_conn("c-boundary-a", &["DIRECT", &group_a], boundary_ts),
            // 7. Brand-new connection `>= observed_at - 2s` -> MUST NOT kill.
            mk_conn("c-fresh-a", &["DIRECT", &group_a], fresh_ts),
            // 8. Missing or malformed `start` timestamp -> fail-closed, MUST NOT kill.
            mk_conn("c-empty-ts", &["DIRECT", &group_a], ""),
            mk_conn("c-bad-ts", &["DIRECT", &group_a], "not-a-timestamp"),
        ];

        let selected = select_affinity_degraded_direct_zombie_connection_ids(
            &conns,
            &recovered,
            AFFINITY_DEGRADED_DIRECT_DRAIN_CAP,
        );
        assert_eq!(selected, vec![("c-stale-a".to_string(), group_a.clone())]);

        // Verify per-round cap enforcement (max 2).
        let many: Vec<ActiveConnection> = (0..5)
            .map(|i| mk_conn(&format!("c-many-{i}"), &["DIRECT", &group_a], old_ts))
            .collect();
        let capped = select_affinity_degraded_direct_zombie_connection_ids(&many, &recovered, 2);
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[0].0, "c-many-0");
        assert_eq!(capped[1].0, "c-many-1");
    }

    #[test]
    fn affinity_relay_enabled_and_not_dead_rejects_control_collapsed_dead_and_blackholed() {
        let now = Instant::now();
        let r_ok = PreAccelRelay {
            id: "r-ok".into(),
            name: "Relay-OK".into(),
            server: "192.0.2.1".into(),
            port: 443,
            priority: 1,
            enabled: true,
            last_probe_ms: Some(25.0),
            last_up_mbps: Some(30.0),
            last_down_mbps: Some(30.0),
            ..Default::default()
        };
        let r_collapsed = PreAccelRelay {
            id: "r-col".into(),
            name: "Relay-Col".into(),
            server: "192.0.2.2".into(),
            port: 443,
            priority: 2,
            enabled: true,
            last_probe_ms: Some(25.0),
            last_up_mbps: Some(0.0),
            last_down_mbps: Some(0.0),
            ..Default::default()
        };
        let r_bh = PreAccelRelay {
            id: "r-bh".into(),
            name: "Relay-BH".into(),
            server: "192.0.2.3".into(),
            port: 443,
            priority: 3,
            enabled: true,
            last_probe_ms: Some(20.0),
            last_up_mbps: Some(20.0),
            last_down_mbps: Some(20.0),
            ..Default::default()
        };
        let relays = vec![r_ok.clone(), r_collapsed.clone(), r_bh.clone()];
        let lookup = build_compiled_relay_lookup(&relays);
        let mut guard_state = PreAccelGuardState::default();
        guard_state.mark_relay_e2e_blackhole("Relay-BH".to_string(), None, now);

        let samples_healthy = vec![sample("Relay-OK", Some(28), false)];
        assert!(is_affinity_relay_enabled_and_not_dead(
            "Relay-OK",
            &lookup,
            &samples_healthy,
            &guard_state,
            now,
        ));
        assert!(!is_affinity_relay_enabled_and_not_dead(
            "DIRECT",
            &lookup,
            &samples_healthy,
            &guard_state,
            now,
        ));
        assert!(!is_affinity_relay_enabled_and_not_dead(
            "Relay-Col",
            &lookup,
            &samples_healthy,
            &guard_state,
            now,
        ));
        assert!(!is_affinity_relay_enabled_and_not_dead(
            "Relay-BH",
            &lookup,
            &samples_healthy,
            &guard_state,
            now,
        ));

        let samples_timeout = vec![sample("Relay-OK", None, false)];
        assert!(!is_affinity_relay_enabled_and_not_dead(
            "Relay-OK",
            &lookup,
            &samples_timeout,
            &guard_state,
            now,
        ));

        // Fail-closed: missing live sample (e.g. >8-relay pool relay not yet sampled this tick)
        // MUST return false rather than fail-open and falsely tear down fallback DIRECT flows.
        assert!(!is_affinity_relay_enabled_and_not_dead(
            "Relay-OK",
            &lookup,
            &[],
            &guard_state,
            now,
        ));
        let samples_other_only = vec![sample("Relay-Other", Some(18), false)];
        assert!(!is_affinity_relay_enabled_and_not_dead(
            "Relay-OK",
            &lookup,
            &samples_other_only,
            &guard_state,
            now,
        ));
        let samples_collapsed = vec![RelayLiveSample {
            proxy_name: "Relay-OK".into(),
            live_delay_ms: Some(25),
            throughput_degraded: true,
            throughput_collapsed: true,
            low_down_debouncing: false,
            e2e_blackhole: false,
        }];
        assert!(!is_affinity_relay_enabled_and_not_dead(
            "Relay-OK",
            &lookup,
            &samples_collapsed,
            &guard_state,
            now,
        ));
        let samples_e2e_bh = vec![RelayLiveSample {
            proxy_name: "Relay-OK".into(),
            live_delay_ms: Some(25),
            throughput_degraded: false,
            throughput_collapsed: false,
            low_down_debouncing: false,
            e2e_blackhole: true,
        }];
        assert!(!is_affinity_relay_enabled_and_not_dead(
            "Relay-OK",
            &lookup,
            &samples_e2e_bh,
            &guard_state,
            now,
        ));
    }

    #[tokio::test]
    async fn affinity_group_probe_window_includes_gt8_relays_and_fail_closed_on_missing_sample() {
        use std::sync::{Arc, Mutex as StdMutex};
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };
        use catcloud_core::models::AppConfig;
        use catcloud_core::paths::AppPaths;
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::storage::Storage;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Pool with 10 relays (> MAX_RELAYS_PROBED_PER_TICK=8): guaranteed helper appends
        //    both active compiled affinity relay #9 and previously observed affinity relay #10.
        let all_concrete: Vec<String> = (1..=10).map(|i| format!("Relay-{i:02}")).collect();
        let mut window = select_direct_recovery_domestic_window(&all_concrete, false, 0);
        assert_eq!(window.len(), MAX_RELAYS_PROBED_PER_TICK);
        assert!(!window.iter().any(|r| r == "Relay-09"));
        assert!(!window.iter().any(|r| r == "Relay-10"));

        append_guaranteed_probe_relay(&mut window, &all_concrete, "DIRECT");
        append_guaranteed_probe_relay(&mut window, &all_concrete, "Relay-09");
        append_guaranteed_probe_relay(&mut window, &all_concrete, "Relay-10");
        append_guaranteed_probe_relay(&mut window, &all_concrete, "Relay-09");
        assert_eq!(window.len(), MAX_RELAYS_PROBED_PER_TICK + 2);
        assert!(window.iter().any(|r| r == "Relay-09"));
        assert!(window.iter().any(|r| r == "Relay-10"));

        // 2. End-to-end `observe_and_drain_affinity_group_degraded_direct_zombies`: when group G
        //    selects Relay-09 while current tick's `samples` only cover Relay-01..08 (missing
        //    Relay-09), MUST fail-closed (0 closes), record Relay-09 for next tick's guaranteed
        //    probe set, and only drain stale DIRECT once Relay-09 has a live healthy sample.
        let group_9 = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Relay-09");
        let old_ts = (chrono::Utc::now() - chrono::Duration::seconds(15)).to_rfc3339();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let port = listener.local_addr().expect("addr").port();
        let deleted_paths: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let deleted_srv = Arc::clone(&deleted_paths);
        let group_9_srv = group_9.clone();
        let old_ts_srv = old_ts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let deleted_ref = Arc::clone(&deleted_srv);
                let g9 = group_9_srv.clone();
                let ts = old_ts_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 512];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if buf.len() >= 8192 {
                                    break;
                                }
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let first_line = req.lines().next().unwrap_or_default().to_string();
                    let (status, body) = if first_line.starts_with("GET /proxies/") {
                        let body = serde_json::json!({
                            "name": &g9,
                            "type": "Fallback",
                            "now": "Relay-09",
                            "all": ["Relay-09", "DIRECT"],
                        })
                        .to_string();
                        ("HTTP/1.1 200 OK", body)
                    } else if first_line.starts_with("GET /connections") {
                        let body = serde_json::json!({
                            "downloadTotal": 0,
                            "uploadTotal": 0,
                            "memory": 0,
                            "connections": [{
                                "id": "c-stale-aff-9",
                                "upload": 100,
                                "download": 100,
                                "start": &ts,
                                "chains": ["DIRECT", &g9],
                                "rule": "MATCH",
                                "rulePayload": "",
                                "metadata": {"network":"tcp","type":"Inner","sourceIP":"198.18.0.1","sourcePort":"51000","destinationIP":"198.51.100.9","destinationPort":"443","host":"edge.example.invalid","process":"","processPath":""}
                            }]
                        })
                        .to_string();
                        ("HTTP/1.1 200 OK", body)
                    } else if first_line.starts_with("DELETE /connections/") {
                        let path = first_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or_default()
                            .to_string();
                        deleted_ref.lock().unwrap().push(path);
                        ("HTTP/1.1 204 No Content", String::new())
                    } else {
                        ("HTTP/1.1 404 Not Found", String::new())
                    };
                    let resp = format!(
                        "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "catcloud_aff_gt8_failclosed_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let storage = Storage::open_in_memory().unwrap();
        let job_guard = Arc::new(JobGuard::new().unwrap());
        let mut st = commands::AppState::new(
            paths,
            AppConfig::default(),
            storage,
            Arc::clone(&job_guard),
        );
        st.adapter = Arc::new(
            catcloud_core::core_adapter::MihomoAdapter::with_controller_endpoint(
                job_guard,
                "127.0.0.1",
                port,
                "secret-gt8",
            )
            .unwrap(),
        );
        let mut topo = CompiledRoutingTopology::default();
        topo.bindings.insert(
            "n-aff-9".into(),
            CompiledDialerBinding::AffinityPreAccel(group_9.clone()),
        );
        st.publish_test_topology(topo);
        let version = st.routing_snapshot().0;

        let relays: Vec<PreAccelRelay> = (1_i32..=10)
            .map(|i| PreAccelRelay {
                id: format!("r-{i:02}"),
                name: format!("Relay-{i:02}"),
                server: format!("192.0.2.{i}"),
                port: 443,
                priority: i,
                enabled: true,
                last_probe_ms: Some(20.0),
                last_up_mbps: Some(30.0),
                last_down_mbps: Some(30.0),
                ..Default::default()
            })
            .collect();
        let relay_lookup = build_compiled_relay_lookup(&relays);
        let http_client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut guard_state = PreAccelGuardState::default();
        let eval_now = Instant::now();

        // Tick 1: Only Relay-01..08 sampled (Relay-09 absent) -> fail-closed, 0 closes!
        let samples_first_8: Vec<RelayLiveSample> = (1..=8)
            .map(|i| sample(&format!("Relay-{i:02}"), Some(22), false))
            .collect();
        let closed_missing = observe_and_drain_affinity_group_degraded_direct_zombies(
            &st,
            version,
            &http_client,
            "127.0.0.1",
            port,
            "secret-gt8",
            &relay_lookup,
            &samples_first_8,
            &mut guard_state,
            eval_now,
        )
        .await;
        assert_eq!(
            closed_missing, 0,
            "missing live sample for Relay-09 MUST fail closed and not tear down fallback DIRECT"
        );
        assert!(deleted_paths.lock().unwrap().is_empty());
        assert_eq!(
            guard_state
                .last_observed_affinity_group_relays
                .get(&group_9)
                .map(String::as_str),
            Some("Relay-09"),
            "Relay-09 must still be tracked so the next tick guarantees probing it"
        );

        // Tick 2: Relay-09 included in live samples with healthy RTT -> stale DIRECT drained.
        let mut samples_with_9 = samples_first_8;
        samples_with_9.push(sample("Relay-09", Some(24), false));
        let closed_sampled = observe_and_drain_affinity_group_degraded_direct_zombies(
            &st,
            version,
            &http_client,
            "127.0.0.1",
            port,
            "secret-gt8",
            &relay_lookup,
            &samples_with_9,
            &mut guard_state,
            eval_now,
        )
        .await;
        assert_eq!(closed_sampled, 1);
        assert_eq!(
            *deleted_paths.lock().unwrap(),
            vec!["/connections/c-stale-aff-9".to_string()]
        );

        server.abort();
        drop(st);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn affinity_group_direct_degradation_preserves_last_relay_for_a_direct_b_storm_reset() {
        use std::sync::{Arc, Mutex as StdMutex};
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };
        use catcloud_core::models::AppConfig;
        use catcloud_core::paths::AppPaths;
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::storage::Storage;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let group_a = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}Relay-A");
        // 1. Pure state transition contract: A -> DIRECT keeps A; DIRECT -> B reports Some(A).
        let mut map: HashMap<String, String> = HashMap::new();
        assert_eq!(
            record_affinity_group_observed_relay(&mut map, &group_a, Some("Relay-A")),
            None
        );
        assert_eq!(map.get(&group_a).map(String::as_str), Some("Relay-A"));
        assert_eq!(
            record_affinity_group_observed_relay(&mut map, &group_a, Some("DIRECT")),
            None
        );
        assert_eq!(
            map.get(&group_a).map(String::as_str),
            Some("Relay-A"),
            "degrading to DIRECT must NOT erase last concrete relay A"
        );
        assert_eq!(
            record_affinity_group_observed_relay(&mut map, &group_a, Some("Relay-B")),
            Some("Relay-A".to_string()),
            "recovering from DIRECT onto distinct relay B must report departed relay A"
        );
        assert_eq!(map.get(&group_a).map(String::as_str), Some("Relay-B"));
        assert_eq!(
            record_affinity_group_observed_relay(&mut map, &group_a, Some("DIRECT")),
            None
        );
        assert_eq!(
            record_affinity_group_observed_relay(&mut map, &group_a, Some("Relay-B")),
            None,
            "returning to the same relay B after DIRECT must not report a relay change"
        );

        // 2. End-to-end `observe_and_drain_affinity_group_degraded_direct_zombies`:
        //    Tick 1 (Relay-A) -> Tick 2 (DIRECT: must keep Relay-A) -> Tick 3 (Relay-B: updates
        //    to Relay-B after storm reset) -> Tick 4 (group removed from topology: pruned).
        let current_now: Arc<StdMutex<String>> = Arc::new(StdMutex::new("Relay-A".to_string()));
        let current_now_srv = Arc::clone(&current_now);
        let group_srv = group_a.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let now_ref = Arc::clone(&current_now_srv);
                let g = group_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 512];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if buf.len() >= 8192 {
                                    break;
                                }
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let first_line = req.lines().next().unwrap_or_default().to_string();
                    let (status, body) = if first_line.starts_with("GET /proxies/") {
                        let now_val = now_ref.lock().unwrap().clone();
                        let body = serde_json::json!({
                            "name": &g,
                            "type": "Fallback",
                            "now": &now_val,
                            "all": ["Relay-A", "Relay-B", "DIRECT"],
                        })
                        .to_string();
                        ("HTTP/1.1 200 OK", body)
                    } else if first_line.starts_with("GET /connections") {
                        let body = serde_json::json!({
                            "downloadTotal": 0,
                            "uploadTotal": 0,
                            "memory": 0,
                            "connections": []
                        })
                        .to_string();
                        ("HTTP/1.1 200 OK", body)
                    } else {
                        ("HTTP/1.1 404 Not Found", String::new())
                    };
                    let resp = format!(
                        "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "catcloud_aff_a_direct_b_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let storage = Storage::open_in_memory().unwrap();
        let job_guard = Arc::new(JobGuard::new().unwrap());
        let mut st = commands::AppState::new(
            paths,
            AppConfig::default(),
            storage,
            Arc::clone(&job_guard),
        );
        st.adapter = Arc::new(
            catcloud_core::core_adapter::MihomoAdapter::with_controller_endpoint(
                job_guard,
                "127.0.0.1",
                port,
                "secret-adb",
            )
            .unwrap(),
        );
        let mut topo = CompiledRoutingTopology::default();
        topo.bindings.insert(
            "n-aff".into(),
            CompiledDialerBinding::AffinityPreAccel(group_a.clone()),
        );
        st.publish_test_topology(topo);
        let version = st.routing_snapshot().0;

        let relays = vec![
            PreAccelRelay {
                id: "r-a".into(),
                name: "Relay-A".into(),
                server: "192.0.2.1".into(),
                port: 443,
                priority: 1,
                enabled: true,
                last_probe_ms: Some(20.0),
                last_up_mbps: Some(30.0),
                last_down_mbps: Some(30.0),
                ..Default::default()
            },
            PreAccelRelay {
                id: "r-b".into(),
                name: "Relay-B".into(),
                server: "192.0.2.2".into(),
                port: 443,
                priority: 2,
                enabled: true,
                last_probe_ms: Some(22.0),
                last_up_mbps: Some(30.0),
                last_down_mbps: Some(30.0),
                ..Default::default()
            },
        ];
        let relay_lookup = build_compiled_relay_lookup(&relays);
        let samples = vec![sample("Relay-A", Some(20), false), sample("Relay-B", Some(22), false)];
        let http_client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut guard_state = PreAccelGuardState::default();
        let eval_now = Instant::now();

        // Tick 1: G.now == Relay-A
        let _ = observe_and_drain_affinity_group_degraded_direct_zombies(
            &st,
            version,
            &http_client,
            "127.0.0.1",
            port,
            "secret-adb",
            &relay_lookup,
            &samples,
            &mut guard_state,
            eval_now,
        )
        .await;
        assert_eq!(
            guard_state
                .last_observed_affinity_group_relays
                .get(&group_a)
                .map(String::as_str),
            Some("Relay-A")
        );

        // Tick 2: G.now == DIRECT -> MUST keep Relay-A!
        *current_now.lock().unwrap() = "DIRECT".to_string();
        let _ = observe_and_drain_affinity_group_degraded_direct_zombies(
            &st,
            version,
            &http_client,
            "127.0.0.1",
            port,
            "secret-adb",
            &relay_lookup,
            &samples,
            &mut guard_state,
            eval_now,
        )
        .await;
        assert_eq!(
            guard_state
                .last_observed_affinity_group_relays
                .get(&group_a)
                .map(String::as_str),
            Some("Relay-A"),
            "transient degradation to DIRECT must preserve previous concrete relay A"
        );

        // Tick 3: G.now == Relay-B -> transitions A -> B and updates map to Relay-B
        *current_now.lock().unwrap() = "Relay-B".to_string();
        let _ = observe_and_drain_affinity_group_degraded_direct_zombies(
            &st,
            version,
            &http_client,
            "127.0.0.1",
            port,
            "secret-adb",
            &relay_lookup,
            &samples,
            &mut guard_state,
            eval_now,
        )
        .await;
        assert_eq!(
            guard_state
                .last_observed_affinity_group_relays
                .get(&group_a)
                .map(String::as_str),
            Some("Relay-B")
        );

        // Tick 4: Remove group_a from compiled topology -> stale key pruned cleanly.
        st.publish_test_topology(CompiledRoutingTopology::default());
        let version2 = st.routing_snapshot().0;
        let _ = observe_and_drain_affinity_group_degraded_direct_zombies(
            &st,
            version2,
            &http_client,
            "127.0.0.1",
            port,
            "secret-adb",
            &relay_lookup,
            &samples,
            &mut guard_state,
            eval_now,
        )
        .await;
        assert!(
            !guard_state
                .last_observed_affinity_group_relays
                .contains_key(&group_a),
            "stale affinity group key must be removed once it leaves the compiled topology"
        );

        server.abort();
        drop(st);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fault_quarantine_blocks_120s_rebound_escalates_10m_to_15m_on_repeat_and_requires_e2e_recovery() {
        let mut guard = PreAccelGuardState::default();
        let t0 = Instant::now();
        let relay = PreAccelRelay {
            id: "r-hz".into(),
            name: "杭州Hy2".into(),
            server: "198.51.100.10".into(),
            port: 443,
            priority: 1,
            enabled: true,
            last_probe_ms: Some(32.0),
            last_up_mbps: Some(20.0),
            last_down_mbps: Some(25.0),
            ..Default::default()
        };
        let dk = PreAccelGuardState::relay_dial_key(&relay);

        // First fault: 10-minute (600s) base quarantine.
        guard.mark_relay_fault_quarantined("杭州Hy2".into(), Some(dk.clone()), Some(1), t0);
        assert!(guard.is_relay_fault_quarantined("杭州Hy2", t0 + Duration::from_secs(125)));
        assert!(!guard.is_fault_quarantine_due_for_e2e_recovery_probe(
            "杭州Hy2",
            t0 + Duration::from_secs(599)
        ));
        assert!(guard.is_fault_quarantine_due_for_e2e_recovery_probe(
            "杭州Hy2",
            t0 + Duration::from_secs(600)
        ));
        // Even after 600s, quarantine holds until E2E recovery is positively confirmed.
        assert!(guard.is_relay_fault_quarantined("杭州Hy2", t0 + Duration::from_secs(610)));

        // Positive E2E recovery lifts quarantine once dwell elapsed.
        guard
            .fault_quarantined_relays
            .get_mut("杭州Hy2")
            .unwrap()
            .e2e_verified_recovered = true;
        assert!(!guard.is_relay_fault_quarantined("杭州Hy2", t0 + Duration::from_secs(610)));

        // Repeat fault within 60 minutes escalates to 15-minute (900s) quarantine.
        let t1 = t0 + Duration::from_secs(900);
        guard.mark_relay_fault_quarantined("杭州Hy2".into(), Some(dk.clone()), Some(2), t1);
        assert!(!guard.is_fault_quarantine_due_for_e2e_recovery_probe(
            "杭州Hy2",
            t1 + Duration::from_secs(600)
        ));
        assert!(guard.is_fault_quarantine_due_for_e2e_recovery_probe(
            "杭州Hy2",
            t1 + Duration::from_secs(900)
        ));

        // Fresh bidirectional speed recovery (version 3 > 2) clears quarantine after 900s dwell.
        let lookup: HashMap<String, &PreAccelRelay> = HashMap::from([("杭州Hy2".into(), &relay)]);
        let dks: HashMap<&str, String> = HashMap::from([("杭州Hy2", dk)]);
        let versions: HashMap<String, u64> = HashMap::from([("r-hz".into(), 3)]);
        let empty_debounce: HashSet<String> = HashSet::new();
        guard.prune_fault_quarantines_with_recovery(
            t1 + Duration::from_secs(905),
            &dks,
            &lookup,
            &versions,
            &empty_debounce,
        );
        assert!(!guard.is_relay_fault_quarantined("杭州Hy2", t1 + Duration::from_secs(905)));
    }

    #[test]
    fn cross_physical_host_backup_comparator_prefers_other_city_over_same_host_protocol() {
        let hz_anytls = PreAccelRelay {
            id: "r-hz-any".into(),
            name: "杭州AnyTLS".into(),
            server: "198.51.100.10".into(),
            port: 443,
            priority: 2,
            enabled: true,
            ..Default::default()
        };
        let sh_hy2 = PreAccelRelay {
            id: "r-sh-hy2".into(),
            name: "上海Hy2".into(),
            server: "203.0.113.20".into(),
            port: 443,
            priority: 3,
            enabled: true,
            ..Default::default()
        };
        let lookup: HashMap<String, &PreAccelRelay> = HashMap::from([
            ("杭州AnyTLS".into(), &hz_anytls),
            ("上海Hy2".into(), &sh_hy2),
        ]);
        let samples = vec![
            sample("杭州AnyTLS", Some(38), false),
            sample("上海Hy2", Some(42), false),
        ];
        let fallback_order = vec!["杭州AnyTLS".into(), "上海Hy2".into()];
        let inhibited = HashSet::new();

        // When departing Hangzhou (`198.51.100.10`), Shanghai (`203.0.113.20`) MUST outrank
        // same-host `杭州AnyTLS` even though `杭州AnyTLS` has higher priority & lower 204 RTT.
        let ord = compare_backup_relay_samples_with_inhibit_and_host(
            &samples[1],
            &samples[0],
            &lookup,
            &fallback_order,
            &samples,
            &inhibited,
            Some("198.51.100.10"),
        );
        assert_eq!(ord, std::cmp::Ordering::Less);
    }

    #[test]
    fn select_guard_zombie_connection_ids_in_lb_avoid_switch_only_drains_bad_cloud_and_spares_healthy_clouds() {
        let conns = vec![
            ActiveConnection {
                id: "conn-bad-hz".into(),
                chains: vec![
                    "🇹🇼 台湾多选组".into(),
                    PREACCEL_SELECT_GROUP.into(),
                    PREACCEL_LB_GROUP.into(),
                    "杭州Hy2".into(),
                ],
                ..Default::default()
            },
            ActiveConnection {
                id: "conn-good-sh".into(),
                chains: vec![
                    "🇹🇼 台湾多选组".into(),
                    PREACCEL_SELECT_GROUP.into(),
                    PREACCEL_LB_GROUP.into(),
                    "上海Hy2".into(),
                ],
                ..Default::default()
            },
            ActiveConnection {
                id: "conn-good-sz".into(),
                chains: vec![
                    "🇹🇼 台湾多选组".into(),
                    PREACCEL_SELECT_GROUP.into(),
                    PREACCEL_LB_GROUP.into(),
                    "深圳Hy2".into(),
                ],
                ..Default::default()
            },
        ];
        let ids = select_guard_zombie_connection_ids(
            &conns,
            &["杭州Hy2".to_string()],
            None,
            &HashSet::new(),
        );
        assert_eq!(ids, vec!["conn-bad-hz".to_string()]);
    }

    #[test]
    fn avoid_lb_group_name_is_recognized_as_lb_and_control_entry() {
        let avoid = preaccel_lb_avoid_group_name("杭州Hy2");
        assert!(is_preaccel_lb_group_name(&avoid));
        assert!(is_control_proxy_entry(&avoid));
        assert!(is_preaccel_lb_group_name(PREACCEL_LB_GROUP));
        assert!(!is_preaccel_lb_group_name("杭州Hy2"));
        assert_eq!(PREACCEL_GUARD_URGENT_E2E_MIN_INTERVAL, Duration::from_secs(12));
    }

    #[test]
    fn compare_backup_relay_samples_satisfies_strict_three_way_transitivity() {
        // Two equal-priority unmeasured relays (`A` slow 50ms, `B` fast 20ms) and one equal-priority
        // measured relay (`C` 40ms with persisted RTT): `C < B < A` MUST hold transitively with no
        // 3-cycle that could panic Rust 1.81+ driftsort.
        let r_a = PreAccelRelay {
            id: "id-a".into(),
            name: "Relay-A".into(),
            priority: 1,
            enabled: true,
            ..Default::default()
        };
        let r_b = PreAccelRelay {
            id: "id-b".into(),
            name: "Relay-B".into(),
            priority: 1,
            enabled: true,
            ..Default::default()
        };
        let r_c = PreAccelRelay {
            id: "id-c".into(),
            name: "Relay-C".into(),
            priority: 1,
            enabled: true,
            last_probe_ms: Some(40.0),
            ..Default::default()
        };
        let lookup: HashMap<String, &PreAccelRelay> = HashMap::from([
            ("Relay-A".into(), &r_a),
            ("Relay-B".into(), &r_b),
            ("Relay-C".into(), &r_c),
        ]);
        let samples = vec![
            sample("Relay-A", Some(50), false),
            sample("Relay-B", Some(20), false),
            sample("Relay-C", Some(40), false),
        ];
        let order = vec!["Relay-A".into(), "Relay-B".into(), "Relay-C".into()];
        let c_vs_b = compare_backup_relay_samples(&samples[2], &samples[1], &lookup, &order, &samples);
        let b_vs_a = compare_backup_relay_samples(&samples[1], &samples[0], &lookup, &order, &samples);
        let c_vs_a = compare_backup_relay_samples(&samples[2], &samples[0], &lookup, &order, &samples);
        assert_eq!(c_vs_b, std::cmp::Ordering::Less);
        assert_eq!(b_vs_a, std::cmp::Ordering::Less);
        assert_eq!(c_vs_a, std::cmp::Ordering::Less);
    }

    #[test]
    fn commit_pending_fault_quarantines_is_idempotent_and_mid_window_speed_does_not_unlock_early() {
        let mut guard = PreAccelGuardState::default();
        let t0 = Instant::now();
        let relay = PreAccelRelay {
            id: "r-hz".into(),
            name: "杭州Hy2".into(),
            server: "198.51.100.10".into(),
            port: 443,
            enabled: true,
            last_up_mbps: Some(25.0),
            last_down_mbps: Some(30.0),
            ..Default::default()
        };
        let dk = PreAccelGuardState::relay_dial_key(&relay);
        let pq = crate::watchdog::chain_runtime::PendingSelectorQuarantine {
            attempt_id: 1,
            expected_target: "上海Hy2".into(),
            relay_name: "杭州Hy2".into(),
            dial_key: Some(dk.clone()),
            throughput_version: Some(1),
            recorded_at: t0,
        };
        let active = HashSet::from(["上海Hy2"]);
        guard.commit_pending_fault_quarantines(std::slice::from_ref(&pq), "上海Hy2", &active, t0);
        // Re-committing the exact same token must NOT escalate 10m -> 15m.
        guard.commit_pending_fault_quarantines(
            std::slice::from_ref(&pq),
            "上海Hy2",
            &active,
            t0 + Duration::from_secs(5),
        );
        assert_eq!(
            guard.fault_quarantined_relays.get("杭州Hy2").map(|q| q.min_duration),
            Some(PREACCEL_GUARD_FAULT_QUARANTINE_BASE)
        );
        // A speed probe committed at t0 + 120s (inside 10m window, version 2) advances baseline,
        // so at t0 + 605s version 2 MUST NOT unlock without a post-window probe (version 3).
        let lookup: HashMap<String, &PreAccelRelay> = HashMap::from([("杭州Hy2".into(), &relay)]);
        let dks: HashMap<&str, String> = HashMap::from([("杭州Hy2", dk)]);
        let empty_debounce: HashSet<String> = HashSet::new();
        let ver2: HashMap<String, u64> = HashMap::from([("r-hz".into(), 2)]);
        guard.prune_fault_quarantines_with_recovery(
            t0 + Duration::from_secs(120),
            &dks,
            &lookup,
            &ver2,
            &empty_debounce,
        );
        guard.prune_fault_quarantines_with_recovery(
            t0 + Duration::from_secs(605),
            &dks,
            &lookup,
            &ver2,
            &empty_debounce,
        );
        assert!(guard.is_relay_fault_quarantined("杭州Hy2", t0 + Duration::from_secs(605)));
        let ver3: HashMap<String, u64> = HashMap::from([("r-hz".into(), 3)]);
        guard.prune_fault_quarantines_with_recovery(
            t0 + Duration::from_secs(610),
            &dks,
            &lookup,
            &ver3,
            &empty_debounce,
        );
        assert!(!guard.is_relay_fault_quarantined("杭州Hy2", t0 + Duration::from_secs(610)));

        // P0-3: fault quarantine MUST block `cross_cloud::backup_allowed` during dwell AND
        // auto-expire at `PREACCEL_GUARD_FAULT_QUARANTINE_MAX_TTL` (30m) so it can never deadlock.
        let pq2 = crate::watchdog::chain_runtime::PendingSelectorQuarantine {
            attempt_id: 2,
            expected_target: "上海Hy2".into(),
            relay_name: "深圳Hy2".into(),
            dial_key: None,
            throughput_version: None,
            recorded_at: t0,
        };
        guard.commit_pending_fault_quarantines(std::slice::from_ref(&pq2), "上海Hy2", &active, t0);
        assert!(guard.is_relay_fault_quarantined("深圳Hy2", t0 + Duration::from_secs(300)));
        assert!(!cross_cloud::backup_allowed(&guard, "深圳Hy2", t0 + Duration::from_secs(300)));
        assert!(
            !guard.is_relay_fault_quarantined(
                "深圳Hy2",
                t0 + PREACCEL_GUARD_FAULT_QUARANTINE_MAX_TTL
            ),
            "fault quarantine must expire at MAX_TTL to prevent permanent deadlock"
        );
    }
}
