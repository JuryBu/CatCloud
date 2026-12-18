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
use catcloud_core::models::{AppConfig, PreAccelRelay};
use catcloud_core::preaccel::expected_probe_status_for_url;
use catcloud_core::preaccel::generator::{
    DEFAULT_DOMESTIC_204_PRIMARY, PREACCEL_AFFINITY_GROUP_PREFIX, PREACCEL_DEGRADED_DIRECT_TOKEN,
    PREACCEL_FALLBACK_GROUP, PREACCEL_LB_GROUP, PREACCEL_SELECT_GROUP, cmp_healthy_relays,
    format_preaccel_drain_target_label, is_preaccel_degraded_direct_chain,
    is_preaccel_dialer_target, is_relay_throughput_degraded, validate_domestic_probe_url,
};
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

/// Minimum spacing (3 minutes) between `account_guard`-triggered suspect domestic-relay E2E
/// verifications so upstream/target outages never cause rapid E2E probe storms.
pub(crate) const PREACCEL_GUARD_SUSPECT_E2E_MIN_INTERVAL: Duration = Duration::from_secs(180);

/// Periodic lightweight end-to-end 204 verification interval (6 minutes) closing the 30-minute
/// blind window when a half-dead domestic relay keeps flashing green on single-hop domestic 204.
pub(crate) const PREACCEL_GUARD_E2E_VERIFY_INTERVAL: Duration = Duration::from_secs(360);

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayLiveSample {
    /// Exact Mihomo proxy name registered under `PREACCEL_SELECT_GROUP`.
    pub proxy_name: String,
    /// Live domestic 204 RTT in milliseconds (`None` = timeout / 0ms / unreachable).
    pub live_delay_ms: Option<u64>,
    /// True when persisted throughput metrics classify this relay as throughput-degraded.
    pub throughput_degraded: bool,
    /// True when this relay is currently held under first-round moderate download-only debounce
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
    /// (throttled to >= 180s).
    pub last_suspect_e2e_check_at: Option<Instant>,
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
    pub pinned_backup_by_guard: Option<String>,
    pub consecutive_recovery_rounds: u32,
    /// Last observed concrete domestic relay carrying traffic (`effective_relay_name`), used to
    /// detect Mihomo-internal `fallback` transitions (`A -> B` or `A -> DIRECT`) even when
    /// `PREACCEL_SELECT_GROUP` stays pointed at `PREACCEL_FALLBACK_GROUP`.
    pub last_observed_actual_relay: Option<String>,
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
    /// Timestamp of the last `Hold`-path Mihomo fallback zombie drain, guarding against rapid
    /// back-and-forth teardown churn (e.g. 54s ping-pong between two live relays).
    pub last_hold_drain_at: Option<Instant>,
    last_cross_cloud_start: Option<(String, Instant)>,
    cross_cloud_retry_pending: bool,
    /// Edge-trigger latch ensuring `request_fast_relay_recovery()` is signaled ONCE when the
    /// reachable relay pool transitions into all-degraded state (reset once any reachable relay
    /// recovers), preventing 45s level-triggered pings from defeating exponential backoff.
    all_degraded_recovery_signaled: bool,
}

impl PreAccelGuardState {
    pub(crate) fn reset(&mut self) {
        self.last_check_at = None;
        self.last_storm_check_at = None;
        self.last_relay_dial_check_at = None;
        self.last_suspect_e2e_check_at = None;
        self.last_switch_at = None;
        self.last_departed_relay = None;
        self.last_switch_was_restore = false;
        self.consecutive_high_latency_rounds = 0;
        self.tracked_active_relay = None;
        self.degraded_to_direct_by_guard = false;
        self.pinned_backup_by_guard = None;
        self.consecutive_recovery_rounds = 0;
        self.last_observed_actual_relay = None;
        self.drained_degraded_relays.clear();
        self.last_e2e_verify_at = None;
        self.e2e_blackholed_relays.clear();
        self.last_hold_drain_at = None;
        self.last_cross_cloud_start = None;
        self.cross_cloud_retry_pending = false;
        self.all_degraded_recovery_signaled = false;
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
        self.e2e_blackholed_relays
            .insert(proxy_name, (dial_key, now));
    }

    pub(crate) fn prune_expired_e2e_blackholes(&mut self, now: Instant) {
        self.e2e_blackholed_relays.retain(|_, (_, confirmed_at)| {
            now.saturating_duration_since(*confirmed_at) < PREACCEL_GUARD_E2E_BLACKHOLE_TTL
        });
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
                    // clean backup NOT currently under per-exit return inhibition; fall back to
                    // all samples only if every clean candidate is inhibited so DIRECT never locks.
                    let uninhibited_samples: Vec<RelayLiveSample> = if inhibited_return_relay_names
                        .is_empty()
                    {
                        Vec::new()
                    } else {
                        snapshot
                            .samples
                            .iter()
                            .filter(|s| !inhibited_return_relay_names.contains(&s.proxy_name))
                            .cloned()
                            .collect()
                    };
                    let picked = (!uninhibited_samples.is_empty())
                        .then(|| {
                            pick_preferred_backup(
                                &uninhibited_samples,
                                backup_priority_order,
                                Some(fb_now.as_str()),
                                Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
                                true,
                            )
                            .cloned()
                        })
                        .flatten()
                        .or_else(|| {
                            pick_preferred_backup(
                                &snapshot.samples,
                                backup_priority_order,
                                Some(fb_now.as_str()),
                                Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
                                true,
                            )
                            .cloned()
                        });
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
                    };
                }
            }

            // When the auto fallback/LB pool contains any relay currently under per-exit return
            // inhibition, prefer pinning a clean uninhibited backup directly instead of releasing
            // the whole pool (if every healthy relay is inhibited, fall through so DIRECT never
            // deadlocks).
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
                        reason: "国内中转已恢复可达（自动池含当前出口回切抑制中转，先锁定未受抑健康备线）"
                            .to_string(),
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
                pick_preferred_backup_excluding_two(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    avoid_departed,
                    None,
                    true,
                )
                .or_else(|| {
                    pick_preferred_backup_excluding_two(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        avoid_departed,
                        None,
                        false,
                    )
                })
            } else {
                pick_preferred_backup(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    None,
                    true,
                )
                .or_else(|| {
                    pick_preferred_backup(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        None,
                        false,
                    )
                })
            };
            let Some(target) = target else {
                return PreAccelGuardDecision::Hold;
            };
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
                reason: format!("当前在用中转「{active_name}」实时 204 探活失败（超时/0ms）"),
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
                verified_backup.and_then(|name| {
                    if name == active_name || !cross_cloud::backup_allowed(self, name, now) {
                        return None;
                    }
                    snapshot.samples.iter().find(|sample| {
                        sample.proxy_name == name && !sample.e2e_blackhole
                            && sample.live_delay_ms.is_some()
                    })
                })
            } else if emergency_third_relay_only {
                let avoid_departed = self.last_departed_relay.as_deref();
                pick_preferred_backup_excluding_two(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    avoid_departed,
                    None,
                    true,
                )
                .or_else(|| {
                    pick_preferred_backup_excluding_two(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        avoid_departed,
                        None,
                        false,
                    )
                })
            } else {
                pick_preferred_backup(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    None,
                    true,
                )
                .or_else(|| {
                    pick_preferred_backup(
                        &snapshot.samples,
                        backup_priority_order,
                        Some(active_name),
                        None,
                        false,
                    )
                })
            };
            let Some(target) = target else {
                return PreAccelGuardDecision::Hold;
            };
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
                    "当前在用中转「{active_name}」单跳 204 假绿（{active_ms} ms）但经现役出口实时 E2E 探活黑洞，对照备线 E2E 正常，立即熔断切备"
                ),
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
            let Some(target) = pick_preferred_backup(
                &snapshot.samples,
                backup_priority_order,
                Some(active_name),
                Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
                true,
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
                pick_preferred_backup_excluding_two(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    avoid_departed,
                    Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
                    true,
                )
            } else {
                pick_preferred_backup(
                    &snapshot.samples,
                    backup_priority_order,
                    Some(active_name),
                    Some(PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
                    true,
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
    if exclude_a.is_some_and(|ex| ex == s.proxy_name)
        || exclude_b.is_some_and(|ex| ex == s.proxy_name)
    {
        return false;
    }
    if s.e2e_blackhole {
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
                    // Preserve strict equivalence class for equal-priority untested relays so live
                    // 204 RTT breaks ties ahead of arbitrary UUID ordering without breaking
                    // transitivity (both sides must lack persisted metrics).
                    if lr.priority == rr.priority
                        && !relay_has_any_persisted_quality_metric(lr)
                        && !relay_has_any_persisted_quality_metric(rr)
                    {
                        std::cmp::Ordering::Equal
                    } else {
                        cmp_healthy_relays(lr, rr)
                    }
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

fn pick_preferred_backup<'a>(
    samples: &'a [RelayLiveSample],
    priority_order: &[String],
    exclude_name: Option<&str>,
    max_delay_exclusive_ms: Option<u64>,
    require_not_throughput_degraded: bool,
) -> Option<&'a RelayLiveSample> {
    pick_preferred_backup_excluding_two(
        samples,
        priority_order,
        exclude_name,
        None,
        max_delay_exclusive_ms,
        require_not_throughput_degraded,
    )
}

fn pick_preferred_backup_excluding_two<'a>(
    samples: &'a [RelayLiveSample],
    priority_order: &[String],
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

async fn close_guard_zombie_connections_once(
    st: &AppState,
    effective_faulty: &[String],
    keep: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    already_closed: &mut HashSet<String>,
    global_only: bool,
    hold_grace_guard: Option<(crate::commands::TopologyVersion, &HashSet<String>)>,
) -> (usize, HashSet<String>) {
    let mut skipped_due_to_grace: HashSet<String> = HashSet::new();
    let snapshot = match tokio::time::timeout(Duration::from_secs(3), st.adapter.list_connections())
        .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(err)) => {
            tracing::debug!("failed to list Mihomo connections for preaccel guard drain: {err}");
            return (0, skipped_due_to_grace);
        }
        Err(_) => {
            tracing::debug!("timed out listing Mihomo connections for preaccel guard drain");
            return (0, skipped_due_to_grace);
        }
    };

    // Re-check routing version & active smooth-return grace records AFTER `list_connections().await`
    // and again before EVERY delete chunk so a smooth return committed while listing connections
    // can NEVER have its healthy draining streams severed.
    let filter_chunk_faulty = |base: &[String], skipped: &mut HashSet<String>| -> Option<Vec<String>> {
        let Some((expected_ver, hard_dead_names)) = hold_grace_guard else {
            return Some(base.to_vec());
        };
        if !st.is_routing_version(expected_ver) {
            for r in base {
                skipped.insert(r.clone());
            }
            return None;
        }
        let now = Instant::now();
        let mut allowed = Vec::with_capacity(base.len());
        for name in base {
            if !hard_dead_names.contains(name.as_str())
                && st.is_relay_protected_by_smooth_return_grace(
                    expected_ver.core_session_id,
                    name,
                    now,
                )
            {
                skipped.insert(name.clone());
            } else {
                allowed.push(name.clone());
            }
        }
        Some(allowed)
    };

    let Some(live_faulty) = filter_chunk_faulty(effective_faulty, &mut skipped_due_to_grace) else {
        return (0, skipped_due_to_grace);
    };
    if live_faulty.is_empty() {
        return (0, skipped_due_to_grace);
    }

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
    if target_ids.is_empty() {
        return (0, skipped_due_to_grace);
    }

    st.suppress_planned_closes();
    let mut closed = 0usize;
    let mut remaining_faulty = live_faulty;
    let mut narrowed_allowed_ids: Option<HashSet<String>> = None;
    for chunk in target_ids.chunks(8) {
        // Hold a short read guard on `preaccel_hold_drain_barrier` ONLY across filtering + this
        // single <=8 loopback DELETE chunk when `hold_grace_guard` is active. Smooth return
        // publishes its grace record first and briefly drains the write side of this barrier
        // before dispatching L2 reload, creating a strict happens-before boundary with zero
        // late DELETEs arriving after smooth return activates.
        let _hold_barrier_guard = if hold_grace_guard.is_some() {
            Some(st.preaccel_hold_drain_barrier.read().await)
        } else {
            None
        };
        // Re-verify routing version and smooth-return grace right before dispatching each DELETE
        // batch, monotonically shrinking BOTH `remaining_faulty` AND `narrowed_allowed_ids` so an
        // excluded relay can NEVER re-enter a later chunk (even when no further shrink occurs on
        // chunk k+1).
        let Some(chunk_faulty) =
            filter_chunk_faulty(&remaining_faulty, &mut skipped_due_to_grace)
        else {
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
                    if already_closed.insert(conn_id) {
                        closed += 1;
                    }
                }
                Ok((conn_id, Err(CatError::NotFound(_)))) => {
                    already_closed.insert(conn_id);
                }
                Ok((conn_id, Err(err))) => {
                    tracing::debug!(
                        "failed to close zombie preaccel guard connection `{conn_id}`: {err}"
                    );
                }
                Err(join_err) => {
                    tracing::debug!("zombie preaccel guard connection close task failed: {join_err}");
                }
            }
        }
        drop(_hold_barrier_guard);
    }
    (closed, skipped_due_to_grace)
}

#[allow(clippy::too_many_arguments)]
async fn drain_guard_zombie_connections_for_faulty_relays(
    st: &AppState,
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    context_label: &str,
    always_second_pass: bool,
    departed_global_egresses: &[&str],
    hold_grace_guard: Option<(crate::commands::TopologyVersion, &HashSet<String>)>,
    drained_degraded_relays: Option<&mut HashSet<String>>,
) -> usize {
    if !st.adapter.has_live_controller().await {
        return 0;
    }
    let filter_live_targets = |base: &[String], skipped_out: &mut HashSet<String>| -> Option<Vec<String>> {
        if let Some((expected_ver, hard_dead_names)) = hold_grace_guard {
            if !st.is_routing_version(expected_ver) {
                for r in base {
                    skipped_out.insert(r.clone());
                }
                return None;
            }
            let now = Instant::now();
            let mut filtered = Vec::with_capacity(base.len());
            for name in base {
                if !hard_dead_names.contains(name.as_str())
                    && st.is_relay_protected_by_smooth_return_grace(
                        expected_ver.core_session_id,
                        name,
                        now,
                    )
                {
                    skipped_out.insert(name.clone());
                } else {
                    filtered.push(name.clone());
                }
            }
            Some(filtered)
        } else {
            Some(base.to_vec())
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
    let mut skipped_all: HashSet<String> = HashSet::new();
    let Some(effective_faulty) = filter_live_targets(&base_faulty, &mut skipped_all) else {
        if let Some(drained_set) = drained_degraded_relays {
            for r in &skipped_all {
                drained_set.remove(r);
            }
        }
        return 0;
    };
    if effective_faulty.is_empty() {
        if let Some(drained_set) = drained_degraded_relays {
            for r in &skipped_all {
                drained_set.remove(r);
            }
        }
        return 0;
    }

    let affected: HashSet<String> = effective_faulty.iter().cloned().collect();
    st.reset_relay_path_storms_with_departed_list(&affected, departed_global_egresses);
    st.suppress_planned_closes();
    let mut already_closed: HashSet<String> = HashSet::new();
    let (first_pass, skipped_first) = close_guard_zombie_connections_once(
        st,
        &effective_faulty,
        keep,
        healthy_affinity_relays,
        &mut already_closed,
        false,
        hold_grace_guard,
    )
    .await;
    skipped_all.extend(skipped_first);
    let second_pass = if (first_pass > 0 || always_second_pass)
        && !st.shutting_down.load(Ordering::SeqCst)
    {
        tokio::time::sleep(PREACCEL_GUARD_DRAIN_SECOND_PASS_DELAY).await;
        if st.shutting_down.load(Ordering::SeqCst) {
            0
        } else {
            // Strictly monotonic across passes: exclude every relay skipped in pass 1 before
            // re-filtering for pass 2 so an already-protected relay never re-enters if its grace
            // expires between passes.
            let pass2_base: Vec<String> = effective_faulty
                .iter()
                .filter(|name| !skipped_all.contains(name.as_str()))
                .cloned()
                .collect();
            if let Some(second_faulty) = filter_live_targets(&pass2_base, &mut skipped_all)
                .filter(|list| !list.is_empty())
            {
                let (closed_second, skipped_second) = close_guard_zombie_connections_once(
                    st,
                    &second_faulty,
                    keep,
                    healthy_affinity_relays,
                    &mut already_closed,
                    false,
                    hold_grace_guard,
                )
                .await;
                skipped_all.extend(skipped_second);
                closed_second
            } else {
                0
            }
        }
    } else {
        0
    };
    if let Some(drained_set) = drained_degraded_relays {
        for r in &skipped_all {
            drained_set.remove(r);
        }
    }
    let closed = first_pass + second_pass;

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
    closed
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

/// Filter `Hold`-path drain targets against an active smooth-return grace window (`P2 -> P1`):
/// while existing streams are naturally draining on the smoothly departed relay, NEVER sever them
/// over a transient latency spike (`>= 120ms`) or mild throughput dip; only permit draining that
/// departed relay if it is definitively unreachable (`live_delay_ms == None`) or confirmed as an
/// E2E blackhole (`e2e_blackhole`). Any skipped relay is removed from `drained_degraded_relays`.
pub(crate) fn filter_hold_drain_targets_for_smooth_return_grace(
    targets: Vec<String>,
    samples: &[RelayLiveSample],
    drained_degraded_relays: &mut HashSet<String>,
    smooth_graces: &[crate::commands::PreAccelSmoothReturnGrace],
) -> Vec<String> {
    if smooth_graces.is_empty() {
        return targets;
    }
    let mut kept = Vec::with_capacity(targets.len());
    for target in targets {
        if smooth_graces.iter().any(|g| g.departed_relay_name == target) {
            let definitively_broken = samples
                .iter()
                .find(|s| s.proxy_name == target)
                .is_some_and(|s| s.live_delay_ms.is_none() || s.e2e_blackhole);
            if !definitively_broken {
                drained_degraded_relays.remove(&target);
                continue;
            }
        }
        kept.push(target);
    }
    kept
}

/// Anti-ping-pong filter for `Hold`-path Mihomo internal fallback zombie drains: within
/// `PREACCEL_GUARD_SWITCH_COOLDOWN` (120s) after a prior drain, only strictly dead or E2E-blackhole
/// relays may be drained immediately; any suppressed relay is immediately removed from
/// `drained_degraded_relays` so it is never permanently skipped once cooldown expires or it dies.
pub(crate) fn apply_hold_anti_pingpong_filter_and_reconcile_drained(
    raw_targets: Vec<String>,
    samples: &[RelayLiveSample],
    drained_degraded_relays: &mut HashSet<String>,
    last_hold_drain_at: Option<Instant>,
    now: Instant,
) -> Vec<String> {
    let kept = filter_hold_drain_targets_for_anti_pingpong(
        raw_targets.clone(),
        samples,
        last_hold_drain_at,
        now,
    );
    let kept_set: HashSet<&str> = kept.iter().map(String::as_str).collect();
    for raw in &raw_targets {
        if !kept_set.contains(raw.as_str()) {
            drained_degraded_relays.remove(raw);
        }
    }
    kept
}

/// Filter candidate `Hold`-path drain targets during the 120s anti-ping-pong window.
pub(crate) fn filter_hold_drain_targets_for_anti_pingpong(
    targets: Vec<String>,
    samples: &[RelayLiveSample],
    last_hold_drain_at: Option<Instant>,
    now: Instant,
) -> Vec<String> {
    let in_cooldown = last_hold_drain_at
        .is_some_and(|prev| now.saturating_duration_since(prev) < PREACCEL_GUARD_SWITCH_COOLDOWN);
    if !in_cooldown {
        return targets;
    }
    targets
        .into_iter()
        .filter(|name| {
            name == PREACCEL_DEGRADED_DIRECT_TOKEN
                || samples
                    .iter()
                    .find(|s| s.proxy_name == *name)
                    .is_some_and(|s| s.live_delay_ms.is_none() || s.e2e_blackhole)
        })
        .collect()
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
            //    if the departed relay is currently dead/degraded, immediately drain its zombies.
            if let Some(prev) = prev_observed_actual_relay
                .map(str::trim)
                .filter(|n| !is_control_proxy_entry(n))
                && curr_actual != Some(prev)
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
                    if is_control_proxy_entry(name)
                        || curr_actual == Some(name)
                        || lb_members.iter().any(|m| m == name)
                        || protected_affinity_relays.contains(name)
                        || sample.live_delay_ms.is_some()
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
) -> Result<(), CatError> {
    let _ = select_guard_target_confirmed_with_inhibit(st, controller, target, None).await?;
    Ok(())
}

async fn select_guard_target_confirmed_with_inhibit(
    st: &AppState,
    controller: cross_cloud::Controller<'_>,
    target: &str,
    pending_inhibit: Option<super::chain_runtime::PendingSelectorInhibit>,
) -> Result<Option<super::chain_runtime::PendingSelectorInhibit>, CatError> {
    let session = st.routing_snapshot().0.core_session_id;
    if st.chain_runtime.pending_selector(session).is_some() {
        return Err(CatError::Process("国内提速入口上次切换仍待核对".into()));
    }
    st.chain_runtime
        .mark_selector_write_with_inhibit(session, target, pending_inhibit);
    st.bump_route_selection();
    let version = st.routing_snapshot().0;
    st.adapter.select_group_proxy(PREACCEL_SELECT_GROUP, target).await?;
    if !controller.confirms_selection(target).await || !st.is_routing_version(version) {
        return Err(CatError::Process("国内提速入口切换尚未确认".into()));
    }
    Ok(st.chain_runtime.resolve_selector(session, target))
}

async fn reconcile_selector(
    st: &AppState,
    controller: cross_cloud::Controller<'_>,
    guard: &mut PreAccelGuardState,
    expected: &str,
) {
    let Ok(_lock) = st.config_transition_lock.try_lock() else { return };
    let version = st.routing_snapshot().0;
    if st.chain_runtime.pending_selector(version.core_session_id).as_deref() != Some(expected) {
        return;
    }
    let observed = tokio::time::timeout(Duration::from_millis(750), async {
        let selected = controller.get(PREACCEL_SELECT_GROUP).await?;
        let name = selected.now?;
        if !selected.all.contains(&name) { return None; }
        let fallback = if name == PREACCEL_FALLBACK_GROUP {
            Some(controller.get(PREACCEL_FALLBACK_GROUP).await?.now?)
        } else {
            None
        };
        Some((name, fallback))
    }).await.ok().flatten();
    let Some((name, fallback)) = observed else { return };
    if !st.is_routing_version(version) { return; }
    let active = fallback.as_ref().unwrap_or(&name);
    let actual = (!is_control_proxy_entry(active)).then(|| active.clone());
    let effective_direct = active.eq_ignore_ascii_case("DIRECT");
    let pinned_single = !is_control_proxy_entry(&name);
    let resolved_inhibit = st.chain_runtime.resolve_selector(version.core_session_id, expected);
    if name == expected {
        guard.degraded_to_direct_by_guard = name.eq_ignore_ascii_case("DIRECT");
        guard.pinned_backup_by_guard = pinned_single.then(|| name.clone());
        guard.last_switch_at = Some(Instant::now());
        guard.last_switch_was_restore = name == PREACCEL_FALLBACK_GROUP;
        guard.consecutive_recovery_rounds = 0;
        guard.consecutive_high_latency_rounds = 0;
        st.record_preaccel_auto_switch_at();
        st.clear_preaccel_smooth_return_grace();
        // Late readback confirmation of an earlier confirmed-A/B switch: record the deferred
        // per-exit return inhibition idempotently once if still within the 120s freshness window.
        if let Some(inhibit) = resolved_inhibit
            && inhibit.recorded_at.elapsed() <= Duration::from_secs(120)
        {
            for dk in &inhibit.relay_dial_keys {
                let _ = st.record_preaccel_exit_relay_inhibit(
                    &inhibit.entry_key,
                    dk,
                    inhibit.recorded_at,
                );
            }
        }
    } else {
        // Reconcile local guard ownership strictly to observed controller reality even when a
        // different legal carrier is active, without claiming a fresh switch timestamp.
        guard.degraded_to_direct_by_guard = name.eq_ignore_ascii_case("DIRECT");
        guard.pinned_backup_by_guard = pinned_single.then(|| name.clone());
    }
    guard.last_observed_actual_relay = actual.clone();
    // Use pure selection sync (`sync_active_relay_selection_only` / `sync_non_relay_selection`)
    // instead of `update_relay_selection` so pointer reconciliation NEVER fabricates `Some(1)`
    // delay or wipes existing hard-fault evidence.
    if let Some(relay_name) = actual {
        st.chain_runtime
            .sync_active_relay_selection_only(relay_name, pinned_single);
    } else {
        st.chain_runtime
            .sync_non_relay_selection(effective_direct);
    }
    st.bump_route_selection();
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
    )
    .await;
    if matches!(
        outcome,
        PreAccelGuardTickOutcome::MitigatedFaultyRelay
            | PreAccelGuardTickOutcome::FaultyRelayObserved
            | PreAccelGuardTickOutcome::SmoothRestored
    ) {
        forced_cloud_review_verified_healthy = false;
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
) -> PreAccelGuardTickOutcome {
    let has_health_recheck_request = health_recheck_epoch.is_some();
    guard_state.cross_cloud_retry_pending = false;
    if st.take_preaccel_guard_clear_pin() {
        guard_state.pinned_backup_by_guard = None;
        guard_state.e2e_blackholed_relays.clear();
        guard_state.last_departed_relay = None;
        guard_state.last_switch_at = None;
        guard_state.degraded_to_direct_by_guard = false;
        guard_state.consecutive_recovery_rounds = 0;
        guard_state.consecutive_high_latency_rounds = 0;
    }
    if !cfg.preaccel.enabled || !cfg.preaccel.auto_failover {
        guard_state.reset();
        return PreAccelGuardTickOutcome::Noop;
    }

    let has_suspect_e2e_request = suspect_e2e_entry.is_some();
    let has_relay_dial_alerts = !relay_dial_alerts.is_empty();

    let now = Instant::now();
    let current_session_id = st.routing_snapshot().0.core_session_id;
    if let Some((backup_proxy, departed_proxy)) = st
        .chain_runtime
        .peek_emergency_pinned_backup(current_session_id)
    {
        match st
            .adapter
            .get_group_selected_proxy(PREACCEL_SELECT_GROUP)
            .await
        {
            Ok(Some(selected)) if selected == backup_proxy => {
                guard_state.pinned_backup_by_guard = Some(backup_proxy.clone());
                guard_state.last_departed_relay = Some(departed_proxy);
                guard_state.last_switch_at = Some(now);
                guard_state.last_switch_was_restore = false;
                guard_state.degraded_to_direct_by_guard = false;
                guard_state.consecutive_recovery_rounds = 0;
                guard_state.consecutive_high_latency_rounds = 0;
                st.chain_runtime
                    .clear_emergency_pinned_backup(current_session_id, &backup_proxy);
            }
            Ok(Some(_)) => {
                // Controller definitively points elsewhere now; retire the handoff cleanly.
                st.chain_runtime
                    .clear_emergency_pinned_backup(current_session_id, &backup_proxy);
            }
            Ok(None) | Err(_) => {
                // Transient controller timeout/unconfirmed readback: retain the handoff slot
                // so the next tick can still take ownership and restore auto-recovery.
            }
        }
    }
    let has_due_wave_ticket = due_wave_ticket.is_some();
    let wave_ticket_due = has_due_wave_ticket && !high_throughput;
    let suspect_e2e_due = has_suspect_e2e_request
        && !high_throughput
        && guard_state.last_suspect_e2e_check_at.is_none_or(|prev| {
            now.saturating_duration_since(prev) >= PREACCEL_GUARD_SUSPECT_E2E_MIN_INTERVAL
        });
    let ordinary_due = wave_ticket_due
        || should_run_preaccel_guard_check_with_signals(
            cfg.preaccel.enabled,
            cfg.preaccel.auto_failover,
            has_pending_storms,
            has_relay_dial_alerts,
            has_suspect_e2e_request,
            has_health_recheck_request,
            high_throughput,
            guard_state.degraded_to_direct_by_guard,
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
    if let Some(target) = st.chain_runtime.pending_selector(st.routing_snapshot().0.core_session_id) {
        reconcile_selector(st, controller, guard_state, &target).await;
        guard_state.cross_cloud_retry_pending = fast_review;
        requeue_transient_signals();
        return PreAccelGuardTickOutcome::Noop;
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

    // Strictly snapshot debounce flags & batch soft-hold BEFORE locking SQLite (`R1 -> R2: DB`)
    // to pair with writers (`W1: DB -> W2: reset`), eliminating phantom healthy interleavings.
    let debouncing_relay_ids = st.snapshot_active_low_down_debounce_relay_ids();
    let soft_hold_relay_ids =
        st.snapshot_relay_batch_soft_hold_ids(crate::commands::RELAY_BATCH_SOFT_HOLD_TTL);
    let (mut enabled_relays, affinity_relay_ids): (Vec<PreAccelRelay>, HashSet<String>) = st
        .storage
        .lock()
        .ok()
        .map(|db| {
            let relays = db.list_preaccel_relays(true).unwrap_or_default();
            let aff_ids: HashSet<String> = db
                .list_host_relay_affinities()
                .unwrap_or_default()
                .into_values()
                .flat_map(|aff| aff.relay_ids.into_iter())
                .collect();
            (relays, aff_ids)
        })
        .unwrap_or_default();
    if enabled_relays.is_empty() {
        st.sync_known_relay_endpoints(HashSet::new());
        return PreAccelGuardTickOutcome::Noop;
    }
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let (resolved_endpoints, relay_endpoints_by_id) =
        collect_relay_endpoints_with_dns(&enabled_relays).await;
    st.sync_known_relay_endpoints(resolved_endpoints);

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

    let active_is_lb = select_target == PREACCEL_FALLBACK_GROUP && fallback_is_lb;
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
            if active_is_lb && !valid {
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
    // Destination auto-pool coverage is incomplete whenever `PREACCEL_FALLBACK_GROUP`'s member
    // list could not be validly read, omits its own advertised `now` head (e.g. `now=A, all=[]`),
    // OR references LB whose member list is unreadable, malformed, omits its own `now`, or empty.
    let fallback_lb_unexpanded =
        fallback_pool_coverage_incomplete(fallback_info.as_ref(), lb_info.as_ref());

    let all_concrete_relays: Vec<String> = select_info
        .all
        .into_iter()
        .filter(|name| !is_control_proxy_entry(name))
        .collect();
    let mut relay_names: Vec<String> = all_concrete_relays
        .iter()
        .take(MAX_RELAYS_PROBED_PER_TICK)
        .cloned()
        .collect();
    // Always include active/LB/previously-observed concrete relays even when the pool has >8
    // relays so an active relay at position #9+ is never falsely treated as timed out.
    let mut ensure_probed = |candidate: &str| {
        if !is_control_proxy_entry(candidate)
            && all_concrete_relays.iter().any(|n| n == candidate)
            && !relay_names.iter().any(|n| n == candidate)
        {
            relay_names.push(candidate.to_string());
        }
    };
    ensure_probed(&select_target);
    if let Some(fb_raw) = fallback_now_raw.as_deref() {
        ensure_probed(fb_raw);
    }
    for lb_member in &lb_members {
        ensure_probed(lb_member);
    }
    if let Some(prev_actual) = guard_state.last_observed_actual_relay.as_deref() {
        ensure_probed(prev_actual);
    }
    if relay_names.is_empty() {
        return PreAccelGuardTickOutcome::Noop;
    }

    let probe_url = if validate_domestic_probe_url(&cfg.preaccel.probe_url).is_ok() {
        cfg.preaccel.probe_url.trim()
    } else {
        DEFAULT_DOMESTIC_204_PRIMARY
    };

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
            batch.spawn(async move {
                let outcome = probe_relay_domestic_outcome(
                    &client,
                    &host,
                    controller_port,
                    &sec,
                    &proxy_name,
                    &url,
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
        match probe_relay_domestic_outcome(
            http_client,
            ctrl_host,
            controller_port,
            secret,
            active_name,
            probe_url,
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
            match probe_relay_domestic_outcome(
                http_client,
                ctrl_host,
                controller_port,
                secret,
                prev_name,
                probe_url,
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
    guard_state.prune_e2e_blackholes_with_identities(pre_e2e_now, &current_dial_keys);
    for s in &mut samples {
        if guard_state.is_relay_e2e_blackholed(&s.proxy_name, pre_e2e_now) {
            s.e2e_blackhole = true;
        }
    }

    let mut e2e_ab_skipped_busy = false;
    let mut suspect_e2e_completed = false;
    let mut pending_suspect_e2e_hold_log: Option<String> = None;
    let mut pending_ordinary_inhibit: Option<(String, Vec<String>, Instant)> = None;
    let mut pending_wave_relay_fault: Option<super::relay_wave_book::WaveReviewReceipt> = None;
    let mut e2e_verified_backup = None;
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
    if let Some(active_name) = provisional_active_name.as_deref()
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
        let active_soft_held = soft_hold_relay_ids.contains(&active_relay.id);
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
            high_throughput,
            guard_state.last_e2e_verify_at,
            e2e_now,
        );
        if run_wave_ticket_verify || ordinary_e2e_eligible {
            let mut ranked = samples.iter().filter(|sample| {
                sample.proxy_name != active_name && sample.live_delay_ms.is_some()
                    && !sample.e2e_blackhole
                    && cross_cloud::backup_allowed(guard_state, &sample.proxy_name, e2e_now)
            }).collect::<Vec<_>>();
            ranked.sort_by(|left, right| {
                compare_backup_relay_samples(left, right, &relay_lookup, &fallback_order, &samples)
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
                    (String, catcloud_core::storage::PreAccelRelayDialIdentity),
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
                            // Persist conditionally under the 7-column dial identity FIRST; ONLY
                            // publish in-memory blackhole flags / verified backup if DB confirms
                            // the sampled identity still matches (0 rows = stale edit, Err = unknown).
                            let (db_persisted, backup_identity_ok, confirmed_also_failed) =
                                if let Ok(db) = st.storage.lock() {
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
                                        let backup_ok = sampled_backup_identities
                                            .get(&verified.name)
                                            .is_some_and(|(bid, expected)| {
                                                db.get_preaccel_relay(bid).ok().flatten().is_some_and(
                                                    |cur| {
                                                        cur.enabled
                                                            && catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                                                                == *expected
                                                    },
                                                )
                                            });
                                        let mut confirmed_failed: HashSet<String> = HashSet::new();
                                        for failed_name in &verified.also_failed {
                                            if let Some((fid, expected)) =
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
                                        (true, backup_ok, confirmed_failed)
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
                                        }
                                        let dial_key = if sample.proxy_name == active_name {
                                            Some(PreAccelGuardState::relay_dial_key(active_relay))
                                        } else {
                                            sampled_backup_identities
                                                .get(&sample.proxy_name)
                                                .map(|(id, ident)| format!("{id}@{}", ident.fingerprint()))
                                        };
                                        guard_state.mark_relay_e2e_blackhole(
                                            sample.proxy_name.clone(),
                                            dial_key.clone(),
                                            verified_at,
                                        );
                                        if let Some(dk) = dial_key {
                                            if sample.proxy_name == active_name {
                                                confirmed_inhibit_dks.insert(0, dk);
                                            } else if !confirmed_inhibit_dks.contains(&dk) {
                                                confirmed_inhibit_dks.push(dk);
                                            }
                                        }
                                    }
                                }
                                st.reset_relay_low_down_streak(&active_relay.id);
                                st.reset_preaccel_high_priority_healthy_streak(&active_relay.id);
                                st.remove_relay_from_batch_soft_hold(&active_relay.id);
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
    } else {
        Some(select_target.clone())
    };

    let snapshot = PreAccelGuardSnapshot {
        select_target,
        effective_relay_name,
        fallback_group_now: resolved_fallback_now,
        samples,
    };
    st.chain_runtime
        .update_relay_health_with_unknown(&snapshot, &unknown_domestic_relays);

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

    let mut backup_priority_samples: Vec<&RelayLiveSample> = snapshot.samples.iter().collect();
    backup_priority_samples.sort_by(|left, right| {
        compare_backup_relay_samples(left, right, &relay_lookup, &fallback_order, &snapshot.samples)
    });
    let backup_priority_order: Vec<String> = backup_priority_samples
        .into_iter()
        .map(|s| s.proxy_name.clone())
        .collect();

    let eval_now = Instant::now();
    let prev_state = guard_state.clone();
    let prev_observed_actual_relay = guard_state.last_observed_actual_relay.clone();
    let suppress_subcase_3c_blind_switch = snapshot
        .effective_relay_name
        .as_deref()
        .and_then(|name| relay_lookup.get(name))
        .is_some_and(|r| soft_hold_relay_ids.contains(&r.id));
    let is_pinned_on_select = guard_state
        .pinned_backup_by_guard
        .as_deref()
        == Some(snapshot.select_target.as_str());
    let is_guard_degraded_direct = snapshot.select_target.eq_ignore_ascii_case("DIRECT")
        && guard_state.degraded_to_direct_by_guard;
    let inhibited_return_relay_names: HashSet<String> =
        if (is_pinned_on_select || is_guard_degraded_direct)
            && st.has_any_active_preaccel_exit_relay_inhibit(eval_now)
        {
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
                let entry_keys = commands::resolve_active_preaccel_entry_host_keys(
                    &live_cfg, &nodes, &groups, &topology,
                );
                let inhibited_dks =
                    st.snapshot_inhibited_relay_dial_keys_for_entries(&entry_keys, eval_now);
                relay_lookup
                    .iter()
                    .filter(|(_, r)| inhibited_dks.contains(&PreAccelGuardState::relay_dial_key(r)))
                    .map(|(name, _)| name.clone())
                    .collect()
            } else if is_pinned_on_select {
                // Fail-closed while pinned if DB lock is transiently busy or topology just shifted:
                // hold the healthy pinned backup for one more 45s tick rather than risking a rebound.
                relay_lookup.keys().cloned().collect()
            } else {
                // Never block escaping temporary DIRECT outage on a transient DB lock miss.
                HashSet::new()
            }
        } else {
            HashSet::new()
        };
    let mut decision = guard_state.evaluate_with_full_context(
        &snapshot,
        &fallback_order,
        &backup_priority_order,
        fallback_is_lb,
        &lb_members,
        fallback_lb_unexpanded,
        eval_now,
        e2e_verified_backup.as_deref(),
        true,
        suppress_subcase_3c_blind_switch,
        &inhibited_return_relay_names,
    );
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
            lb_members_valid,
            &lb_members,
            &snapshot.samples,
            &confirmed_failed_domestic_relays,
            &unknown_domestic_relays,
        ))
    {
        *guard_state = prev_state.clone();
        decision = PreAccelGuardDecision::Hold;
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
    if let PreAccelGuardDecision::SwitchToBackup { to_relay, to_relay_delay_ms, .. } = &mut decision
        && e2e_verified_backup.as_ref() != Some(to_relay)
        && snapshot.effective_relay_name.as_ref() != Some(to_relay)
    {
        if e2e_config_guard.is_some() {
            *guard_state = prev_state;
            defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
            return PreAccelGuardTickOutcome::Noop;
        }
        let Some(verified) = cross_cloud::check_switch_destination(
            st, cfg, controller, &snapshot, &fallback_order, fallback_now_raw.as_deref(), to_relay,
            &prev_state, &relay_lookup, &inhibited_return_relay_names,
        ).await else {
            *guard_state = prev_state;
            defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
            return PreAccelGuardTickOutcome::Noop;
        };
        let verified_identity_ok = relay_lookup.get(&verified).is_some_and(|sampled| {
            let expected =
                catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(sampled);
            st.storage
                .lock()
                .ok()
                .and_then(|db| db.get_preaccel_relay(&sampled.id).ok().flatten())
                .is_some_and(|cur| {
                    cur.enabled
                        && catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                            == expected
                })
        });
        if !verified_identity_ok {
            *guard_state = prev_state;
            defer_wave_review_on_abort(wave_review_out, *wave_probe_started_out);
            return PreAccelGuardTickOutcome::Noop;
        }
        if let Some(delay) = snapshot.samples.iter().find(|sample| sample.proxy_name == verified)
            .and_then(|sample| sample.live_delay_ms) {
            *to_relay_delay_ms = delay;
        }
        guard_state.pinned_backup_by_guard = Some(verified.clone());
        *to_relay = verified;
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
            let mut observed_global_faulty_relay = active_relay_confirmed_dead;
            if fallback_state_known {
                let smooth_graces = st.snapshot_active_preaccel_smooth_return_graces(
                    version.core_session_id,
                    eval_now,
                );
                let effective_prev_observed = match (
                    prev_observed_actual_relay.as_deref(),
                    snapshot.effective_relay_name.as_deref(),
                ) {
                    (Some(prev), Some(curr))
                        if smooth_graces
                            .iter()
                            .any(|g| prev == g.departed_relay_name && curr == g.new_relay_name) =>
                    {
                        Some(curr)
                    }
                    _ => prev_observed_actual_relay.as_deref(),
                };
                let (raw_faulty_relays, keep_relay) =
                    detect_zombie_relays_to_drain_after_tick_with_context(
                        effective_prev_observed,
                        &mut guard_state.drained_degraded_relays,
                        &snapshot,
                        &decision,
                        &lb_members,
                        &healthy_affinity_relays,
                        is_guard_pinned,
                    );
                let confirmed_raw_faulty_relays = filter_unconfirmed_unknown_hold_targets(
                    raw_faulty_relays,
                    &snapshot.samples,
                    &confirmed_failed_domestic_relays,
                    &unknown_domestic_relays,
                    &mut guard_state.drained_degraded_relays,
                );
                let grace_filtered_relays = filter_hold_drain_targets_for_smooth_return_grace(
                    confirmed_raw_faulty_relays,
                    &snapshot.samples,
                    &mut guard_state.drained_degraded_relays,
                    &smooth_graces,
                );
                let faulty_relays = apply_hold_anti_pingpong_filter_and_reconcile_drained(
                    grace_filtered_relays,
                    &snapshot.samples,
                    &mut guard_state.drained_degraded_relays,
                    guard_state.last_hold_drain_at,
                    eval_now,
                );
                guard_state.last_observed_actual_relay = snapshot.effective_relay_name.clone();
                if !faulty_relays.is_empty() {
                    let has_concrete_faulty = faulty_relays
                        .iter()
                        .any(|r| r != PREACCEL_DEGRADED_DIRECT_TOKEN);
                    let only_degraded_direct = !has_concrete_faulty
                        && faulty_relays
                            .iter()
                            .any(|r| r == PREACCEL_DEGRADED_DIRECT_TOKEN);
                    if is_global_relay_scope && has_concrete_faulty {
                        observed_global_faulty_relay = true;
                    }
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
                    if let Some(prev) = prev_observed_actual_relay
                        .as_deref()
                        .filter(|name| !is_control_proxy_entry(name))
                        .filter(|name| {
                            is_relay_confirmed_faulty_for_cleanup(
                                name,
                                &snapshot.samples,
                                &confirmed_failed_domestic_relays,
                                &unknown_domestic_relays,
                            )
                        })
                    {
                        departed_hints.push(prev);
                    }
                    let hard_dead_names: HashSet<String> = snapshot
                        .samples
                        .iter()
                        .filter(|s| {
                            s.e2e_blackhole
                                || confirmed_failed_domestic_relays.contains(&s.proxy_name)
                        })
                        .map(|s| s.proxy_name.clone())
                        .collect();
                    let closed = drain_guard_zombie_connections_for_faulty_relays(
                        st,
                        &faulty_relays,
                        keep_relay.as_deref(),
                        &healthy_affinity_relays,
                        &context_label,
                        only_degraded_direct,
                        &departed_hints,
                        Some((version, &hard_dead_names)),
                        Some(&mut guard_state.drained_degraded_relays),
                    )
                    .await;
                    if closed > 0 {
                        drained_any = true;
                        if has_concrete_faulty {
                            guard_state.last_hold_drain_at = Some(Instant::now());
                        }
                        commands::emit_runtime_snapshot(app_h, st);
                    }
                }
            }
            if let Some(msg) = pending_suspect_e2e_hold_log {
                st.log_app_event("info", "国内提速", &msg);
            }
            if drained_any && observed_global_faulty_relay && is_global_relay_scope {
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
        } => {
            let from_faulty_relay = !is_control_proxy_entry(from_target);
            let from_degraded_direct = from_target.trim().eq_ignore_ascii_case("DIRECT")
                || (from_target.trim() == PREACCEL_FALLBACK_GROUP
                    && snapshot.effective_relay_name.is_none());
            let ordinary_pending_inhibit =
                if e2e_verified_backup.as_deref() == Some(to_relay.as_str()) {
                    pending_ordinary_inhibit.take().map(|(entry_key, relay_dial_keys, recorded_at)| {
                        super::chain_runtime::PendingSelectorInhibit {
                            entry_key,
                            relay_dial_keys,
                            recorded_at,
                        }
                    })
                } else {
                    None
                };
            match select_guard_target_confirmed_with_inhibit(
                st,
                controller,
                to_relay,
                ordinary_pending_inhibit,
            )
            .await
            {
                Ok(confirmed_inhibit) => {
                    let (raw_faulty_relays, keep_relay) =
                        detect_zombie_relays_to_drain_after_tick_with_context(
                            prev_observed_actual_relay.as_deref(),
                            &mut guard_state.drained_degraded_relays,
                            &snapshot,
                            &decision,
                            &lb_members,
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
                    guard_state.last_observed_actual_relay = Some(to_relay.clone());
                    let mut departed_hints: Vec<&str> = Vec::new();
                    if from_degraded_direct {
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
                    }
                    if !faulty_relays.is_empty() {
                        let pre_affected: HashSet<String> = faulty_relays.iter().cloned().collect();
                        st.reset_relay_path_storms_with_departed_list(
                            &pre_affected,
                            &departed_hints,
                        );
                    }
                    st.chain_runtime.update_relay_selection(
                        Some(to_relay.clone()),
                        false,
                        true,
                        &[],
                        Duration::from_secs(180),
                    );
                    if !faulty_relays.is_empty() {
                        let drain_label = if from_degraded_direct {
                            format!("国内提速已从临时降级 DIRECT 恢复并切至「{to_relay}」")
                        } else {
                            format!("运行时看门狗熔断切备至「{to_relay}」")
                        };
                        let closed = drain_guard_zombie_connections_for_faulty_relays(
                            st,
                            &faulty_relays,
                            keep_relay.as_deref(),
                            &healthy_affinity_relays,
                            &drain_label,
                            from_faulty_relay || from_degraded_direct,
                            &departed_hints,
                            None,
                            None,
                        )
                        .await;
                        if closed > 0 && (from_faulty_relay || from_degraded_direct) {
                            if from_faulty_relay {
                                guard_state.last_hold_drain_at = Some(Instant::now());
                            }
                        }
                    }
                    let mut inhibit_suffix = String::new();
                    if let Some(inhibit) = confirmed_inhibit {
                        for (idx, dk) in inhibit.relay_dial_keys.iter().enumerate() {
                            let (strikes, dur) = st.record_preaccel_exit_relay_inhibit(
                                &inhibit.entry_key,
                                dk,
                                inhibit.recorded_at,
                            );
                            if idx == 0 {
                                inhibit_suffix = format!(
                                    "；对该出口抑制回切 {} 分钟（第 {} 次）",
                                    dur.as_secs() / 60,
                                    strikes
                                );
                            }
                        }
                    }
                    st.log_app_event(
                        "warning",
                        "国内提速",
                        &format!(
                            "运行时看门狗熔断切备：{from_target} -> {to_relay}（实测 {to_relay_delay_ms} ms，原因：{reason}；已启用 {} 秒防乒乓冷却{inhibit_suffix}）",
                            PREACCEL_GUARD_SWITCH_COOLDOWN.as_secs()
                        ),
                    );
                    st.record_preaccel_auto_switch_at();
                    st.clear_preaccel_smooth_return_grace();
                    for faulty_name in &faulty_relays {
                        if let Some(relay) = relay_lookup.get(faulty_name.as_str()) {
                            st.reset_preaccel_high_priority_healthy_streak(&relay.id);
                        }
                    }
                    if from_faulty_relay && enabled_relays.len() >= 2 {
                        st.request_active_relay_throughput_audit(Some(to_relay.clone()), true);
                    }
                    commands::emit_runtime_snapshot(app_h, st);
                    commands::emit_relays_updated(app_h);
                    commands::refresh_tray(app_h, st);
                    let from_confirmed_faulty = from_faulty_relay
                        && (confirmed_failed_domestic_relays.contains(from_target.as_str())
                            || snapshot.samples.iter().any(|s| {
                                s.proxy_name == *from_target
                                    && (s.e2e_blackhole
                                        || s.throughput_degraded
                                        || s.live_delay_ms
                                            .is_some_and(|ms| ms >= PREACCEL_GUARD_HIGH_LATENCY_MS))
                            }));
                    if from_confirmed_faulty {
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
                    let from_confirmed_faulty = from_faulty_relay
                        && (confirmed_failed_domestic_relays.contains(from_target.as_str())
                            || snapshot.samples.iter().any(|s| {
                                s.proxy_name == *from_target
                                    && (s.e2e_blackhole
                                        || s.throughput_degraded
                                        || s.live_delay_ms
                                            .is_some_and(|ms| ms >= PREACCEL_GUARD_HIGH_LATENCY_MS))
                            }));
                    if from_confirmed_faulty {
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
            match select_guard_target_confirmed(st, controller, "DIRECT").await {
                Ok(()) => {
                    let (raw_faulty_relays, keep_relay) =
                        detect_zombie_relays_to_drain_after_tick_with_context(
                            prev_observed_actual_relay.as_deref(),
                            &mut guard_state.drained_degraded_relays,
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
                        &mut guard_state.drained_degraded_relays,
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
                    st.clear_active_relay_throughput_audit();
                    st.chain_runtime.update_relay_selection(
                        None,
                        true,
                        false,
                        &[],
                        Duration::from_secs(180),
                    );
                    if !faulty_relays.is_empty() {
                        drain_guard_zombie_connections_for_faulty_relays(
                            st,
                            &faulty_relays,
                            keep_relay.as_deref(),
                            &healthy_affinity_relays,
                            "国内提速全池中转不可达已降级 DIRECT",
                            true,
                            &departed_hints,
                            None,
                            None,
                        )
                        .await;
                    }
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
            match select_guard_target_confirmed(st, controller, PREACCEL_FALLBACK_GROUP).await {
                Ok(()) => {
                    // Smooth recovery from a healthy pinned backup relay never severs connections,
                    // whereas recovering from temporary degraded `DIRECT` MUST drain trapped
                    // overseas tunnels (`DIRECT` + `PREACCEL_SELECT_GROUP`/`PREACCEL_FALLBACK_GROUP`)
                    // so H2 pools immediately move back onto the recovered domestic relay.
                    let (faulty_relays, keep_relay) =
                        detect_zombie_relays_to_drain_after_tick_with_context(
                            prev_observed_actual_relay.as_deref(),
                            &mut guard_state.drained_degraded_relays,
                            &snapshot,
                            &decision,
                            &lb_members,
                            &healthy_affinity_relays,
                            false,
                        );
                    guard_state.last_observed_actual_relay = if fallback_is_lb {
                        None
                    } else if from_target.trim().eq_ignore_ascii_case("DIRECT") {
                        // Prefer the actual healthy fallback head when present so live runtime
                        // selection tracking matches what `PREACCEL_FALLBACK_GROUP` really routes
                        // through instead of a lower-priority relay with slightly lower RTT.
                        snapshot
                            .fallback_group_now
                            .as_deref()
                            .filter(|fb_name| {
                                !is_control_proxy_entry(fb_name)
                                    && snapshot
                                        .samples
                                        .iter()
                                        .find(|s| s.proxy_name == *fb_name)
                                        .is_some_and(|s| !is_live_sample_faulty(s))
                            })
                            .map(str::to_string)
                            .or_else(|| Some(recovered_relay.clone()))
                    } else {
                        snapshot
                            .fallback_group_now
                            .clone()
                            .or_else(|| Some(recovered_relay.clone()))
                    };
                    let departed_hints: Vec<&str> =
                        if from_target.trim().eq_ignore_ascii_case("DIRECT") {
                            vec!["DIRECT"]
                        } else {
                            Vec::new()
                        };
                    if !faulty_relays.is_empty() {
                        let pre_affected: HashSet<String> = faulty_relays.iter().cloned().collect();
                        st.reset_relay_path_storms_with_departed_list(
                            &pre_affected,
                            &departed_hints,
                        );
                    }
                    st.chain_runtime.update_relay_selection(
                        guard_state.last_observed_actual_relay.clone(),
                        false,
                        false,
                        &[],
                        Duration::from_secs(180),
                    );
                    if !faulty_relays.is_empty() {
                        drain_guard_zombie_connections_for_faulty_relays(
                            st,
                            &faulty_relays,
                            keep_relay.as_deref(),
                            &healthy_affinity_relays,
                            &format!(
                                "国内提速中转已恢复（{recovered_relay}）并切回「{PREACCEL_FALLBACK_GROUP}」"
                            ),
                            true,
                            &departed_hints,
                            None,
                            None,
                        )
                        .await;
                    }
                    st.record_preaccel_auto_switch_at();
                    st.clear_preaccel_smooth_return_grace();
                    st.log_app_event(
                        "info",
                        "国内提速",
                        &format!(
                            "国内提速中转已恢复健康（{recovered_relay} 实测 {recovered_delay_ms} ms），已从「{from_target}」平滑切回「{PREACCEL_FALLBACK_GROUP}」（{reason}）"
                        ),
                    );
                    commands::emit_runtime_snapshot(app_h, st);
                    commands::emit_relays_updated(app_h);
                    commands::refresh_tray(app_h, st);
                    PreAccelGuardTickOutcome::SmoothRestored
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
        //    otherwise 6-minute idle cadence.
        assert!(should_run_active_relay_e2e_check(true, false, true, Some(t0), t0 + Duration::from_secs(5)));
        assert!(should_run_active_relay_e2e_check(false, true, true, Some(t0), t0 + Duration::from_secs(5)));
        assert!(!should_run_active_relay_e2e_check(false, false, true, None, t0));
        assert!(!should_run_active_relay_e2e_check(
            false,
            false,
            false,
            Some(t0),
            t0 + Duration::from_secs(300)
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
            },
            crate::commands::PreAccelSmoothReturnGrace {
                id: 2,
                core_session_id: 1,
                departed_relay_name: "Relay-P2".to_string(),
                new_relay_name: "Relay-P1".to_string(),
                started_at: now,
                grace_duration: Duration::from_secs(1800),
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
        let hard_dead = HashSet::new();
        let healthy_aff = HashSet::new();
        let (closed, skipped) = close_guard_zombie_connections_once(
            &state,
            &["Relay-B".to_string(), "Relay-A".to_string()],
            Some("Relay-P1"),
            &healthy_aff,
            &mut already_closed,
            false,
            Some((version, &hard_dead)),
        )
        .await;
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
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
                RelayLiveSample {
                    proxy_name: "Ali-HZ-443".to_string(),
                    live_delay_ms: Some(46),
                    throughput_degraded: false,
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
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
            RelayLiveSample {
                proxy_name: "Relay-B".to_string(),
                live_delay_ms: Some(30),
                throughput_degraded: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
            RelayLiveSample {
                proxy_name: "Relay-C".to_string(),
                live_delay_ms: Some(35),
                throughput_degraded: false,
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
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
                RelayLiveSample {
                    proxy_name: "Relay-B".to_string(),
                    live_delay_ms: Some(30),
                    throughput_degraded: false,
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
                RelayLiveSample {
                    proxy_name: "Relay-C".to_string(),
                    live_delay_ms: None,
                    throughput_degraded: false,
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
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
            RelayLiveSample {
                proxy_name: "Relay-B".into(),
                live_delay_ms: None,
                throughput_degraded: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            },
            RelayLiveSample {
                proxy_name: "Relay-C".into(),
                live_delay_ms: None,
                throughput_degraded: false,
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
                    low_down_debouncing: false,
                    e2e_blackhole: false,
                },
                RelayLiveSample {
                    proxy_name: "Relay-B".into(),
                    live_delay_ms: Some(30),
                    throughput_degraded: false,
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
}
