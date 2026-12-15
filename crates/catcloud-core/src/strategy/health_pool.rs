//! Lightweight runtime node health pool for multi-select groups.
//!
//! Tracks per-node EWMA smoothed latency, latest raw RTT, gradual penalty & exponential
//! cooldown backoff (`60s -> 180s -> 600s`, never permanently banning a node), background
//! round-robin sweep cursors, and two-consecutive-full-healthy recovery with a half-penalty
//! probation stage to prevent flapping.

use crate::error::CatResult;
use crate::paths::AppPaths;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// EWMA smoothing factor (`alpha = 0.35`): responsive to real shifts while damping spikes.
pub const EWMA_ALPHA: f64 = 0.35;

/// Score penalty added on each confirmed `Degraded` (1/2) dual probe.
pub const DEGRADED_PENALTY_STEP: f64 = 18.0;

/// Maximum cumulative penalty applied solely from `Degraded` probes.
pub const DEGRADED_PENALTY_CAP: f64 = 45.0;

/// Base score penalty when a node enters confirmed `Failed` (0/2) backoff.
pub const FAILED_PENALTY_BASE: f64 = 120.0;

/// Additional penalty per backoff stage (`1..=3`).
pub const FAILED_PENALTY_STAGE_STEP: f64 = 40.0;

/// Maximum exponential backoff stage (`1 -> 60s`, `2 -> 180s`, `3 -> 600s`).
pub const MAX_BACKOFF_STAGE: u8 = 3;

/// Exponential cooldown ladder in seconds for backoff stages `1`, `2`, and `3`.
pub const BACKOFF_COOLDOWN_SECS: [u64; 3] = [60, 180, 600];

/// Strong cooldown duration (15 minutes) applied after a confirmed high-concurrency session storm.
pub const SESSION_STORM_COOLDOWN_SECS: u64 = 900;
/// Escalated in-memory cooldown ladder (15m -> 45m -> 2h) for repeated confirmed session storms
/// within [`SESSION_STORM_ESCALATION_WINDOW_SECS`], preventing chronic bad backups from bouncing
/// back every 15 minutes without writing permanent SQLite taint under shared-cloud `RecoverOnly`.
pub const SESSION_STORM_COOLDOWN_LADDER_SECS: [u64; 3] = [900, 2700, 7200];
/// Sliding monotonic window (4 hours) over which repeated session storms escalate cooldown tiers.
pub const SESSION_STORM_ESCALATION_WINDOW_SECS: u64 = 4 * 60 * 60;
/// In-memory instability demotion window (2 hours) after a confirmed session storm so recently
/// storm-failing nodes remain ranked strictly behind stable peers even after their 15m hard
/// cooldown expires, while still decaying cleanly in memory without persistent SQLite taint.
pub const RUNTIME_STORM_DEMOTION_WINDOW_SECS: u64 = 2 * 60 * 60;
const MAX_RECENT_STORM_TIMESTAMPS: usize = 8;
/// Short deduplication window (30s) preventing duplicate storm-ladder increments when the same
/// active node triggers back-to-back storm evaluations (e.g. empty candidate pool or shared node
/// across multiple groups within one watchdog cycle).
const SESSION_STORM_DEDUPE_WINDOW_SECS: u64 = 30;
pub const VERIFIED_LANDING_COOLDOWN_SECS: u64 = 900;

/// Base score penalty applied after a confirmed high-concurrency session storm.
pub const SESSION_STORM_PENALTY_BASE: f64 = 240.0;

/// Independent cooldown duration (15 minutes) applied to a switched-out node after consecutive
/// account-guard L1 TLS-stall timeouts, preventing immediate bounce-back without mislabeling an
/// unswitched active node as hard-offline `"cooldown"`.
pub const L1_STALL_COOLDOWN_SECS: u64 = 900;

/// Base score penalty applied while a switched-out node is inside active `l1_stall_cooldown`.
pub const L1_STALL_PENALTY_BASE: f64 = 180.0;

/// Consecutive 2/2 `FullHealthy` probes required to lift cooldown / backoff.
pub const RECOVERY_STREAK_REQUIRED: u32 = 2;

/// Minimum interval between routine lightweight background sweeps of the same node.
pub const BACKGROUND_SWEEP_MIN_INTERVAL: Duration = Duration::from_secs(45);

/// Minimum interval between low-frequency recovery probes of the same penalized node.
pub const RECOVERY_CHECK_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Dual-endpoint 204 health probe outcome recorded into [`NodeHealthPool`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeDualHealth {
    /// Both independent probe targets succeeded (2/2).
    FullHealthy,
    /// Exactly one probe target succeeded (1/2) or soft degradation confirmed.
    Degraded,
    /// Confirmed failure (0/2) after retry-before-penalize verification.
    Failed,
}

/// Compact runtime health hint DTO exposed to the UI via `RuntimeInfoDto.node_health_hints`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NodeHealthHintDto {
    pub latency_ms: Option<f64>,
    /// One of `"healthy"`, `"degraded"`, `"cooldown"`, or `"probation"`.
    pub status: String,
    pub cooldown_remaining_sec: u64,
    /// Human-readable Chinese reason explaining current runtime health / penalty status.
    #[serde(default)]
    pub reason: String,
    /// Structured lifecycle stage (`"healthy"`, `"degraded"`, `"cooldown_s1"`, `"cooldown_s2"`,
    /// `"cooldown_s3"`, `"recovery_pending"`, or `"probation"`).
    #[serde(default)]
    pub stage: String,
    /// UTC Unix timestamp in milliseconds of the latest confirmed background health probe.
    #[serde(default)]
    pub probed_at_ms: Option<i64>,
}

/// Per-node runtime health metrics, penalty, cooldown, and recovery state.
#[derive(Debug, Clone, Default)]
pub struct RuntimeNodeHealth {
    pub ewma_latency_ms: Option<f64>,
    pub last_raw_latency_ms: Option<f64>,
    pub last_health: Option<RuntimeDualHealth>,
    pub penalty_score: f64,
    pub backoff_stage: u8,
    pub cooldown_until: Option<Instant>,
    /// Dedicated cooldown deadline for confirmed session storms (`>= 900s`), monotonic `max`
    /// and immune to routine L0 probe resets (`reset_node`).
    pub storm_cooldown_until: Option<Instant>,
    /// Sliding in-memory history (up to 4 hours) of `(timestamp, severity_weight)` entries for
    /// confirmed session-storm failures (`1` = normal storm, `2` = rapid bad-backup emergency
    /// escape), powering escalating cooldowns (`900s -> 2700s -> 7200s`) and a 2-hour in-memory
    /// instability demotion tier without writing persistent SQLite taint.
    pub recent_storm_timestamps: VecDeque<(Instant, u8)>,
    pub landing_cooldown_until: Option<Instant>,
    /// Independent 15-minute demotion cooldown applied ONLY after a node is switched out due to
    /// consecutive account-guard L1 TLS-stall timeouts. Intentionally excluded from
    /// [`Self::effective_cooldown_until`] so an active node is never falsely marked red `"cooldown"`,
    /// yet immune to 25s light 204 probes and routine L0 `reset_node_at` whitewashing.
    pub l1_stall_cooldown_until: Option<Instant>,
    pub recovery_streak: u32,
    pub probation_remaining: u8,
    pub last_probed_at: Option<Instant>,
    pub last_probed_at_utc_ms: Option<i64>,
    pub last_recovery_check_at: Option<Instant>,
}

impl RuntimeNodeHealth {
    pub fn effective_cooldown_until(&self) -> Option<Instant> {
        self.cooldown_until.max(self.storm_cooldown_until).max(self.landing_cooldown_until)
    }

    fn is_in_landing_cooldown(&self, now: Instant) -> bool {
        self.landing_cooldown_until.is_some_and(|until| until > now)
    }

    /// Returns `true` while the node is actively inside its storm strong-cooldown window.
    pub fn is_in_storm_cooldown(&self, now: Instant) -> bool {
        self.storm_cooldown_until.is_some_and(|until| until > now)
    }

    /// Count confirmed in-memory session-storm failures recorded within `window` ending at `now`.
    pub fn recent_storm_count(&self, now: Instant, window: Duration) -> usize {
        self.recent_storm_timestamps
            .iter()
            .filter(|&&(ts, _)| now.saturating_duration_since(ts) <= window)
            .count()
    }

    /// In-memory instability tier (`0 = stable`, `1 = confirmed session storm within 2h`).
    /// Decays automatically without mutating SQLite, preventing short-lived bad backups from
    /// jumping ahead of stable nodes right after their hard cooldown expires.
    pub fn runtime_instability_tier(&self, now: Instant) -> u8 {
        if self.recent_storm_count(
            now,
            Duration::from_secs(RUNTIME_STORM_DEMOTION_WINDOW_SECS),
        ) > 0
        {
            1
        } else {
            0
        }
    }

    /// Returns `true` while the node is actively inside its independent L1 TLS-stall cooldown window.
    pub fn is_in_l1_stall_cooldown(&self, now: Instant) -> bool {
        self.l1_stall_cooldown_until.is_some_and(|until| until > now)
    }

    /// Remaining L1 TLS-stall cooldown duration in whole seconds (rounded up to at least 1s while active).
    pub fn l1_stall_cooldown_remaining_sec(&self, now: Instant) -> u64 {
        let Some(until) = self.l1_stall_cooldown_until else {
            return 0;
        };
        let Some(rem) = until.checked_duration_since(now) else {
            return 0;
        };
        if rem.is_zero() {
            return 0;
        }
        let secs = rem.as_secs();
        if rem.subsec_nanos() > 0 {
            secs.saturating_add(1)
        } else {
            secs
        }
    }

    /// Effective runtime score penalty at monotonic timestamp `now`, incorporating active
    /// `l1_stall_cooldown` (`L1_STALL_PENALTY_BASE`) while dropping expired pure L1-stall residual
    /// penalties once the 15-minute window has elapsed.
    pub fn effective_penalty_score(&self, now: Instant) -> f64 {
        let base = if self.penalty_score.is_finite() && self.penalty_score > 0.0 {
            self.penalty_score
        } else {
            0.0
        };
        if self.is_in_l1_stall_cooldown(now) {
            base.max(L1_STALL_PENALTY_BASE)
        } else if self.l1_stall_cooldown_until.is_some()
            && self.backoff_stage == 0
            && self.cooldown_until.is_none()
            && self.storm_cooldown_until.is_none()
            && self.probation_remaining == 0
            && !matches!(
                self.last_health,
                Some(RuntimeDualHealth::Degraded | RuntimeDualHealth::Failed)
            )
        {
            0.0
        } else {
            base
        }
    }

    /// Returns `true` while the node is actively inside its backoff or storm cooldown window.
    pub fn is_in_cooldown(&self, now: Instant) -> bool {
        self.effective_cooldown_until()
            .is_some_and(|until| until > now)
    }

    /// Remaining cooldown duration in whole seconds (rounded up to at least 1s while active).
    pub fn cooldown_remaining_sec(&self, now: Instant) -> u64 {
        let Some(until) = self.effective_cooldown_until() else {
            return 0;
        };
        let Some(rem) = until.checked_duration_since(now) else {
            return 0;
        };
        if rem.is_zero() {
            return 0;
        }
        let secs = rem.as_secs();
        if rem.subsec_nanos() > 0 {
            secs.saturating_add(1)
        } else {
            secs
        }
    }

    /// Returns `true` if this node still carries any active cooldown, L1 stall cooldown, backoff,
    /// penalty, or probation.
    pub fn needs_recovery_attention(&self) -> bool {
        self.cooldown_until.is_some()
            || self.storm_cooldown_until.is_some()
            || self.l1_stall_cooldown_until.is_some()
            || self.backoff_stage > 0
            || self.penalty_score > 1e-6
            || self.probation_remaining > 0
    }

    /// Categorize runtime status for UI hints (`"healthy" | "degraded" | "cooldown" | "probation"`).
    pub fn status_label(&self, now: Instant) -> &'static str {
        if self.is_in_cooldown(now) {
            "cooldown"
        } else if self.is_in_l1_stall_cooldown(now) {
            "degraded"
        } else if self.probation_remaining > 0 {
            "probation"
        } else if self.backoff_stage > 0
            || self.effective_penalty_score(now) > 1e-6
            || matches!(
                self.last_health,
                Some(RuntimeDualHealth::Degraded | RuntimeDualHealth::Failed)
            )
        {
            "degraded"
        } else {
            "healthy"
        }
    }

    /// Return a structured stage identifier for observability & diagnostics.
    pub fn stage_label(&self, now: Instant) -> String {
        if self.is_in_storm_cooldown(now) {
            "storm_cooldown".to_string()
        } else if self.is_in_cooldown(now) {
            format!("cooldown_s{}", self.backoff_stage.max(1))
        } else if self.is_in_l1_stall_cooldown(now) {
            "l1_stall_cooldown".to_string()
        } else if self.probation_remaining > 0 {
            "probation".to_string()
        } else if self.backoff_stage > 0
            || self.cooldown_until.is_some()
            || self.storm_cooldown_until.is_some()
            || self.l1_stall_cooldown_until.is_some()
        {
            "recovery_pending".to_string()
        } else if self.effective_penalty_score(now) > 1e-6
            || matches!(
                self.last_health,
                Some(RuntimeDualHealth::Degraded | RuntimeDualHealth::Failed)
            )
        {
            "degraded".to_string()
        } else {
            "healthy".to_string()
        }
    }

    /// Return a concise, user-facing Chinese explanation of the current health state.
    pub fn reason_zh(&self, now: Instant) -> String {
        if self.is_in_landing_cooldown(now) {
            let remaining = self.cooldown_remaining_sec(now);
            format!("多条上游线路复测均无法连接此落地，冷却剩余 {remaining}s")
        } else if self.is_in_storm_cooldown(now) {
            let rem = self.cooldown_remaining_sec(now);
            format!("近期高并发断流风暴，强冷却保护中（剩余 {rem}s）")
        } else if self.is_in_cooldown(now) {
            let rem = self.cooldown_remaining_sec(now);
            let stage = self.backoff_stage.max(1);
            format!("连续探测超时，冷却退避中（第 {stage} 阶，剩余 {rem}s）")
        } else if self.is_in_l1_stall_cooldown(now) {
            let rem = self.l1_stall_cooldown_remaining_sec(now);
            format!("近期连续保号 TLS 慢握手超时，冷却保护中（剩余 {rem}s）")
        } else if self.probation_remaining > 0 {
            "恢复观察中（半罚分保护，避免抖动回切）".to_string()
        } else if self.backoff_stage > 0
            || self.cooldown_until.is_some()
            || self.storm_cooldown_until.is_some()
            || self.l1_stall_cooldown_until.is_some()
        {
            if self.recovery_streak > 0 {
                format!(
                    "恢复观察中（已连续通过 {}/{} 次双源检测）",
                    self.recovery_streak, RECOVERY_STREAK_REQUIRED
                )
            } else if self.l1_stall_cooldown_until.is_some()
                && self.backoff_stage == 0
                && self.cooldown_until.is_none()
                && self.storm_cooldown_until.is_none()
            {
                "近期保号 TLS 慢握手冷却到期，等待恢复复测".to_string()
            } else {
                "连续探测超时，冷却到期等待恢复复测".to_string()
            }
        } else if matches!(self.last_health, Some(RuntimeDualHealth::Degraded))
            || self.effective_penalty_score(now) > 1e-6
        {
            "双源半残降权（仅单侧探测通过）".to_string()
        } else if matches!(self.last_health, Some(RuntimeDualHealth::Failed)) {
            "连续探测超时，降权待恢复".to_string()
        } else {
            "双源探测正常".to_string()
        }
    }
}

/// Convert a backoff stage (`1..=3`) to its cooldown duration in seconds (`60 -> 180 -> 600`).
pub fn backoff_cooldown_secs(stage: u8) -> u64 {
    if stage == 0 {
        return 0;
    }
    let idx = (stage.saturating_sub(1) as usize).min(BACKOFF_COOLDOWN_SECS.len() - 1);
    BACKOFF_COOLDOWN_SECS[idx]
}

/// In-memory runtime health pool shared by the background watchdog and strategy evaluator.
#[derive(Debug, Default, Clone)]
pub struct NodeHealthPool {
    nodes: HashMap<String, RuntimeNodeHealth>,
    group_cursors: HashMap<String, usize>,
}

impl NodeHealthPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrow runtime health state for a node if tracked.
    pub fn get(&self, node_id: &str) -> Option<&RuntimeNodeHealth> {
        self.nodes.get(node_id)
    }

    /// Number of currently tracked nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when no nodes are tracked.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Record a confirmed dual-probe outcome at monotonic timestamp `now`, stamping the current
    /// UTC Unix millisecond wall-clock time for cross-source freshness comparison.
    ///
    /// Callers should perform retry-before-penalize (e.g. an immediate 1.5s re-check on first
    /// failure) before recording `RuntimeDualHealth::Failed` so transient jitter never triggers
    /// heavy backoff.
    pub fn record_probe_result(
        &mut self,
        node_id: &str,
        health: RuntimeDualHealth,
        raw_latency_ms: Option<f64>,
        now: Instant,
    ) {
        self.record_probe_result_at_utc(
            node_id,
            health,
            raw_latency_ms,
            now,
            chrono::Utc::now().timestamp_millis(),
        );
    }

    /// Record a confirmed dual-probe outcome at monotonic timestamp `now` with an explicit UTC
    /// Unix millisecond timestamp `probed_at_ms`.
    pub fn record_probe_result_at_utc(
        &mut self,
        node_id: &str,
        health: RuntimeDualHealth,
        raw_latency_ms: Option<f64>,
        now: Instant,
        probed_at_ms: i64,
    ) {
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let entry = self.nodes.entry(trimmed.to_string()).or_default();
        let was_needing_recovery = entry.needs_recovery_attention();

        // While a node is inside an unexpired session-storm strong cooldown, ignore light
        // `FullHealthy` probes BEFORE updating EWMA latency or overwriting `last_health` so
        // `live_latency_ms` and UI diagnostics never leak a falsely healthy latency.
        if health == RuntimeDualHealth::FullHealthy
            && (entry.is_in_storm_cooldown(now) || entry.is_in_landing_cooldown(now)) {
            entry.last_probed_at = Some(now);
            entry.last_probed_at_utc_ms = Some(probed_at_ms);
            if was_needing_recovery {
                entry.last_recovery_check_at = Some(now);
            }
            entry.recovery_streak = 0;
            return;
        }

        // Likewise, while a switched-out node is inside an unexpired L1 TLS-stall cooldown,
        // 25s lightweight 204 `FullHealthy` probes must NEVER whitewash `l1_stall_cooldown_until`
        // or its demotion penalty (still refreshing `last_probed_at` so sweeps respect cadence).
        if health == RuntimeDualHealth::FullHealthy && entry.is_in_l1_stall_cooldown(now) {
            entry.last_probed_at = Some(now);
            entry.last_probed_at_utc_ms = Some(probed_at_ms);
            if was_needing_recovery {
                entry.last_recovery_check_at = Some(now);
            }
            entry.penalty_score = entry.penalty_score.max(L1_STALL_PENALTY_BASE);
            entry.recovery_streak = 0;
            return;
        }

        entry.last_probed_at = Some(now);
        entry.last_probed_at_utc_ms = Some(probed_at_ms);
        if was_needing_recovery {
            entry.last_recovery_check_at = Some(now);
        }

        if let Some(ms) = raw_latency_ms.filter(|v| v.is_finite() && *v > 0.0) {
            entry.last_raw_latency_ms = Some(ms);
            entry.ewma_latency_ms = Some(match entry.ewma_latency_ms {
                Some(prev) if prev.is_finite() && prev > 0.0 => {
                    EWMA_ALPHA * ms + (1.0 - EWMA_ALPHA) * prev
                }
                _ => ms,
            });
        }

        match health {
            RuntimeDualHealth::FullHealthy => {
                entry.last_health = Some(RuntimeDualHealth::FullHealthy);

                // Never lift an unexpired session-storm or L1-stall cooldown early on light probes.
                if entry.is_in_storm_cooldown(now) || entry.is_in_l1_stall_cooldown(now) {
                    entry.recovery_streak = 0;
                    return;
                }

                let in_cooldown_or_unrecovered = entry.cooldown_until.is_some()
                    || entry.storm_cooldown_until.is_some()
                    || entry.l1_stall_cooldown_until.is_some()
                    || entry.backoff_stage > 0
                    || (entry.penalty_score > 1e-6 && entry.probation_remaining == 0);

                if in_cooldown_or_unrecovered {
                    entry.recovery_streak = entry.recovery_streak.saturating_add(1);
                    if entry.recovery_streak >= RECOVERY_STREAK_REQUIRED {
                        let pure_l1_stall_expired = entry.l1_stall_cooldown_until.is_some()
                            && entry.backoff_stage == 0
                            && entry.cooldown_until.is_none()
                            && entry.storm_cooldown_until.is_none()
                            && !entry.is_in_l1_stall_cooldown(now);
                        entry.cooldown_until = None;
                        entry.storm_cooldown_until = None;
                        entry.l1_stall_cooldown_until = None;
                        entry.backoff_stage = 0;
                        entry.recovery_streak = 0;
                        if pure_l1_stall_expired {
                            entry.penalty_score = 0.0;
                            entry.probation_remaining = 0;
                        } else {
                            let halved = (entry.penalty_score * 0.5).max(0.0);
                            if halved > 1e-6 {
                                entry.penalty_score = halved;
                                entry.probation_remaining = 1;
                            } else {
                                entry.penalty_score = 0.0;
                                entry.probation_remaining = 0;
                            }
                        }
                    }
                } else if entry.probation_remaining > 0 {
                    entry.probation_remaining = entry.probation_remaining.saturating_sub(1);
                    if entry.probation_remaining == 0 {
                        entry.penalty_score = 0.0;
                        entry.recovery_streak = 0;
                    }
                } else {
                    entry.penalty_score = 0.0;
                    entry.backoff_stage = 0;
                    entry.cooldown_until = None;
                    entry.storm_cooldown_until = None;
                    entry.l1_stall_cooldown_until = None;
                    entry.recovery_streak = 0;
                    entry.probation_remaining = 0;
                }
            }
            RuntimeDualHealth::Degraded => {
                entry.last_health = Some(RuntimeDualHealth::Degraded);
                entry.recovery_streak = 0;

                if entry.backoff_stage > 0
                    || entry.cooldown_until.is_some()
                    || entry.storm_cooldown_until.is_some()
                    || entry.l1_stall_cooldown_until.is_some()
                {
                    // Still recovering from a hard failure or L1-stall demotion: do not clear
                    // backoff and do not reduce existing heavy penalty or shorten active cooldowns.
                    if !entry.is_in_cooldown(now) && entry.backoff_stage > 0 {
                        let secs = backoff_cooldown_secs(entry.backoff_stage);
                        let next_until = now + Duration::from_secs(secs);
                        entry.cooldown_until =
                            Some(entry.cooldown_until.map_or(next_until, |p| p.max(next_until)));
                    }
                } else {
                    entry.probation_remaining = 0;
                    if entry.penalty_score < DEGRADED_PENALTY_CAP {
                        entry.penalty_score = (entry.penalty_score + DEGRADED_PENALTY_STEP)
                            .min(DEGRADED_PENALTY_CAP);
                    }
                }
            }
            RuntimeDualHealth::Failed => {
                entry.last_health = Some(RuntimeDualHealth::Failed);
                if !(entry.is_in_cooldown(now) && entry.backoff_stage > 0) {
                    entry.backoff_stage = entry
                        .backoff_stage
                        .saturating_add(1)
                        .min(MAX_BACKOFF_STAGE);
                }
                let cooldown_sec = backoff_cooldown_secs(entry.backoff_stage);
                let next_until = now + Duration::from_secs(cooldown_sec);
                // Monotonic max so a routine 60s failure never shortens an active 900s storm cooldown.
                entry.cooldown_until = Some(
                    entry
                        .effective_cooldown_until()
                        .map_or(next_until, |prev| prev.max(next_until)),
                );
                let next_penalty =
                    FAILED_PENALTY_BASE + (entry.backoff_stage as f64) * FAILED_PENALTY_STAGE_STEP;
                entry.penalty_score = entry.penalty_score.max(next_penalty);
                entry.recovery_streak = 0;
                entry.probation_remaining = 0;
            }
        }
    }

    pub fn record_verified_landing_failure(&mut self, node_id: &str, now: Instant) {
        let node_id = node_id.trim();
        if node_id.is_empty() { return; }
        let entry = self.nodes.entry(node_id.to_owned()).or_default();
        let deadline = now + Duration::from_secs(VERIFIED_LANDING_COOLDOWN_SECS);
        entry.landing_cooldown_until = entry.landing_cooldown_until.max(Some(deadline));
        entry.cooldown_until = entry.effective_cooldown_until();
        entry.backoff_stage = MAX_BACKOFF_STAGE;
        entry.penalty_score = entry.penalty_score.max(SESSION_STORM_PENALTY_BASE);
        entry.last_health = Some(RuntimeDualHealth::Failed);
        entry.last_probed_at = Some(now);
        entry.last_probed_at_utc_ms = Some(chrono::Utc::now().timestamp_millis());
        entry.recovery_streak = 0;
        entry.probation_remaining = 0;
    }

    /// Record a confirmed high-concurrency session-storm outage for `node_id`, placing it into
    /// a dedicated escalating strong cooldown (`900s -> 2700s -> 7200s` within 4h, monotonic `max`)
    /// that cannot be shortened by routine 60s failures or wiped by single-stream L0 probe passes.
    pub fn record_session_storm_failure(&mut self, node_id: &str, now: Instant) {
        self.record_session_storm_failure_at_utc(
            node_id,
            now,
            chrono::Utc::now().timestamp_millis(),
        );
    }

    /// Deterministic UTC-stamped variant of [`Self::record_session_storm_failure`].
    pub fn record_session_storm_failure_at_utc(
        &mut self,
        node_id: &str,
        now: Instant,
        probed_at_ms: i64,
    ) {
        self.record_session_storm_failure_inner(node_id, now, probed_at_ms, false);
    }

    /// Record a rapid-relapse session-storm outage for a newly switched-in backup node that
    /// immediately failed during its emergency escape window (`25s..cooldown`), starting at the
    /// escalated 45-minute tier (`2700s`, escalating to `7200s` on repeat within 4h).
    pub fn record_rapid_dud_storm_failure(&mut self, node_id: &str, now: Instant) {
        self.record_rapid_dud_storm_failure_at_utc(
            node_id,
            now,
            chrono::Utc::now().timestamp_millis(),
        );
    }

    /// Deterministic UTC-stamped variant of [`Self::record_rapid_dud_storm_failure`].
    pub fn record_rapid_dud_storm_failure_at_utc(
        &mut self,
        node_id: &str,
        now: Instant,
        probed_at_ms: i64,
    ) {
        self.record_session_storm_failure_inner(node_id, now, probed_at_ms, true);
    }

    fn record_session_storm_failure_inner(
        &mut self,
        node_id: &str,
        now: Instant,
        probed_at_ms: i64,
        rapid_dud_relapse: bool,
    ) {
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let entry = self.nodes.entry(trimmed.to_string()).or_default();
        let escalation_window = Duration::from_secs(SESSION_STORM_ESCALATION_WINDOW_SECS);
        while let Some(&(front_ts, _)) = entry.recent_storm_timestamps.front() {
            if now.saturating_duration_since(front_ts) > escalation_window {
                entry.recent_storm_timestamps.pop_front();
            } else {
                break;
            }
        }
        let weight: u8 = if rapid_dud_relapse { 2 } else { 1 };
        let dedupe_window = Duration::from_secs(SESSION_STORM_DEDUPE_WINDOW_SECS);
        if let Some((last_ts, last_weight)) = entry.recent_storm_timestamps.back_mut()
            && now.saturating_duration_since(*last_ts) <= dedupe_window
        {
            // Coalesce duplicate ticks within 30s (e.g. empty candidate pool or shared active
            // node across groups) while still permitting in-place upgrade to rapid-dud weight 2.
            *last_ts = now;
            *last_weight = (*last_weight).max(weight);
        } else {
            while entry.recent_storm_timestamps.len() >= MAX_RECENT_STORM_TIMESTAMPS {
                entry.recent_storm_timestamps.pop_front();
            }
            entry.recent_storm_timestamps.push_back((now, weight));
        }
        let total_weight: usize = entry
            .recent_storm_timestamps
            .iter()
            .map(|&(_, w)| usize::from(w.max(1)))
            .sum();
        let ladder_idx = total_weight
            .saturating_sub(1)
            .min(SESSION_STORM_COOLDOWN_LADDER_SECS.len() - 1);
        let cooldown_secs = SESSION_STORM_COOLDOWN_LADDER_SECS[ladder_idx];
        let storm_until = now + Duration::from_secs(cooldown_secs);
        entry.last_probed_at = Some(now);
        entry.last_probed_at_utc_ms = Some(probed_at_ms);
        entry.last_health = Some(RuntimeDualHealth::Failed);
        entry.backoff_stage = MAX_BACKOFF_STAGE;
        entry.storm_cooldown_until = Some(
            entry
                .storm_cooldown_until
                .map_or(storm_until, |prev| prev.max(storm_until)),
        );
        entry.cooldown_until = Some(
            entry
                .cooldown_until
                .map_or(storm_until, |prev| prev.max(storm_until)),
        );
        entry.penalty_score = entry.penalty_score.max(SESSION_STORM_PENALTY_BASE);
        entry.recovery_streak = 0;
        entry.probation_remaining = 0;
    }

    /// Return the in-memory runtime instability tier (`0 = stable`, `1 = confirmed storm within 2h`)
    /// for `node_id` at monotonic timestamp `now`.
    pub fn runtime_instability_tier(&self, node_id: &str, now: Instant) -> u8 {
        self.nodes
            .get(node_id)
            .map_or(0, |entry| entry.runtime_instability_tier(now))
    }

    /// Record an independent 15-minute L1 TLS-stall cooldown for a switched-out node (`node_id`),
    /// demoting it in candidate scoring (`L1_STALL_PENALTY_BASE = 180.0`) without mixing into
    /// `effective_cooldown_until` or whitewashing on 25s lightweight 204 probes / L0 resets.
    pub fn record_l1_stall_cooldown(&mut self, node_id: &str, now: Instant) {
        self.record_l1_stall_cooldown_at_utc(
            node_id,
            now,
            chrono::Utc::now().timestamp_millis(),
        );
    }

    /// Deterministic UTC-stamped variant of [`Self::record_l1_stall_cooldown`].
    pub fn record_l1_stall_cooldown_at_utc(
        &mut self,
        node_id: &str,
        now: Instant,
        probed_at_ms: i64,
    ) {
        let trimmed = node_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let entry = self.nodes.entry(trimmed.to_string()).or_default();
        let stall_until = now + Duration::from_secs(L1_STALL_COOLDOWN_SECS);
        entry.last_probed_at = Some(now);
        entry.last_probed_at_utc_ms = Some(probed_at_ms);
        entry.l1_stall_cooldown_until = Some(
            entry
                .l1_stall_cooldown_until
                .map_or(stall_until, |prev| prev.max(stall_until)),
        );
        entry.penalty_score = entry.penalty_score.max(L1_STALL_PENALTY_BASE);
        entry.recovery_streak = 0;
        entry.probation_remaining = 0;
    }

    /// Returns `true` when `node_id` is currently inside an active L1 TLS-stall cooldown window.
    pub fn is_in_l1_stall_cooldown(&self, node_id: &str, now: Instant) -> bool {
        self.nodes
            .get(node_id)
            .is_some_and(|entry| entry.is_in_l1_stall_cooldown(now))
    }

    /// Clear `l1_stall_cooldown_until` for `node_id` (intended to be called ONLY after real
    /// account-guard L1 `Clean` verification succeeds or on explicit manual clear), without
    /// whitewashing any independent active session-storm or failure-backoff cooldown.
    pub fn clear_l1_stall_cooldown(&mut self, node_id: &str) {
        let Some(entry) = self.nodes.get_mut(node_id) else {
            return;
        };
        if entry.l1_stall_cooldown_until.take().is_none() {
            return;
        }
        let has_other_hard_state = entry.storm_cooldown_until.is_some()
            || entry.cooldown_until.is_some()
            || entry.backoff_stage > 0;
        if !has_other_hard_state {
            if matches!(entry.last_health, Some(RuntimeDualHealth::Degraded)) {
                entry.penalty_score = entry.penalty_score.min(DEGRADED_PENALTY_CAP);
            } else if !matches!(entry.last_health, Some(RuntimeDualHealth::Failed)) {
                entry.penalty_score = 0.0;
                entry.probation_remaining = 0;
                entry.recovery_streak = 0;
            }
        }
    }

    /// Round-robin selector for lightweight background 204 sweeps of non-cooling group members.
    ///
    /// Picks up to `batch_size` distinct members (excluding `exclude_active` and any node in
    /// active cooldown) whose last probe was at least 45 seconds ago (or never probed).
    /// Advances the per-group cursor so consecutive ticks rotate smoothly without rescanning
    /// the same prefix.
    pub fn select_background_sweep_ids(
        &mut self,
        group_id: &str,
        member_ids: &[String],
        exclude_active: Option<&str>,
        batch_size: usize,
        now: Instant,
    ) -> Vec<String> {
        if member_ids.is_empty() || batch_size == 0 {
            return Vec::new();
        }
        let excluded = exclude_active.map(str::trim).filter(|s| !s.is_empty());
        let len = member_ids.len();
        let start_cursor = self.group_cursors.get(group_id).copied().unwrap_or(0) % len;

        let mut picked = Vec::with_capacity(batch_size.min(len));
        let mut seen = HashSet::with_capacity(batch_size.min(len));
        let mut next_cursor = start_cursor;

        for step in 0..len {
            let idx = (start_cursor + step) % len;
            next_cursor = (idx + 1) % len;
            let raw_id = member_ids[idx].trim();
            if raw_id.is_empty() || excluded == Some(raw_id) || !seen.insert(raw_id) {
                continue;
            }
            if let Some(entry) = self.nodes.get(raw_id) {
                if entry.is_in_cooldown(now) || entry.is_in_l1_stall_cooldown(now) {
                    continue;
                }
                if let Some(last) = entry.last_probed_at {
                    if now.saturating_duration_since(last) < BACKGROUND_SWEEP_MIN_INTERVAL {
                        continue;
                    }
                }
            }
            picked.push(raw_id.to_string());
            if picked.len() >= batch_size {
                break;
            }
        }

        self.group_cursors.insert(group_id.to_string(), next_cursor);
        picked
    }

    /// Select up to `limit` penalized or cooldown-expired members eligible for low-frequency
    /// recovery confirmation (`>= 60s` since the previous recovery check / probe).
    pub fn select_recovery_check_ids(
        &self,
        member_ids: &[String],
        limit: usize,
        now: Instant,
    ) -> Vec<String> {
        if member_ids.is_empty() || limit == 0 {
            return Vec::new();
        }

        let mut seen = HashSet::new();
        let mut eligible: Vec<(Option<Instant>, usize, String)> = Vec::new();

        for (order_idx, raw_id) in member_ids.iter().enumerate() {
            let id = raw_id.trim();
            if id.is_empty() || !seen.insert(id) {
                continue;
            }
            let Some(entry) = self.nodes.get(id) else {
                continue;
            };
            if !entry.needs_recovery_attention()
                || entry.is_in_cooldown(now)
                || entry.is_in_l1_stall_cooldown(now)
            {
                continue;
            }
            let last_check = entry.last_recovery_check_at.or(entry.last_probed_at);
            if let Some(prev) = last_check {
                if now.saturating_duration_since(prev) < RECOVERY_CHECK_MIN_INTERVAL {
                    continue;
                }
            }
            eligible.push((last_check, order_idx, id.to_string()));
        }

        // Oldest checked (or never checked) recovery candidates go first.
        eligible.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        eligible.into_iter().take(limit).map(|(_, _, id)| id).collect()
    }

    /// Build a serializable snapshot of runtime health hints for UI display.
    pub fn build_hints_snapshot(&self, now: Instant) -> HashMap<String, NodeHealthHintDto> {
        let mut out = HashMap::with_capacity(self.nodes.len());
        for (id, entry) in &self.nodes {
            // Skip pure historical storm-retention entries after `reset_node_at` so manual probe
            // resets never synthesize a ghost `"healthy"` hint with `latency_ms: None`, while
            // preserving explicit unprobed `RuntimeNodeHealth::default()` entries.
            if entry.last_health.is_none()
                && entry.ewma_latency_ms.is_none()
                && entry.last_raw_latency_ms.is_none()
                && !entry.needs_recovery_attention()
                && entry.landing_cooldown_until.is_none()
                && !entry.recent_storm_timestamps.is_empty()
            {
                continue;
            }
            let status = entry.status_label(now);
            let latency_ms = if status == "cooldown"
                || entry.last_health == Some(RuntimeDualHealth::Failed)
            {
                None
            } else {
                entry
                    .ewma_latency_ms
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .or_else(|| {
                        entry
                            .last_raw_latency_ms
                            .filter(|v| v.is_finite() && *v > 0.0)
                    })
            };
            out.insert(
                id.clone(),
                NodeHealthHintDto {
                    latency_ms,
                    status: status.to_string(),
                    cooldown_remaining_sec: entry
                        .cooldown_remaining_sec(now)
                        .max(entry.l1_stall_cooldown_remaining_sec(now)),
                    reason: entry.reason_zh(now),
                    stage: entry.stage_label(now),
                    probed_at_ms: entry.last_probed_at_utc_ms,
                },
            );
        }
        out
    }

    /// Return the smoothed live latency (EWMA preferred, raw RTT fallback) for a healthy/degraded node,
    /// aligned with `evaluator.rs::apply_runtime_health_to_context` so UI and scoring see the same value.
    /// Returns `None` if the node is unprobed, actively in cooldown, or its latest confirmed probe was `Failed`.
    pub fn live_latency_ms(&self, node_id: &str) -> Option<f64> {
        self.live_latency_ms_at(node_id, Instant::now())
    }

    /// Deterministic timestamp variant of [`Self::live_latency_ms`].
    pub fn live_latency_ms_at(&self, node_id: &str, now: Instant) -> Option<f64> {
        let entry = self.nodes.get(node_id)?;
        if entry.is_in_cooldown(now) || entry.last_health == Some(RuntimeDualHealth::Failed) {
            return None;
        }
        entry
            .ewma_latency_ms
            .filter(|v| v.is_finite() && *v > 0.0)
            .or_else(|| {
                entry
                    .last_raw_latency_ms
                    .filter(|v| v.is_finite() && *v > 0.0)
            })
    }

    /// Return EWMA smoothed latency for a node when available.
    pub fn ewma_latency_ms(&self, node_id: &str) -> Option<f64> {
        self.nodes.get(node_id)?.ewma_latency_ms
    }

    /// Returns `true` when `node_id` is currently inside an active backoff cooldown window.
    pub fn is_in_cooldown(&self, node_id: &str, now: Instant) -> bool {
        self.nodes
            .get(node_id)
            .is_some_and(|entry| entry.is_in_cooldown(now))
    }

    /// Drop entries for node IDs that no longer exist in inventory.
    pub fn prune_missing_nodes(&mut self, valid_ids: &HashSet<String>) {
        self.nodes.retain(|id, _| valid_ids.contains(id));
    }

    /// Remove the round-robin sweep cursor for a deleted or renamed multi-select group.
    pub fn remove_group_cursor(&mut self, group_id: &str) {
        self.group_cursors.remove(group_id);
    }

    /// Drop round-robin sweep cursors for group IDs that no longer exist in inventory.
    pub fn prune_missing_groups(&mut self, valid_group_ids: &HashSet<String>) {
        self.group_cursors
            .retain(|group_id, _| valid_group_ids.contains(group_id));
    }

    /// Clear transient runtime penalty/cooldown for a node (e.g. after an isolated L0/L2 probe
    /// succeeds), while strictly preserving any unexpired `storm_cooldown_until` so single-stream
    /// probes never whitewash a recent high-concurrency session storm.
    pub fn reset_node(&mut self, node_id: &str) {
        self.reset_node_at(node_id, Instant::now());
    }

    /// Deterministic timestamp variant of [`Self::reset_node`].
    ///
    /// Preserves any unexpired `storm_cooldown_until` or `l1_stall_cooldown_until` so routine L0
    /// connectivity probes never whitewash high-concurrency storms or consecutive L1 TLS stalls;
    /// clearing `l1_stall_cooldown_until` early requires real L1 `Clean` verification via
    /// [`Self::clear_l1_stall_cooldown`] or explicit [`Self::force_clear_node`].
    pub fn reset_node_at(&mut self, node_id: &str, now: Instant) {
        let Some(entry) = self.nodes.get_mut(node_id) else {
            return;
        };
        let escalation_window = Duration::from_secs(SESSION_STORM_ESCALATION_WINDOW_SECS);
        while let Some(&(front_ts, _)) = entry.recent_storm_timestamps.front() {
            if now.saturating_duration_since(front_ts) > escalation_window {
                entry.recent_storm_timestamps.pop_front();
            } else {
                break;
            }
        }
        let has_recent_storms = !entry.recent_storm_timestamps.is_empty();
        let active_storm = entry.storm_cooldown_until.filter(|&u| u > now);
        let active_l1_stall = entry.l1_stall_cooldown_until.filter(|&u| u > now);
        let active_landing = entry.landing_cooldown_until.filter(|&until| until > now);
        if let Some(until) = active_storm.max(active_landing) {
            entry.cooldown_until = Some(until);
            entry.storm_cooldown_until = active_storm;
            entry.landing_cooldown_until = active_landing;
            entry.l1_stall_cooldown_until = active_l1_stall;
            entry.backoff_stage = entry.backoff_stage.max(MAX_BACKOFF_STAGE);
            entry.penalty_score = entry.penalty_score.max(SESSION_STORM_PENALTY_BASE);
            entry.recovery_streak = 0;
            entry.probation_remaining = 0;
            entry.last_health = Some(RuntimeDualHealth::Failed);
        } else if let Some(l1_until) = active_l1_stall {
            entry.ewma_latency_ms = None;
            entry.last_raw_latency_ms = None;
            entry.last_health = None;
            entry.backoff_stage = 0;
            entry.cooldown_until = None;
            entry.storm_cooldown_until = None;
            entry.landing_cooldown_until = None;
            entry.l1_stall_cooldown_until = Some(l1_until);
            entry.penalty_score = L1_STALL_PENALTY_BASE;
            entry.recovery_streak = 0;
            entry.probation_remaining = 0;
        } else if has_recent_storms {
            // Preserve the sliding in-memory storm history (used for 2h instability demotion and
            // 4h escalating cooldown) even when routine L0 probes reset expired cooldowns, while
            // clearing probe timestamps so `evaluator` / `build_hints_snapshot` / background sweeps
            // never treat this pure history entry as freshly probed or healthy.
            entry.ewma_latency_ms = None;
            entry.last_raw_latency_ms = None;
            entry.last_health = None;
            entry.last_probed_at = None;
            entry.last_probed_at_utc_ms = None;
            entry.last_recovery_check_at = None;
            entry.backoff_stage = 0;
            entry.cooldown_until = None;
            entry.storm_cooldown_until = None;
            entry.landing_cooldown_until = None;
            entry.l1_stall_cooldown_until = None;
            entry.penalty_score = 0.0;
            entry.recovery_streak = 0;
            entry.probation_remaining = 0;
        } else {
            self.nodes.remove(node_id);
        }
    }

    /// Unconditionally remove all runtime cooldown/storm state for `node_id` (e.g. explicit user
    /// manual override or node deletion).
    pub fn force_clear_node(&mut self, node_id: &str) {
        self.nodes.remove(node_id);
    }
}

/// Maximum number of recent watchdog decision events retained in [`WatchdogStateSnapshot`].
pub const MAX_WATCHDOG_RECENT_EVENTS: usize = 20;

/// Relative filename under `<data_dir>/run/` for persisted watchdog observability snapshots.
pub const WATCHDOG_STATE_FILENAME: &str = "watchdog-state.json";

/// Per-candidate evaluation trace captured inside a [`WatchdogDecisionEvent`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WatchdogCandidateTrace {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub node_name: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub score: Option<f64>,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub reason: String,
}

/// Structured record of a single watchdog evaluation or automatic switch decision.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WatchdogDecisionEvent {
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub group_id: String,
    #[serde(default)]
    pub group_name: String,
    #[serde(default)]
    pub trigger_reason: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub from_node_id: Option<String>,
    #[serde(default)]
    pub from_node_name: Option<String>,
    #[serde(default)]
    pub to_node_id: Option<String>,
    #[serde(default)]
    pub to_node_name: Option<String>,
    #[serde(default)]
    pub current_probe_summary: String,
    #[serde(default)]
    pub candidates: Vec<WatchdogCandidateTrace>,
    #[serde(default)]
    pub next_recheck_at: Option<String>,
    #[serde(default)]
    pub keep_existing_connections: bool,
}

/// Active group-level backoff summary exposed inside [`WatchdogStateSnapshot`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchdogGroupBackoffEntry {
    #[serde(default)]
    pub group_id: String,
    #[serde(default)]
    pub group_name: String,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub backoff_until: Option<String>,
    #[serde(default)]
    pub reason: String,
}

/// Active node cooldown/probation summary exposed inside [`WatchdogStateSnapshot`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchdogCooldownNodeEntry {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub node_name: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub cooldown_remaining_sec: u64,
    #[serde(default)]
    pub reason: String,
}

/// Persisted provenance of a multi-group's active node selection so zero-downtime shell swaps
/// and restarts strictly preserve manual user selections while retaining auto-failover eligibility
/// for graceful pre-acceleration return without guessing from historical decision logs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "node_id", rename_all = "snake_case")]
pub enum GroupSelectionOriginRecord {
    AutoFailover(String),
    Manual(String),
}

/// Persisted observability snapshot of background watchdog state and recent decisions.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WatchdogStateSnapshot {
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub active_backoffs: Vec<WatchdogGroupBackoffEntry>,
    #[serde(default)]
    pub cooldown_nodes: Vec<WatchdogCooldownNodeEntry>,
    /// Most recent watchdog decision events, capped at [`MAX_WATCHDOG_RECENT_EVENTS`] (20).
    #[serde(default)]
    pub recent_events: Vec<WatchdogDecisionEvent>,
    /// Persisted per-group active-node selection provenance (`group_id -> origin`).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub group_selection_origins: HashMap<String, GroupSelectionOriginRecord>,
}

impl WatchdogStateSnapshot {
    /// Append a watchdog decision event while keeping at most [`MAX_WATCHDOG_RECENT_EVENTS`] items.
    pub fn push_event(&mut self, event: WatchdogDecisionEvent) {
        self.recent_events.push(event);
        self.trim_recent_events();
    }

    /// Retain only the newest [`MAX_WATCHDOG_RECENT_EVENTS`] decision events.
    pub fn trim_recent_events(&mut self) {
        if self.recent_events.len() > MAX_WATCHDOG_RECENT_EVENTS {
            let drain_count = self.recent_events.len() - MAX_WATCHDOG_RECENT_EVENTS;
            self.recent_events.drain(0..drain_count);
        }
    }
}

/// Canonical path to the persisted watchdog state snapshot (`<data_dir>/run/watchdog-state.json`).
pub fn watchdog_state_snapshot_path(data_dir: &Path) -> PathBuf {
    data_dir.join("run").join(WATCHDOG_STATE_FILENAME)
}

/// Atomically persist [`WatchdogStateSnapshot`] to `<data_dir>/run/watchdog-state.json`,
/// enforcing the 20-event cap and `0o600` permissions on Unix.
pub fn write_watchdog_state_snapshot(
    data_dir: &Path,
    snapshot: &WatchdogStateSnapshot,
) -> CatResult<()> {
    let path = watchdog_state_snapshot_path(data_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut normalized = snapshot.clone();
    normalized.trim_recent_events();
    let payload = serde_json::to_vec_pretty(&normalized)?;
    AppPaths::atomic_write(&path, &payload)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

const MAX_WATCHDOG_STATE_SNAPSHOT_BYTES: u64 = 2 * 1024 * 1024;

fn read_bounded_watchdog_snapshot_bytes(path: &Path) -> Option<Vec<u8>> {
    let len = std::fs::metadata(path).ok()?.len();
    if len == 0 || len > MAX_WATCHDOG_STATE_SNAPSHOT_BYTES {
        return None;
    }
    std::fs::read(path).ok()
}

/// Read the latest persisted [`WatchdogStateSnapshot`] from `<data_dir>/run/watchdog-state.json`.
pub fn read_watchdog_state_snapshot(data_dir: &Path) -> Option<WatchdogStateSnapshot> {
    let primary = watchdog_state_snapshot_path(data_dir);
    let bytes = read_bounded_watchdog_snapshot_bytes(&primary)
        .or_else(|| read_bounded_watchdog_snapshot_bytes(&data_dir.join(WATCHDOG_STATE_FILENAME)))?;
    let mut snapshot: WatchdogStateSnapshot = serde_json::from_slice(&bytes).ok()?;
    snapshot.trim_recent_events();
    Some(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ewma_smoothing_and_live_latency_updates() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        pool.record_probe_result("n1", RuntimeDualHealth::FullHealthy, Some(100.0), t0);
        let h1 = pool.get("n1").expect("n1 tracked");
        assert!((h1.ewma_latency_ms.unwrap() - 100.0).abs() < 1e-6);
        assert!((h1.last_raw_latency_ms.unwrap() - 100.0).abs() < 1e-6);
        assert_eq!(pool.live_latency_ms("n1"), Some(100.0));

        // Second probe with spike 200ms -> 0.35 * 200 + 0.65 * 100 = 135.0ms
        pool.record_probe_result(
            "n1",
            RuntimeDualHealth::FullHealthy,
            Some(200.0),
            t0 + Duration::from_secs(25),
        );
        let h2 = pool.get("n1").expect("n1 tracked");
        assert!((h2.ewma_latency_ms.unwrap() - 135.0).abs() < 1e-6);
        assert!((h2.last_raw_latency_ms.unwrap() - 200.0).abs() < 1e-6);
        assert!((pool.live_latency_ms("n1").unwrap() - 135.0).abs() < 1e-6);
        let hints = pool.build_hints_snapshot(t0 + Duration::from_secs(25));
        assert!((hints["n1"].latency_ms.unwrap() - 135.0).abs() < 1e-6);
    }

    #[test]
    fn degraded_applies_mild_capped_penalty_without_cooldown() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        pool.record_probe_result("n1", RuntimeDualHealth::Degraded, Some(140.0), t0);
        let h1 = pool.get("n1").unwrap();
        assert!(!pool.is_in_cooldown("n1", t0));
        assert_eq!(h1.backoff_stage, 0);
        assert!((h1.penalty_score - 18.0).abs() < 1e-6);

        pool.record_probe_result(
            "n1",
            RuntimeDualHealth::Degraded,
            Some(150.0),
            t0 + Duration::from_secs(20),
        );
        assert!((pool.get("n1").unwrap().penalty_score - 36.0).abs() < 1e-6);

        pool.record_probe_result(
            "n1",
            RuntimeDualHealth::Degraded,
            Some(160.0),
            t0 + Duration::from_secs(40),
        );
        let h3 = pool.get("n1").unwrap();
        assert!((h3.penalty_score - 45.0).abs() < 1e-6);
        assert!(!pool.is_in_cooldown("n1", t0 + Duration::from_secs(40)));
    }

    #[test]
    fn exponential_backoff_ladder_and_two_streak_recovery_with_probation() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        // Failure 1 -> stage 1, 60s cooldown, penalty 160
        pool.record_probe_result("n1", RuntimeDualHealth::Failed, None, t0);
        let h1 = pool.get("n1").unwrap();
        assert_eq!(h1.backoff_stage, 1);
        assert!((h1.penalty_score - 160.0).abs() < 1e-6);
        assert!(pool.is_in_cooldown("n1", t0 + Duration::from_secs(59)));
        assert!(!pool.is_in_cooldown("n1", t0 + Duration::from_secs(60)));
        assert_eq!(pool.live_latency_ms("n1"), None);

        // Failure 2 -> stage 2, 180s cooldown, penalty 200
        let t1 = t0 + Duration::from_secs(65);
        pool.record_probe_result("n1", RuntimeDualHealth::Failed, None, t1);
        let h2 = pool.get("n1").unwrap();
        assert_eq!(h2.backoff_stage, 2);
        assert!((h2.penalty_score - 200.0).abs() < 1e-6);
        assert!(pool.is_in_cooldown("n1", t1 + Duration::from_secs(179)));
        assert!(!pool.is_in_cooldown("n1", t1 + Duration::from_secs(180)));

        // Failure 3 -> stage 3, 600s cooldown, penalty 240
        let t2 = t1 + Duration::from_secs(190);
        pool.record_probe_result("n1", RuntimeDualHealth::Failed, None, t2);
        let h3 = pool.get("n1").unwrap();
        assert_eq!(h3.backoff_stage, 3);
        assert!((h3.penalty_score - 240.0).abs() < 1e-6);
        assert!(pool.is_in_cooldown("n1", t2 + Duration::from_secs(599)));
        assert!(!pool.is_in_cooldown("n1", t2 + Duration::from_secs(600)));

        // Failure 4 -> remains capped at stage 3 (600s, never permanently banned)
        let t3 = t2 + Duration::from_secs(610);
        pool.record_probe_result("n1", RuntimeDualHealth::Failed, None, t3);
        assert_eq!(pool.get("n1").unwrap().backoff_stage, 3);
        assert!((pool.get("n1").unwrap().penalty_score - 240.0).abs() < 1e-6);

        // Cooldown expires -> 1st FullHealthy builds recovery_streak=1, still NOT fully cleared
        let t4 = t3 + Duration::from_secs(605);
        let members = vec!["n1".to_string()];
        assert_eq!(pool.select_recovery_check_ids(&members, 2, t4), vec!["n1"]);

        pool.record_probe_result("n1", RuntimeDualHealth::FullHealthy, Some(75.0), t4);
        let h_rec1 = pool.get("n1").unwrap();
        assert_eq!(h_rec1.recovery_streak, 1);
        assert_eq!(h_rec1.backoff_stage, 3);
        assert!((h_rec1.penalty_score - 240.0).abs() < 1e-6);
        // Too soon (< 60s) for second recovery check
        assert!(
            pool.select_recovery_check_ids(&members, 2, t4 + Duration::from_secs(30))
                .is_empty()
        );

        // 2nd consecutive FullHealthy (>= 60s later) lifts cooldown into half-penalty probation!
        let t5 = t4 + Duration::from_secs(65);
        assert_eq!(pool.select_recovery_check_ids(&members, 2, t5), vec!["n1"]);
        pool.record_probe_result("n1", RuntimeDualHealth::FullHealthy, Some(70.0), t5);
        let h_prob = pool.get("n1").unwrap();
        assert_eq!(h_prob.backoff_stage, 0);
        assert_eq!(h_prob.cooldown_until, None);
        assert_eq!(h_prob.probation_remaining, 1);
        assert!((h_prob.penalty_score - 120.0).abs() < 1e-6);
        let hints_prob = pool.build_hints_snapshot(t5);
        assert_eq!(hints_prob["n1"].status, "probation");
        assert_eq!(hints_prob["n1"].cooldown_remaining_sec, 0);

        // 3rd FullHealthy clears probation completely to full weight (penalty = 0.0)
        let t6 = t5 + Duration::from_secs(65);
        pool.record_probe_result("n1", RuntimeDualHealth::FullHealthy, Some(65.0), t6);
        let h_full = pool.get("n1").unwrap();
        assert_eq!(h_full.probation_remaining, 0);
        assert!((h_full.penalty_score - 0.0).abs() < 1e-6);
        assert_eq!(pool.build_hints_snapshot(t6)["n1"].status, "healthy");
    }

    #[test]
    fn round_robin_sweep_rotates_without_duplicating_or_rescanning_fresh_nodes() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();
        let members = vec![
            "active".to_string(),
            "n1".to_string(),
            "n2".to_string(),
            "n3".to_string(),
            "n4".to_string(),
            "cooling".to_string(),
        ];

        pool.record_probe_result("cooling", RuntimeDualHealth::Failed, None, t0);

        // Tick 1: picks n1, n2 (skips active & cooling)
        let batch1 = pool.select_background_sweep_ids("g1", &members, Some("active"), 2, t0);
        assert_eq!(batch1, vec!["n1", "n2"]);
        for id in &batch1 {
            pool.record_probe_result(id, RuntimeDualHealth::FullHealthy, Some(50.0), t0);
        }

        // Tick 2 (+20s): picks n3, n4 (does NOT repeat n1/n2)
        let t1 = t0 + Duration::from_secs(20);
        let batch2 = pool.select_background_sweep_ids("g1", &members, Some("active"), 2, t1);
        assert_eq!(batch2, vec!["n3", "n4"]);
        for id in &batch2 {
            pool.record_probe_result(id, RuntimeDualHealth::FullHealthy, Some(60.0), t1);
        }

        // Tick 3 (+30s): all non-cooling members probed < 45s ago -> returns empty
        let t2 = t0 + Duration::from_secs(30);
        let batch3 = pool.select_background_sweep_ids("g1", &members, Some("active"), 2, t2);
        assert!(batch3.is_empty());

        // Tick 4 (+50s): n1, n2 now >= 45s old -> eligible again
        let t3 = t0 + Duration::from_secs(50);
        let batch4 = pool.select_background_sweep_ids("g1", &members, Some("active"), 2, t3);
        assert_eq!(batch4, vec!["n1", "n2"]);

        // Prune removes vanished IDs
        let valid: HashSet<String> = ["n1".to_string(), "n2".to_string()].into_iter().collect();
        pool.prune_missing_nodes(&valid);
        assert_eq!(pool.len(), 2);
        assert!(pool.get("cooling").is_none());
    }

    #[test]
    fn failed_within_active_cooldown_holds_stage_and_refreshes_deadline() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        // First confirmed failure enters Stage 1 (60s cooldown, penalty 160).
        pool.record_probe_result("n1", RuntimeDualHealth::Failed, None, t0);
        let h1 = pool.get("n1").unwrap();
        assert_eq!(h1.backoff_stage, 1);
        assert!((h1.penalty_score - 160.0).abs() < 1e-6);
        assert!(pool.is_in_cooldown("n1", t0 + Duration::from_secs(25)));

        // Re-failing inside the active 60s window (e.g. +25s) must NOT jump to Stage 2 (180s);
        // it holds Stage 1 and refreshes cooldown_until to t0 + 25s + 60s = t0 + 85s.
        let t_retry = t0 + Duration::from_secs(25);
        pool.record_probe_result("n1", RuntimeDualHealth::Failed, None, t_retry);
        let h2 = pool.get("n1").unwrap();
        assert_eq!(h2.backoff_stage, 1);
        assert!((h2.penalty_score - 160.0).abs() < 1e-6);
        assert!(pool.is_in_cooldown("n1", t_retry + Duration::from_secs(59)));
        assert!(!pool.is_in_cooldown("n1", t_retry + Duration::from_secs(60)));

        // Failing again AFTER the refreshed cooldown expires escalates to Stage 2 (180s, penalty 200).
        let t_expired = t_retry + Duration::from_secs(61);
        pool.record_probe_result("n1", RuntimeDualHealth::Failed, None, t_expired);
        let h3 = pool.get("n1").unwrap();
        assert_eq!(h3.backoff_stage, 2);
        assert!((h3.penalty_score - 200.0).abs() < 1e-6);
        assert!(pool.is_in_cooldown("n1", t_expired + Duration::from_secs(179)));

        // Another failure inside the Stage 2 window holds Stage 2 and refreshes the 180s window.
        let t_stage2_retry = t_expired + Duration::from_secs(100);
        pool.record_probe_result("n1", RuntimeDualHealth::Failed, None, t_stage2_retry);
        let h4 = pool.get("n1").unwrap();
        assert_eq!(h4.backoff_stage, 2);
        assert!((h4.penalty_score - 200.0).abs() < 1e-6);
        assert!(pool.is_in_cooldown("n1", t_stage2_retry + Duration::from_secs(179)));
        assert!(!pool.is_in_cooldown("n1", t_stage2_retry + Duration::from_secs(180)));
    }

    #[test]
    fn group_cursor_removal_and_pruning_clears_stale_groups() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();
        let members = vec!["n1".to_string(), "n2".to_string(), "n3".to_string()];

        assert_eq!(
            pool.select_background_sweep_ids("g1", &members, None, 1, t0),
            vec!["n1"]
        );
        assert_eq!(
            pool.select_background_sweep_ids("g2", &members, None, 1, t0),
            vec!["n1"]
        );
        assert_eq!(
            pool.select_background_sweep_ids("g3", &members, None, 1, t0),
            vec!["n1"]
        );

        pool.remove_group_cursor("g2");
        assert_eq!(
            pool.select_background_sweep_ids("g2", &members, None, 1, t0),
            vec!["n1"]
        );
        assert_eq!(
            pool.select_background_sweep_ids("g1", &members, None, 1, t0),
            vec!["n2"]
        );

        let valid_groups: HashSet<String> = ["g1".to_string()].into_iter().collect();
        pool.prune_missing_groups(&valid_groups);
        assert_eq!(
            pool.select_background_sweep_ids("g1", &members, None, 1, t0),
            vec!["n3"]
        );
        // g3 cursor was pruned, so scanning starts from index 0 again.
        assert_eq!(
            pool.select_background_sweep_ids("g3", &members, None, 1, t0),
            vec!["n1"]
        );
    }

    #[test]
    fn hints_snapshot_populates_chinese_reason_and_stage_across_states() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        pool.record_probe_result("n-ok", RuntimeDualHealth::FullHealthy, Some(65.0), t0);
        pool.record_probe_result("n-deg", RuntimeDualHealth::Degraded, Some(120.0), t0);
        pool.record_probe_result("n-cool", RuntimeDualHealth::Failed, None, t0);

        let snap1 = pool.build_hints_snapshot(t0 + Duration::from_secs(5));
        assert_eq!(snap1["n-ok"].stage, "healthy");
        assert!(snap1["n-ok"].reason.contains("正常"));

        assert_eq!(snap1["n-deg"].stage, "degraded");
        assert!(snap1["n-deg"].reason.contains("双源半残降权"));

        assert_eq!(snap1["n-cool"].stage, "cooldown_s1");
        assert!(snap1["n-cool"].reason.contains("连续探测超时"));
        assert!(snap1["n-cool"].cooldown_remaining_sec > 0);

        // After cooldown expires and two consecutive full-healthy probes, enters probation.
        let t1 = t0 + Duration::from_secs(65);
        pool.record_probe_result("n-cool", RuntimeDualHealth::FullHealthy, Some(70.0), t1);
        let snap_recovering = pool.build_hints_snapshot(t1);
        assert_eq!(snap_recovering["n-cool"].stage, "recovery_pending");
        assert!(snap_recovering["n-cool"].reason.contains("恢复观察中"));

        let t2 = t1 + Duration::from_secs(65);
        pool.record_probe_result("n-cool", RuntimeDualHealth::FullHealthy, Some(68.0), t2);
        let snap_probation = pool.build_hints_snapshot(t2);
        assert_eq!(snap_probation["n-cool"].stage, "probation");
        assert!(snap_probation["n-cool"].reason.contains("恢复观察中"));
    }

    #[test]
    fn watchdog_state_snapshot_roundtrip_and_caps_recent_events_to_twenty() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-watchdog-snap-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut snapshot = WatchdogStateSnapshot {
            updated_at: "2026-11-27T01:30:00Z".to_string(),
            active_backoffs: vec![WatchdogGroupBackoffEntry {
                group_id: "g-ai".to_string(),
                group_name: "AI-主力".to_string(),
                consecutive_failures: 2,
                backoff_until: Some("2026-11-27T01:35:00Z".to_string()),
                reason: "连续探测超时".to_string(),
            }],
            cooldown_nodes: vec![WatchdogCooldownNodeEntry {
                node_id: "n-bad".to_string(),
                node_name: "JP-01".to_string(),
                stage: "cooldown_s1".to_string(),
                cooldown_remaining_sec: 55,
                reason: "连续探测超时，冷却退避中（第 1 阶，剩余 55s）".to_string(),
            }],
            recent_events: Vec::new(),
            ..WatchdogStateSnapshot::default()
        };

        for idx in 0..25 {
            snapshot.recent_events.push(WatchdogDecisionEvent {
                timestamp: format!("2026-11-27T01:{idx:02}:00Z"),
                group_id: "g-ai".to_string(),
                group_name: "AI-主力".to_string(),
                trigger_reason: format!("event-{idx}"),
                action: "switch".to_string(),
                from_node_id: Some("n-old".to_string()),
                from_node_name: Some("JP-Old".to_string()),
                to_node_id: Some("n-new".to_string()),
                to_node_name: Some("TW-New".to_string()),
                current_probe_summary: "0/2 timeout".to_string(),
                candidates: vec![WatchdogCandidateTrace {
                    node_id: "n-new".to_string(),
                    node_name: "TW-New".to_string(),
                    status: "healthy".to_string(),
                    score: Some(88.5),
                    latency_ms: Some(42.0),
                    reason: "双源探测正常".to_string(),
                }],
                next_recheck_at: Some("2026-11-27T01:31:00Z".to_string()),
                keep_existing_connections: true,
            });
        }

        write_watchdog_state_snapshot(&dir, &snapshot).expect("write watchdog snapshot");
        assert!(watchdog_state_snapshot_path(&dir).is_file());

        let loaded = read_watchdog_state_snapshot(&dir).expect("read watchdog snapshot");
        assert_eq!(loaded.recent_events.len(), MAX_WATCHDOG_RECENT_EVENTS);
        assert_eq!(loaded.recent_events[0].trigger_reason, "event-5");
        assert_eq!(
            loaded.recent_events.last().unwrap().trigger_reason,
            "event-24"
        );
        assert!(loaded.recent_events[0].keep_existing_connections);
        assert_eq!(loaded.active_backoffs.len(), 1);
        assert_eq!(loaded.cooldown_nodes.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hints_snapshot_exposes_utc_probed_at_ms_and_handles_unprobed_and_serde_default() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        // 1. Default unprobed entry has probed_at_ms == None.
        pool.nodes
            .insert("n-unprobed".to_string(), RuntimeNodeHealth::default());
        let hints0 = pool.build_hints_snapshot(t0);
        assert_eq!(hints0["n-unprobed"].probed_at_ms, None);

        // 2. Real probe via `record_probe_result` stamps current UTC Unix ms.
        let before_ms = chrono::Utc::now().timestamp_millis();
        pool.record_probe_result("n-live", RuntimeDualHealth::FullHealthy, Some(48.0), t0);
        let after_ms = chrono::Utc::now().timestamp_millis();
        let live_ts = pool
            .build_hints_snapshot(t0)
            .get("n-live")
            .and_then(|h| h.probed_at_ms)
            .expect("probed_at_ms must be populated after record_probe_result");
        assert!(
            live_ts >= before_ms && live_ts <= after_ms,
            "probed_at_ms ({live_ts}) must lie within [{before_ms}, {after_ms}]"
        );

        // 3. Explicit UTC timestamp helper preserves exact value and survives serde roundtrip.
        let fixed_ts = 1_795_750_000_123_i64;
        pool.record_probe_result_at_utc(
            "n-fixed",
            RuntimeDualHealth::Degraded,
            Some(92.0),
            t0,
            fixed_ts,
        );
        let hint = pool.build_hints_snapshot(t0).remove("n-fixed").unwrap();
        assert_eq!(hint.probed_at_ms, Some(fixed_ts));
        let json = serde_json::to_string(&hint).unwrap();
        let roundtrip: NodeHealthHintDto = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.probed_at_ms, Some(fixed_ts));

        // 4. Legacy JSON without `probed_at_ms` deserializes safely with `None`.
        let legacy: NodeHealthHintDto = serde_json::from_str(
            r#"{"latency_ms":55.0,"status":"healthy","cooldown_remaining_sec":0}"#,
        )
        .unwrap();
        assert_eq!(legacy.probed_at_ms, None);
    }

    #[test]
    fn session_storm_cooldown_is_monotonic_and_immune_to_routine_reset_and_short_failures() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        pool.record_session_storm_failure("tw02", t0);
        assert!(pool.is_in_cooldown("tw02", t0));
        let rem0 = pool.get("tw02").unwrap().cooldown_remaining_sec(t0);
        assert!(rem0 >= SESSION_STORM_COOLDOWN_SECS);
        assert_eq!(pool.get("tw02").unwrap().stage_label(t0), "storm_cooldown");

        // Routine 60s Failed probe at t0 + 10s must NEVER shorten the 900s storm cooldown.
        let t1 = t0 + Duration::from_secs(10);
        pool.record_probe_result("tw02", RuntimeDualHealth::Failed, None, t1);
        let rem1 = pool.get("tw02").unwrap().cooldown_remaining_sec(t1);
        assert!(rem1 >= SESSION_STORM_COOLDOWN_SECS - 10);

        // Routine L0 probe reset (`reset_node_at`) must NOT whitewash unexpired storm cooldown.
        pool.reset_node_at("tw02", t1);
        assert!(pool.is_in_cooldown("tw02", t1));
        assert!(pool.get("tw02").unwrap().is_in_storm_cooldown(t1));

        // Two light 2/2 probes before storm cooldown expires must NOT prematurely lift cooldown.
        pool.record_probe_result("tw02", RuntimeDualHealth::FullHealthy, Some(95.0), t1);
        pool.record_probe_result(
            "tw02",
            RuntimeDualHealth::FullHealthy,
            Some(92.0),
            t1 + Duration::from_secs(5),
        );
        assert!(pool.is_in_cooldown("tw02", t1 + Duration::from_secs(5)));

        // After 900s storm cooldown expires, two consecutive 2/2 probes lift cooldown cleanly.
        let t_after = t0 + Duration::from_secs(SESSION_STORM_COOLDOWN_SECS + 5);
        assert!(!pool.is_in_cooldown("tw02", t_after));
        pool.record_probe_result("tw02", RuntimeDualHealth::FullHealthy, Some(90.0), t_after);
        pool.record_probe_result(
            "tw02",
            RuntimeDualHealth::FullHealthy,
            Some(88.0),
            t_after + Duration::from_secs(60),
        );
        assert!(pool.get("tw02").unwrap().storm_cooldown_until.is_none());
        assert_eq!(pool.get("tw02").unwrap().backoff_stage, 0);

        // Explicit `force_clear_node` removes even an active storm cooldown.
        pool.record_session_storm_failure("tw02", t_after);
        assert!(pool.is_in_cooldown("tw02", t_after));
        pool.force_clear_node("tw02");
        assert!(pool.get("tw02").is_none());
    }

    #[test]
    fn l1_stall_cooldown_resists_light_204_and_l0_reset_and_demotes_candidate_ranking() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();
        let ts0 = 1_796_000_000_000_i64;

        // 1. Healthy node switches out after consecutive L1 TLS-stall timeouts -> record cooldown.
        pool.record_probe_result_at_utc("n-stall", RuntimeDualHealth::FullHealthy, Some(55.0), t0, ts0);
        pool.record_l1_stall_cooldown_at_utc("n-stall", t0, ts0 + 1000);

        let h0 = pool.get("n-stall").expect("tracked");
        assert!(h0.is_in_l1_stall_cooldown(t0));
        assert!(pool.is_in_l1_stall_cooldown("n-stall", t0));
        assert_eq!(h0.l1_stall_cooldown_remaining_sec(t0), L1_STALL_COOLDOWN_SECS);
        // Must NOT be mixed into `effective_cooldown_until` (never falsely marks red `"cooldown"`).
        assert!(!h0.is_in_cooldown(t0));
        assert_eq!(h0.effective_cooldown_until(), None);
        assert_eq!(h0.status_label(t0), "degraded");
        assert_eq!(h0.stage_label(t0), "l1_stall_cooldown");
        assert!(h0.needs_recovery_attention());
        let reason0 = h0.reason_zh(t0);
        assert!(
            reason0.contains("保号 TLS 慢握手超时") && reason0.contains("900s"),
            "reason={reason0}"
        );
        assert!((h0.effective_penalty_score(t0) - L1_STALL_PENALTY_BASE).abs() < 1e-6);
        assert!(h0.penalty_score >= L1_STALL_PENALTY_BASE);

        // 2. 25s lightweight 204 `FullHealthy` probe must NOT whitewash active `l1_stall_cooldown`,
        //    while still refreshing `last_probed_at` and `last_probed_at_utc_ms`.
        let t1 = t0 + Duration::from_secs(25);
        let ts1 = ts0 + 25_000;
        pool.record_probe_result_at_utc("n-stall", RuntimeDualHealth::FullHealthy, Some(42.0), t1, ts1);
        let h1 = pool.get("n-stall").unwrap();
        assert!(h1.is_in_l1_stall_cooldown(t1));
        assert_eq!(h1.last_probed_at, Some(t1));
        assert_eq!(h1.last_probed_at_utc_ms, Some(ts1));
        assert!((h1.effective_penalty_score(t1) - L1_STALL_PENALTY_BASE).abs() < 1e-6);
        assert_eq!(h1.recovery_streak, 0);

        // 3. Routine L0 `reset_node_at` must NOT whitewash unexpired `l1_stall_cooldown`.
        let t2 = t0 + Duration::from_secs(40);
        pool.reset_node_at("n-stall", t2);
        let h2 = pool.get("n-stall").expect("preserved by unexpired l1_stall_cooldown");
        assert!(h2.is_in_l1_stall_cooldown(t2));
        assert!((h2.effective_penalty_score(t2) - L1_STALL_PENALTY_BASE).abs() < 1e-6);

        // 4. Verify scoring demotion in `evaluate_group_candidates_with_runtime`:
        //    healthy backup (`n-backup`) beats the slightly faster L1-stalled old node (`n-stall`).
        let mk_node = |id: &str| crate::models::ProxyNode {
            id: id.to_string(),
            sub_id: "sub-1".to_string(),
            name: id.to_string(),
            protocol: "trojan".to_string(),
            server: format!("{id}.example.invalid"),
            port: 443,
            region_code: "TW".to_string(),
            multiplier: 1.0,
            is_443_native: true,
            enabled: true,
            ..Default::default()
        };
        let nodes = vec![mk_node("n-stall"), mk_node("n-backup")];
        let mut snaps = HashMap::new();
        snaps.insert(
            "n-stall".to_string(),
            crate::models::ProbeSnapshot {
                node_id: "n-stall".to_string(),
                tested_at: "2026-12-09T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(12.0),
                down_mbps: Some(150.0),
                google_clean: Some(true),
                keepalive_60s_ok: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-backup".to_string(),
            crate::models::ProbeSnapshot {
                node_id: "n-backup".to_string(),
                tested_at: "2026-12-09T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(50.0),
                up_mbps: Some(10.0),
                down_mbps: Some(120.0),
                google_clean: Some(true),
                keepalive_60s_ok: Some(true),
                ..Default::default()
            },
        );
        let group = crate::models::MultiGroup {
            id: "g-ai".to_string(),
            name: "AI".to_string(),
            member_node_ids: vec!["n-stall".to_string(), "n-backup".to_string()],
            ..Default::default()
        };
        let eval = crate::strategy::evaluator::evaluate_group_candidates_with_runtime(
            &group,
            &nodes,
            &snaps,
            Some(&pool),
            t2,
        )
        .expect("evaluate candidates");
        assert_eq!(
            eval.healthy_candidates.first().map(|c| c.node_id.as_str()),
            Some("n-backup"),
            "active l1_stall_cooldown penalty must demote n-stall below healthy n-backup"
        );

        // 5. Explicit `clear_l1_stall_cooldown` (real L1 Clean verification) clears immediately.
        pool.clear_l1_stall_cooldown("n-stall");
        let h_cleared = pool.get("n-stall").unwrap();
        assert!(!h_cleared.is_in_l1_stall_cooldown(t2));
        assert_eq!(h_cleared.l1_stall_cooldown_until, None);
        assert!((h_cleared.effective_penalty_score(t2) - 0.0).abs() < 1e-6);
        assert_eq!(h_cleared.stage_label(t2), "healthy");

        // 6. Expiry path: after 900s, cooldown expires and `effective_penalty_score` drops to 0.0,
        //    and routine `reset_node_at` or two `FullHealthy` probes clean it up completely.
        pool.record_l1_stall_cooldown_at_utc("n-exp", t0, ts0);
        let t_after = t0 + Duration::from_secs(L1_STALL_COOLDOWN_SECS + 5);
        assert!(!pool.is_in_l1_stall_cooldown("n-exp", t_after));
        assert_eq!(pool.get("n-exp").unwrap().l1_stall_cooldown_remaining_sec(t_after), 0);
        assert!((pool.get("n-exp").unwrap().effective_penalty_score(t_after) - 0.0).abs() < 1e-6);
        pool.record_probe_result("n-exp", RuntimeDualHealth::FullHealthy, Some(50.0), t_after);
        pool.record_probe_result(
            "n-exp",
            RuntimeDualHealth::FullHealthy,
            Some(48.0),
            t_after + Duration::from_secs(60),
        );
        assert_eq!(pool.get("n-exp").unwrap().l1_stall_cooldown_until, None);

        // 7. `clear_l1_stall_cooldown` must NEVER wipe an independent active `storm_cooldown_until`.
        pool.record_session_storm_failure("n-both", t0);
        pool.record_l1_stall_cooldown("n-both", t0);
        pool.clear_l1_stall_cooldown("n-both");
        let h_both = pool.get("n-both").unwrap();
        assert_eq!(h_both.l1_stall_cooldown_until, None);
        assert!(h_both.is_in_storm_cooldown(t0));
        assert!(h_both.penalty_score >= SESSION_STORM_PENALTY_BASE);
    }

    #[test]
    fn pure_l1_stall_expiry_clears_without_probation_regression_and_hints_expose_countdown() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();
        let ts0 = 1_796_100_000_000_i64;

        pool.record_l1_stall_cooldown_at_utc("n-l1", t0, ts0);

        // 1. Active L1 stall cooldown: `build_hints_snapshot` MUST expose remaining seconds matching
        //    the Chinese reason text instead of returning `cooldown_remaining_sec = 0`.
        let t_mid = t0 + Duration::from_secs(123);
        let hints_mid = pool.build_hints_snapshot(t_mid);
        let hint_mid = hints_mid.get("n-l1").expect("l1 hint present");
        let expected_rem = L1_STALL_COOLDOWN_SECS - 123;
        assert_eq!(hint_mid.cooldown_remaining_sec, expected_rem);
        assert_eq!(hint_mid.stage, "l1_stall_cooldown");
        assert!(
            hint_mid.reason.contains(&format!("剩余 {expected_rem}s")),
            "reason must match DTO cooldown_remaining_sec: {}",
            hint_mid.reason
        );

        // 2. After 900s expiry, two consecutive 204 FullHealthy probes MUST zero penalty_score and
        //    probation_remaining cleanly (NEVER regress back to `"probation"` with 90.0 penalty!).
        let t_after = t0 + Duration::from_secs(L1_STALL_COOLDOWN_SECS + 5);
        assert_eq!(pool.build_hints_snapshot(t_after)["n-l1"].cooldown_remaining_sec, 0);
        assert_eq!(pool.get("n-l1").unwrap().status_label(t_after), "healthy");

        pool.record_probe_result("n-l1", RuntimeDualHealth::FullHealthy, Some(48.0), t_after);
        pool.record_probe_result(
            "n-l1",
            RuntimeDualHealth::FullHealthy,
            Some(46.0),
            t_after + Duration::from_secs(65),
        );
        let t_done = t_after + Duration::from_secs(65);
        let h_done = pool.get("n-l1").unwrap();
        assert_eq!(h_done.l1_stall_cooldown_until, None);
        assert_eq!(h_done.probation_remaining, 0);
        assert!((h_done.penalty_score - 0.0).abs() < 1e-6);
        assert_eq!(h_done.status_label(t_done), "healthy");
        assert_eq!(h_done.stage_label(t_done), "healthy");
        assert!(!h_done.needs_recovery_attention());

        // 3. When combined with a real hard failure (`backoff_stage > 0`), recovery MUST still keep
        //    its half-penalty probation guard after both cooldowns expire.
        pool.record_probe_result("n-hard-l1", RuntimeDualHealth::Failed, None, t0);
        pool.record_l1_stall_cooldown("n-hard-l1", t0);
        pool.record_probe_result(
            "n-hard-l1",
            RuntimeDualHealth::FullHealthy,
            Some(50.0),
            t_after,
        );
        pool.record_probe_result(
            "n-hard-l1",
            RuntimeDualHealth::FullHealthy,
            Some(50.0),
            t_done,
        );
        let h_hard = pool.get("n-hard-l1").unwrap();
        assert_eq!(h_hard.l1_stall_cooldown_until, None);
        assert_eq!(h_hard.probation_remaining, 1);
        assert!(h_hard.penalty_score > 0.0);
        assert_eq!(h_hard.status_label(t_done), "probation");
    }

    #[test]
    fn escalating_storm_cooldown_and_runtime_instability_tier_survive_l0_reset_and_decay() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        // 1. First normal storm -> 900s (15m) cooldown + 2h runtime instability tier 1.
        pool.record_session_storm_failure("dud-node", t0);
        assert_eq!(
            pool.get("dud-node").unwrap().cooldown_remaining_sec(t0),
            SESSION_STORM_COOLDOWN_LADDER_SECS[0]
        );
        assert_eq!(pool.runtime_instability_tier("dud-node", t0), 1);

        // 2. After 28m (1680s): hard cooldown expired and 2x light 204 recovery + `reset_node_at`
        //    ran, yet `runtime_instability_tier` MUST remain 1 inside the 2h demotion window.
        let t_28m = t0 + Duration::from_secs(28 * 60);
        assert!(!pool.is_in_cooldown("dud-node", t_28m));
        pool.record_probe_result("dud-node", RuntimeDualHealth::FullHealthy, Some(90.0), t_28m);
        pool.record_probe_result(
            "dud-node",
            RuntimeDualHealth::FullHealthy,
            Some(88.0),
            t_28m + Duration::from_secs(65),
        );
        pool.reset_node_at("dud-node", t_28m + Duration::from_secs(70));
        assert_eq!(
            pool.runtime_instability_tier("dud-node", t_28m + Duration::from_secs(70)),
            1,
            "expired 15m storm cooldown and light L0 reset must NOT erase 2h runtime instability tier"
        );

        // 3. Second storm within 4h window escalates directly to 2700s (45m); third hits 7200s (2h).
        let t_relapse = t_28m + Duration::from_secs(90);
        pool.record_session_storm_failure("dud-node", t_relapse);
        assert_eq!(
            pool.get("dud-node").unwrap().cooldown_remaining_sec(t_relapse),
            SESSION_STORM_COOLDOWN_LADDER_SECS[1]
        );
        let t_third = t_relapse + Duration::from_secs(2800);
        pool.record_session_storm_failure("dud-node", t_third);
        assert_eq!(
            pool.get("dud-node").unwrap().cooldown_remaining_sec(t_third),
            SESSION_STORM_COOLDOWN_LADDER_SECS[2]
        );

        // 4. Rapid-dud emergency escape starts at 2700s (45m) on first hit and 7200s on second.
        pool.record_rapid_dud_storm_failure("rapid-dud", t0);
        assert_eq!(
            pool.get("rapid-dud").unwrap().cooldown_remaining_sec(t0),
            SESSION_STORM_COOLDOWN_LADDER_SECS[1]
        );
        assert_eq!(pool.runtime_instability_tier("rapid-dud", t0), 1);
        let t_rapid_2 = t0 + Duration::from_secs(2800);
        pool.record_rapid_dud_storm_failure("rapid-dud", t_rapid_2);
        assert_eq!(
            pool.get("rapid-dud").unwrap().cooldown_remaining_sec(t_rapid_2),
            SESSION_STORM_COOLDOWN_LADDER_SECS[2]
        );

        // 5. After > 2h without new storms, `runtime_instability_tier` decays cleanly back to 0.
        let t_after_2h = t_third + Duration::from_secs(RUNTIME_STORM_DEMOTION_WINDOW_SECS + 10);
        assert_eq!(pool.runtime_instability_tier("dud-node", t_after_2h), 0);

        // 6. After > 4h without new storms, escalation window resets back to 900s.
        let t_after_4h = t_third + Duration::from_secs(SESSION_STORM_ESCALATION_WINDOW_SECS + 10);
        pool.record_session_storm_failure("dud-node", t_after_4h);
        assert_eq!(
            pool.get("dud-node").unwrap().cooldown_remaining_sec(t_after_4h),
            SESSION_STORM_COOLDOWN_LADDER_SECS[0]
        );

        // 7. Explicit `force_clear_node` removes all storm history immediately.
        pool.force_clear_node("dud-node");
        assert_eq!(pool.runtime_instability_tier("dud-node", t_after_4h), 0);
        assert!(pool.get("dud-node").is_none());
    }

    #[test]
    fn storm_dedupe_rapid_dud_relapse_and_reset_avoid_ghost_hints() {
        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        // 1. Two storm calls within the 30s dedupe window MUST NOT double-count into stage 2.
        pool.record_session_storm_failure("n-dedupe", t0);
        pool.record_session_storm_failure("n-dedupe", t0 + Duration::from_secs(10));
        assert_eq!(
            pool.get("n-dedupe")
                .unwrap()
                .cooldown_remaining_sec(t0 + Duration::from_secs(10)),
            SESSION_STORM_COOLDOWN_LADDER_SECS[0],
            "duplicate storm within 30s dedupe window must stay at 900s tier 1"
        );

        // 2. Rapid-dud (weight 2 -> 2700s) followed by a normal relapse (weight 1 -> total 3)
        //    MUST escalate directly to 7200s (2h).
        pool.record_rapid_dud_storm_failure("n-dud-mix", t0);
        assert_eq!(
            pool.get("n-dud-mix").unwrap().cooldown_remaining_sec(t0),
            SESSION_STORM_COOLDOWN_LADDER_SECS[1]
        );
        let t_relapse = t0 + Duration::from_secs(2800);
        pool.record_session_storm_failure("n-dud-mix", t_relapse);
        assert_eq!(
            pool.get("n-dud-mix")
                .unwrap()
                .cooldown_remaining_sec(t_relapse),
            SESSION_STORM_COOLDOWN_LADDER_SECS[2],
            "rapid-dud (weight 2) + normal storm relapse (weight 1) must hit 7200s cap"
        );

        // 3. After hard storm cooldown expires and `reset_node_at` runs, probe timestamps MUST be
        //    cleared and `build_hints_snapshot` MUST NOT emit a ghost `"healthy"` hint while the
        //    2h `runtime_instability_tier` remains active.
        let t_after_20m = t0 + Duration::from_secs(1200);
        pool.record_probe_result("n-dedupe", RuntimeDualHealth::FullHealthy, Some(72.0), t_after_20m);
        pool.reset_node_at("n-dedupe", t_after_20m + Duration::from_secs(5));
        let entry = pool.get("n-dedupe").expect("storm history entry retained");
        assert_eq!(entry.last_probed_at, None);
        assert_eq!(entry.last_probed_at_utc_ms, None);
        assert_eq!(entry.last_recovery_check_at, None);
        assert_eq!(entry.last_health, None);
        assert_eq!(
            pool.runtime_instability_tier("n-dedupe", t_after_20m + Duration::from_secs(5)),
            1
        );
        let hints = pool.build_hints_snapshot(t_after_20m + Duration::from_secs(5));
        assert!(
            !hints.contains_key("n-dedupe"),
            "pure storm history retention after reset_node_at must NOT synthesize a ghost healthy hint"
        );
    }
}
