//! Single-writer state machine correlating domestic-relay-accompanied silent-drop waves with
//! strict cross-cloud A/B review receipts.
//!
//! When domestic 443 pre-acceleration is active, Mihomo tears down a 1-to-1 `Inner` pre-accel
//! tunnel whenever an overseas exit drops its outer TCP stream, causing `SilentDropDetector` to
//! emit `SuspectDomesticRelay`. Without a review loop, an overseas exit that repeatedly kills
//! established streams over domestic pre-acceleration would stay permanently immune to failover.
//!
//! This module stays strictly owned by the watchdog runner loop (no cross-thread lock):
//! - Reserves raw `SuspectDomesticRelay` waves for uniquely attributable global-preaccel direct
//!   exits while preserving original `sampled_at`, `TopologyVersion`, and `route_fingerprint`;
//! - Schedules single-flight A/B review tickets bounded by a global token bucket, minimum launch
//!   spacing, and a single-use recurrence permit (breaking the 180s generic suspect-E2E throttle
//!   on an independent 2nd wave without ever caching wave-1 health as wave-2 evidence);
//! - Promotes waves ONLY on matching `ControlHealthy` or `AllComparedFailed` receipts, emitting
//!   `RecoveryOnly` (`relay_reviewed = true`) `SilentDropHit`s after 2 independent waves within 15m;
//! - Clears affected pre-accel waves/strikes/permits immediately whenever domestic pre-acceleration
//!   is actually mitigated or observed faulty, and retains only the latest in-window strike when a
//!   failover review keeps the active node due to temporarily unqualified backups.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::commands::TopologyVersion;

use super::silent_drop::{
    SILENT_DROP_HIT_MAX_AGE, SILENT_DROP_LONG_STRIKE_THRESHOLD, SILENT_DROP_LONG_STRIKE_WINDOW,
    SILENT_DROP_STRIKE_THRESHOLD, SILENT_DROP_STRIKE_WINDOW, SILENT_DROP_WAVE_DEDUP_COOLDOWN,
    SilentDropHit,
};

/// Maximum tracked `(version, group, node, route_fp)` keys kept simultaneously in memory.
pub(super) const RELAY_WAVE_MAX_KEYS: usize = 64;
/// Global token-bucket capacity for exact wave-driven A/B reviews.
pub(super) const RELAY_WAVE_BUCKET_CAPACITY: u32 = 2;
/// Refill cadence for one token in the exact wave-driven A/B review bucket.
pub(super) const RELAY_WAVE_BUCKET_REFILL: Duration = Duration::from_secs(45);
/// Minimum physical spacing between any two launched exact wave A/B reviews.
pub(super) const RELAY_WAVE_MIN_LAUNCH_GAP: Duration = Duration::from_secs(10);
/// Rolling per-key budget window for base + fast-recurrence review launches.
pub(super) const RELAY_WAVE_PER_KEY_WINDOW: Duration = Duration::from_secs(180);
/// Maximum retryable `Busy` re-queues for a single pending wave ticket.
pub(super) const RELAY_WAVE_MAX_BUSY_RETRIES: u8 = 2;
/// Backoff schedule for retryable `Busy` review outcomes (without refreshing `sampled_at`).
pub(super) const RELAY_WAVE_BUSY_BACKOFFS: [Duration; 2] =
    [Duration::from_secs(15), Duration::from_secs(30)];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct RelayWaveKey {
    pub routing_version: TopologyVersion,
    pub group_id: String,
    pub node_id: String,
    pub route_fingerprint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RelayWaveStats {
    pub dropped_count: usize,
    pub prev_established: usize,
    pub distinct_procs: usize,
    pub distinct_hosts: usize,
    pub new_conn_count: usize,
    pub correlated_new_conn_count: usize,
    pub chain_front_dropped_count: usize,
    pub chain_front_prev_established: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RelayWaveTicket {
    pub ticket_seq: u64,
    pub wave_id: u64,
    pub key: RelayWaveKey,
    pub sampled_at: Instant,
    pub expires_at: Instant,
    pub not_before: Instant,
    pub busy_retries: u8,
    pub is_fast_recurrence: bool,
    pub cohort_size: usize,
    pub stats: RelayWaveStats,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WaveReviewObservation {
    /// Lock busy, mid-flight route drift, or temporary controller read failure; retryable.
    /// `probe_started == false` refunds the global token bucket; `probe_started == true` means
    /// real physical A/B probing ran before late readback drift so the global token remains spent.
    Busy { probe_started: bool },
    /// Review could not run a valid comparison (no independent backup, binding mismatch, etc.).
    Untested { reason: &'static str },
    /// Isolated comparison ran partially or lacked domestic single-hop positive proof.
    Incomplete { reason: &'static str },
    /// Isolated dual-origin A/B proved the active domestic relay reaches this exact exit cleanly
    /// while domestic single-hop + local network are healthy.
    ControlHealthy {
        active_relay_name: String,
        reference_group_id: String,
        reference_node_id: String,
    },
    /// Isolated dual-origin A/B proved `control` AND at least one independent, distinct-endpoint
    /// backup relay ALL failed both origins toward this exact active exit while domestic single-hop
    /// probes passed and no recent DIRECT outage exists.
    AllComparedFailed {
        active_relay_name: String,
        reference_group_id: String,
        reference_node_id: String,
        compared_count: usize,
    },
    /// Domestic relay single-cloud blackhole confirmed (or already mitigated by `preaccel_guard`).
    RelayFault { active_relay_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WaveReviewReceipt {
    pub ticket_seq: u64,
    pub at: Instant,
    pub observation: WaveReviewObservation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WaveApplyOutcome {
    NoAction,
    /// Valid in-window `RelayFault` cleared the entries riding on `active_relay_name`; caller
    /// should symmetrically clear matching domestic-preaccel silent-drop strikes, parked hits,
    /// and pending mailbox hits without wiping unrelated independent affinity carriers.
    RelayFaultCleared { active_relay_name: String },
    Observed {
        group_id: String,
        node_id: String,
        strikes_in_window: u32,
        long_window_strikes: u32,
        stats: RelayWaveStats,
        evidence_label: &'static str,
    },
    Confirmed {
        hit: SilentDropHit,
        evidence_label: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WaveTicketClosure {
    pub ticket_seq: u64,
    pub group_id: String,
    pub node_id: String,
    pub reason: &'static str,
}

#[derive(Debug, Clone)]
struct RecurrencePermit {
    wave_id: u64,
    issued_at: Instant,
}

#[derive(Debug)]
pub(super) struct RelayWaveBook {
    next_wave_id: u64,
    next_ticket_seq: u64,
    /// Pending (not yet launched) wave tickets keyed by exact `(version, group, node, route_fp)`.
    pending: HashMap<RelayWaveKey, RelayWaveTicket>,
    /// Currently dispatched single-flight ticket awaiting its synchronous `WaveReviewReceipt`.
    in_flight: Option<RelayWaveTicket>,
    /// Terminal closures emitted whenever a previously reserved ticket retires without producing
    /// an `Observed`/`Confirmed` outcome, preserving 1:1 symmetry between queued and settled logs.
    pending_closures: Vec<WaveTicketClosure>,
    /// Deduplication timestamp of the latest reserved raw wave per key (45s wave cooldown).
    last_reserved_wave_at: HashMap<RelayWaveKey, Instant>,
    /// Verified in-window silent-drop strikes promoted from cleared domestic relay reviews.
    /// Each entry stores `(original_sampled_at, wave_id)` so strikes never double-count the same
    /// wave and never fabricate synthetic timestamps.
    verified_strikes: HashMap<RelayWaveKey, VecDeque<(Instant, u64)>>,
    /// Single-use fast-recurrence permit issued after wave 1 obtains a matching cleared receipt,
    /// authorizing a fresh A/B check on an independent 2nd wave within the 180s window.
    recurrence_permits: HashMap<RelayWaveKey, RecurrencePermit>,
    /// Per-key launch timestamps inside `RELAY_WAVE_PER_KEY_WINDOW` (180s).
    per_key_launches: HashMap<RelayWaveKey, VecDeque<Instant>>,
    /// Global token-bucket state for exact wave review launches.
    tokens: u32,
    last_token_refill: Option<Instant>,
    last_launch_at: Option<Instant>,
    /// Round-robin cursor to prevent one noisy group from starving sibling groups.
    rr_cursor: usize,
}

impl Default for RelayWaveBook {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayWaveBook {
    pub(super) fn new() -> Self {
        Self {
            next_wave_id: 1,
            next_ticket_seq: 1,
            pending: HashMap::new(),
            in_flight: None,
            pending_closures: Vec::new(),
            last_reserved_wave_at: HashMap::new(),
            verified_strikes: HashMap::new(),
            recurrence_permits: HashMap::new(),
            per_key_launches: HashMap::new(),
            tokens: RELAY_WAVE_BUCKET_CAPACITY,
            last_token_refill: None,
            last_launch_at: None,
            rr_cursor: 0,
        }
    }

    fn record_closure(&mut self, ticket: &RelayWaveTicket, reason: &'static str) {
        self.pending_closures.push(WaveTicketClosure {
            ticket_seq: ticket.ticket_seq,
            group_id: ticket.key.group_id.clone(),
            node_id: ticket.key.node_id.clone(),
            reason,
        });
    }

    /// Drain terminal ticket closures so the runner can emit structured settlement logs for every
    /// retired/pruned/cleared wave ticket.
    pub(super) fn drain_closures(&mut self) -> Vec<WaveTicketClosure> {
        std::mem::take(&mut self.pending_closures)
    }

    pub(super) fn reset_all(&mut self) {
        let mut retired: Vec<RelayWaveTicket> = self.pending.drain().map(|(_, t)| t).collect();
        if let Some(t) = self.in_flight.take() {
            retired.push(t);
        }
        for t in &retired {
            self.record_closure(t, "reset_all");
        }
        self.last_reserved_wave_at.clear();
        self.verified_strikes.clear();
        self.recurrence_permits.clear();
        self.per_key_launches.clear();
        self.tokens = RELAY_WAVE_BUCKET_CAPACITY;
        self.last_token_refill = None;
        self.last_launch_at = None;
        self.rr_cursor = 0;
    }

    /// Clear all domestic-preaccel-coupled pending waves, verified strikes, and recurrence permits
    /// (invoked immediately when `preaccel_guard` switches/degrades a faulty global domestic relay).
    pub(super) fn clear_all_preaccel(&mut self) {
        let mut retired: Vec<RelayWaveTicket> = self.pending.drain().map(|(_, t)| t).collect();
        if let Some(t) = self.in_flight.take() {
            retired.push(t);
        }
        for t in &retired {
            self.record_closure(t, "preaccel_cleared");
        }
        self.last_reserved_wave_at.clear();
        self.verified_strikes.clear();
        self.recurrence_permits.clear();
        self.per_key_launches.clear();
    }

    /// Clear ONLY wave-book entries structurally riding on concrete domestic relay `relay_name`
    /// (leaving unrelated carriers intact).
    pub(super) fn clear_for_relay(&mut self, relay_name: &str) {
        let matches = |k: &RelayWaveKey| {
            super::policy::route_fingerprint_uses_concrete_relay(
                &k.route_fingerprint,
                relay_name,
                None,
            )
        };
        let mut retired = Vec::new();
        self.pending.retain(|k, t| {
            if matches(k) {
                retired.push(t.clone());
                false
            } else {
                true
            }
        });
        if self.in_flight.as_ref().is_some_and(|t| matches(&t.key)) {
            if let Some(t) = self.in_flight.take() {
                retired.push(t);
            }
        }
        for t in &retired {
            self.record_closure(t, "relay_fault_cleared");
        }
        self.last_reserved_wave_at.retain(|k, _| !matches(k));
        self.verified_strikes.retain(|k, _| !matches(k));
        self.recurrence_permits.retain(|k, _| !matches(k));
        self.per_key_launches.retain(|k, _| !matches(k));
    }

    /// Clear ONLY the exact `RelayWaveKey` without touching sibling fingerprints of the same
    /// `(group_id, node_id)`.
    pub(super) fn clear_exact_key(&mut self, key: &RelayWaveKey) {
        if let Some(t) = self.pending.remove(key) {
            self.record_closure(&t, "exact_key_cleared");
        }
        if self.in_flight.as_ref().is_some_and(|t| &t.key == key) {
            if let Some(t) = self.in_flight.take() {
                self.record_closure(&t, "exact_key_cleared");
            }
        }
        self.last_reserved_wave_at.remove(key);
        self.verified_strikes.remove(key);
        self.recurrence_permits.remove(key);
        self.per_key_launches.remove(key);
    }

    /// Clear all state bound to `(group_id, node_id)` across all route fingerprints (e.g. after a
    /// real business switch, confirmed upstream/local hold, or unexpected route change).
    pub(super) fn clear_for_group_node(&mut self, group_id: &str, node_id: &str) {
        let matches = |k: &RelayWaveKey| k.group_id == group_id && k.node_id == node_id;
        let mut retired = Vec::new();
        self.pending.retain(|k, t| {
            if matches(k) {
                retired.push(t.clone());
                false
            } else {
                true
            }
        });
        if self.in_flight.as_ref().is_some_and(|t| matches(&t.key)) {
            if let Some(t) = self.in_flight.take() {
                retired.push(t);
            }
        }
        for t in &retired {
            self.record_closure(t, "group_node_cleared");
        }
        self.last_reserved_wave_at.retain(|k, _| !matches(k));
        self.verified_strikes.retain(|k, _| !matches(k));
        self.recurrence_permits.retain(|k, _| !matches(k));
        self.per_key_launches.retain(|k, _| !matches(k));
    }

    /// Clear all wave-book entries belonging ONLY to `group_id` (e.g. when `account_guard`
    /// reconciles an out-of-band external controller switch on that specific group without
    /// disturbing sibling groups).
    pub(super) fn clear_for_group(&mut self, group_id: &str) {
        let matches = |k: &RelayWaveKey| k.group_id == group_id;
        let mut retired = Vec::new();
        self.pending.retain(|k, t| {
            if matches(k) {
                retired.push(t.clone());
                false
            } else {
                true
            }
        });
        if self.in_flight.as_ref().is_some_and(|t| matches(&t.key)) {
            if let Some(t) = self.in_flight.take() {
                retired.push(t);
            }
        }
        for t in &retired {
            self.record_closure(t, "external_reconcile_cleared");
        }
        self.last_reserved_wave_at.retain(|k, _| !matches(k));
        self.verified_strikes.retain(|k, _| !matches(k));
        self.recurrence_permits.retain(|k, _| !matches(k));
        self.per_key_launches.retain(|k, _| !matches(k));
    }

    /// Retain ONLY the latest valid in-window verified strike for an exact `(group, node, route_fp)`
    /// when a confirmed failover review kept the active node because no backup passed dual-origin
    /// and cleanliness checks right now. Preserves the original `sampled_at`, never fabricates a
    /// timestamp, leaves newer unconsumed waves untouched, and refreshes a single-use recurrence
    /// permit if an in-window strike remains so the next independent collapse is not stalled by the
    /// 180s throttle.
    pub(super) fn retain_latest_strike_for(
        &mut self,
        group_id: &str,
        node_id: &str,
        route_fp: &str,
        routing_version: TopologyVersion,
        now: Instant,
    ) {
        let key = RelayWaveKey {
            routing_version,
            group_id: group_id.to_string(),
            node_id: node_id.to_string(),
            route_fingerprint: route_fp.to_string(),
        };
        if let Some(deque) = self.verified_strikes.get_mut(&key) {
            Self::prune_strike_deque(deque, now);
            while deque.len() > 1 {
                deque.pop_front();
            }
            if let Some(&(latest_ts, latest_wave_id)) = deque.back() {
                self.recurrence_permits.insert(
                    key.clone(),
                    RecurrencePermit {
                        wave_id: latest_wave_id,
                        issued_at: latest_ts,
                    },
                );
                // Keep at most 1 recent per-key launch timestamp when retaining a real strike after
                // a held backup review so the next independent collapse (e.g. 77s later) can use
                // the single-use recurrence permit immediately without stalling on the 180s 2-slot
                // window (still bounded by global token bucket, 10s launch gap, and 45s wave dedup).
                if let Some(launches) = self.per_key_launches.get_mut(&key) {
                    Self::prune_launch_deque(launches, now);
                    while launches.len() > 1 {
                        launches.pop_front();
                    }
                    if launches.is_empty() {
                        self.per_key_launches.remove(&key);
                    }
                }
            } else {
                self.verified_strikes.remove(&key);
                self.recurrence_permits.remove(&key);
            }
        }
    }

    /// Prune expired tickets, expired strikes, unreachable zombie pending tickets, and entries
    /// belonging to older `TopologyVersion`s.
    pub(super) fn prune_stale(&mut self, now: Instant, current_version: TopologyVersion) {
        self.refill_tokens(now);
        if let Some(reason) = self.in_flight.as_ref().and_then(|t| {
            if t.key.routing_version != current_version {
                Some("version_changed")
            } else if now > t.expires_at {
                Some("ticket_expired")
            } else {
                None
            }
        }) {
            if let Some(t) = self.in_flight.take() {
                self.record_closure(&t, reason);
            }
        }
        self.last_reserved_wave_at.retain(|k, ts| {
            k.routing_version == current_version
                && now.saturating_duration_since(*ts) <= SILENT_DROP_STRIKE_WINDOW
        });
        self.verified_strikes.retain(|k, deque| {
            if k.routing_version != current_version {
                return false;
            }
            Self::prune_strike_deque(deque, now);
            !deque.is_empty()
        });
        self.recurrence_permits.retain(|k, permit| {
            k.routing_version == current_version
                && now.saturating_duration_since(permit.issued_at) <= SILENT_DROP_STRIKE_WINDOW
        });
        self.per_key_launches.retain(|k, deque| {
            if k.routing_version != current_version {
                return false;
            }
            Self::prune_launch_deque(deque, now);
            !deque.is_empty()
        });
        // Prune expired, version-mismatched, or permanently unlaunchable zombie pending tickets
        // (whose per-key 180s window or backoff cannot clear before `expires_at`) so they never
        // occupy the per-key slot for up to 90s and block fresher waves.
        let per_key_launches = &self.per_key_launches;
        let recurrence_permits = &self.recurrence_permits;
        let mut pruned_pending: Vec<(RelayWaveTicket, &'static str)> = Vec::new();
        self.pending.retain(|k, t| {
            if k.routing_version != current_version {
                pruned_pending.push((t.clone(), "version_changed"));
                return false;
            }
            if now > t.expires_at {
                pruned_pending.push((t.clone(), "ticket_expired"));
                return false;
            }
            if t.not_before > t.expires_at {
                pruned_pending.push((t.clone(), "backoff_past_expiry"));
                return false;
            }
            let key_ready =
                Self::compute_key_ready_at(per_key_launches, recurrence_permits, t, now);
            if key_ready > t.expires_at {
                pruned_pending.push((t.clone(), "window_unlaunchable"));
                return false;
            }
            true
        });
        for (t, reason) in &pruned_pending {
            self.record_closure(t, reason);
        }
    }

    /// Reserve one raw `SuspectDomesticRelay` wave for an attributable global-preaccel direct exit.
    /// Returns `true` if a new pending ticket was created (caller should wake the watchdog).
    pub(super) fn reserve(
        &mut self,
        key: RelayWaveKey,
        sampled_at: Instant,
        stats: RelayWaveStats,
        cohort_size: usize,
        now: Instant,
    ) -> bool {
        self.prune_stale(now, key.routing_version);
        if now.saturating_duration_since(sampled_at) > SILENT_DROP_HIT_MAX_AGE {
            return false;
        }
        // Enforce 45s same-wave deduplication against both reserved raw waves and already-verified
        // strikes on this exact key so one multi-sample drop cluster never creates two waves.
        if self.last_reserved_wave_at.get(&key).is_some_and(|last| {
            sampled_at.saturating_duration_since(*last) < SILENT_DROP_WAVE_DEDUP_COOLDOWN
        }) {
            return false;
        }
        if self
            .verified_strikes
            .get(&key)
            .and_then(|d| d.back())
            .is_some_and(|(last, _)| {
                sampled_at.saturating_duration_since(*last) < SILENT_DROP_WAVE_DEDUP_COOLDOWN
            })
        {
            return false;
        }
        // Keep at most one active pending or in-flight ticket per key (do not clobber in-flight).
        if self.pending.contains_key(&key)
            || self.in_flight.as_ref().is_some_and(|t| t.key == key)
        {
            return false;
        }
        if self.pending.len() >= RELAY_WAVE_MAX_KEYS {
            return false;
        }

        let wave_id = self.next_wave_id;
        self.next_wave_id = self.next_wave_id.saturating_add(1);
        let ticket_seq = self.next_ticket_seq;
        self.next_ticket_seq = self.next_ticket_seq.saturating_add(1);

        let is_fast_recurrence = self.recurrence_permits.get(&key).is_some_and(|permit| {
            permit.wave_id != wave_id
                && sampled_at.saturating_duration_since(permit.issued_at)
                    >= SILENT_DROP_WAVE_DEDUP_COOLDOWN
                && now.saturating_duration_since(permit.issued_at) <= SILENT_DROP_STRIKE_WINDOW
        });

        let ticket = RelayWaveTicket {
            ticket_seq,
            wave_id,
            key: key.clone(),
            sampled_at,
            expires_at: sampled_at + SILENT_DROP_HIT_MAX_AGE,
            not_before: now,
            busy_retries: 0,
            is_fast_recurrence,
            cohort_size: cohort_size.max(1),
            stats,
        };
        // Never reserve a zombie ticket whose per-key 180s window cannot clear before `expires_at`
        // (avoids squatting `pending` / `last_reserved_wave_at` and logging a false "queued" event).
        if Self::compute_key_ready_at(
            &self.per_key_launches,
            &self.recurrence_permits,
            &ticket,
            now,
        ) > ticket.expires_at
        {
            return false;
        }
        self.last_reserved_wave_at.insert(key.clone(), sampled_at);
        self.pending.insert(key, ticket);
        true
    }

    pub(super) fn has_due_ticket(
        &mut self,
        now: Instant,
        current_version: TopologyVersion,
    ) -> bool {
        self.prune_stale(now, current_version);
        if self.in_flight.is_some() || self.pending.is_empty() {
            return false;
        }
        if !self.global_budget_allows(now) {
            return false;
        }
        self.pending
            .values()
            .any(|t| now >= t.not_before && self.per_key_budget_allows(t, now))
    }

    /// Earliest future wake deadline for any valid pending ticket (returns `None` when no pending
    /// ticket can become eligible before its expiry, preventing 250ms busy-wake loops).
    pub(super) fn next_wake_deadline(
        &mut self,
        now: Instant,
        current_version: TopologyVersion,
    ) -> Option<Instant> {
        self.prune_stale(now, current_version);
        if self.in_flight.is_some() || self.pending.is_empty() {
            return None;
        }
        let global_ready = self.next_global_ready_at(now);
        let mut earliest: Option<Instant> = None;
        for ticket in self.pending.values() {
            let key_ready = self.next_key_ready_at(ticket, now);
            let eligible = ticket.not_before.max(global_ready).max(key_ready);
            if eligible <= ticket.expires_at {
                earliest = Some(match earliest {
                    Some(prev) => prev.min(eligible),
                    None => eligible,
                });
            }
        }
        earliest
    }

    /// Atomically claim the next due single-flight ticket for exact A/B review, consuming 1 global
    /// bucket token, recording the per-key launch timestamp, and consuming a fast-recurrence permit
    /// when applicable.
    pub(super) fn take_due_ticket(
        &mut self,
        now: Instant,
        current_version: TopologyVersion,
    ) -> Option<RelayWaveTicket> {
        self.prune_stale(now, current_version);
        if self.in_flight.is_some() || !self.global_budget_allows(now) {
            return None;
        }
        let mut eligible_keys: Vec<RelayWaveKey> = self
            .pending
            .values()
            .filter(|t| now >= t.not_before && self.per_key_budget_allows(t, now))
            .map(|t| t.key.clone())
            .collect();
        if eligible_keys.is_empty() {
            return None;
        }
        // Deterministic fairness: soonest-expiring first, then round-robin offset across keys.
        eligible_keys.sort_by(|a, b| {
            let ta = &self.pending[a];
            let tb = &self.pending[b];
            ta.expires_at
                .cmp(&tb.expires_at)
                .then_with(|| a.group_id.cmp(&b.group_id))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        let pick_idx = if eligible_keys.len() > 1 {
            let earliest_exp = self.pending[&eligible_keys[0]].expires_at;
            let tie_count = eligible_keys
                .iter()
                .take_while(|k| self.pending[*k].expires_at == earliest_exp)
                .count();
            let chosen = self.rr_cursor % tie_count.max(1);
            self.rr_cursor = self.rr_cursor.wrapping_add(1);
            chosen
        } else {
            0
        };
        let chosen_key = eligible_keys.swap_remove(pick_idx);
        let mut ticket = self.pending.remove(&chosen_key)?;

        // Refresh fast-recurrence flag at launch time and atomically consume the permit when this
        // launch uses the 2nd slot inside the 180s per-key window.
        let recent_launches = self
            .per_key_launches
            .get(&chosen_key)
            .map_or(0, VecDeque::len);
        if recent_launches >= 1 {
            if self.recurrence_permits.remove(&chosen_key).is_some() {
                ticket.is_fast_recurrence = true;
            } else {
                // Defensive re-insert if permit disappeared before launch.
                self.pending.insert(chosen_key, ticket);
                return None;
            }
        }

        self.tokens = self.tokens.saturating_sub(1);
        if self.last_token_refill.is_none() {
            self.last_token_refill = Some(now);
        }
        self.last_launch_at = Some(now);
        let launches = self.per_key_launches.entry(chosen_key).or_default();
        Self::prune_launch_deque(launches, now);
        launches.push_back(now);

        self.in_flight = Some(ticket.clone());
        Some(ticket)
    }

    /// Reconcile a synchronous `WaveReviewReceipt` returned by `preaccel_guard`.
    ///
    /// - `relay_mitigated` or `has_recent_direct_outage` or `RelayFault` always takes precedence
    ///   and wipes domestic-preaccel waves/strikes/permits so innocent exits are never blamed;
    /// - `Busy` re-queues the same ticket (up to 2 retries) without refreshing `sampled_at`, and
    ///   refunds the unused per-key launch slot & fast-recurrence permit;
    /// - `Untested` / `Incomplete` retires the ticket with 0 exit strikes;
    /// - `ControlHealthy` / `AllComparedFailed` strictly verifies `ticket_seq`, `TopologyVersion`,
    ///   active live `route_fingerprint`, exact `(group_id, node_id)` reference match, and action
    ///   TTL before recording the original `sampled_at` strike and returning `Observed` or
    ///   `Confirmed(SilentDropHit { relay_reviewed: true, .. })`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_receipt(
        &mut self,
        receipt: WaveReviewReceipt,
        now: Instant,
        current_version: TopologyVersion,
        live_group_active: &HashMap<String, (String, String)>,
        relay_mitigated: bool,
        has_recent_direct_outage: bool,
    ) -> WaveApplyOutcome {
        // Validate `ticket_seq` BEFORE taking `self.in_flight` so a mismatched/stale receipt can
        // never accidentally drop a genuinely active in-flight ticket.
        if self
            .in_flight
            .as_ref()
            .is_none_or(|t| t.ticket_seq != receipt.ticket_seq)
        {
            return WaveApplyOutcome::NoAction;
        }
        let Some(ticket) = self.in_flight.take() else {
            return WaveApplyOutcome::NoAction;
        };
        let review_latency_ms = receipt
            .at
            .saturating_duration_since(ticket.sampled_at)
            .as_millis();
        if relay_mitigated {
            tracing::debug!(
                group_id = %ticket.key.group_id,
                node_id = %ticket.key.node_id,
                cohort_size = ticket.cohort_size,
                review_latency_ms,
                "clearing preaccel wave book after domestic relay mitigation"
            );
            self.record_closure(&ticket, "relay_mitigated");
            self.clear_all_preaccel();
            return WaveApplyOutcome::NoAction;
        }
        // Check `TopologyVersion` and expiry BEFORE acting on `RelayFault` so an obsolete or
        // expired receipt can never wipe verified strikes belonging to the live generation.
        if ticket.key.routing_version != current_version {
            self.record_closure(&ticket, "version_changed");
            return WaveApplyOutcome::NoAction;
        }
        if now > ticket.expires_at {
            self.record_closure(&ticket, "ticket_expired");
            return WaveApplyOutcome::NoAction;
        }
        if let WaveReviewObservation::RelayFault { active_relay_name } = receipt.observation {
            tracing::debug!(
                group_id = %ticket.key.group_id,
                node_id = %ticket.key.node_id,
                active_relay = %active_relay_name,
                cohort_size = ticket.cohort_size,
                review_latency_ms,
                "clearing relay-scoped wave book entries after confirmed domestic relay fault"
            );
            self.record_closure(&ticket, "relay_fault_confirmed");
            self.clear_for_relay(&active_relay_name);
            // Also clear ONLY the exact ticket key (never sibling fingerprints of the same
            // `(group_id, node_id)`) so compact synthetic test fingerprints still settle cleanly.
            self.clear_exact_key(&ticket.key);
            return WaveApplyOutcome::RelayFaultCleared { active_relay_name };
        }
        // A recent local DIRECT outage invalidates THIS receipt without retroactively wiping
        // older already-verified strikes from earlier clean waves.
        if has_recent_direct_outage {
            tracing::debug!(
                group_id = %ticket.key.group_id,
                node_id = %ticket.key.node_id,
                has_recent_direct_outage,
                review_latency_ms,
                "ignoring wave review receipt due to recent direct outage"
            );
            self.record_closure(&ticket, "recent_direct_outage");
            return WaveApplyOutcome::NoAction;
        }

        match receipt.observation {
            WaveReviewObservation::Busy { probe_started } => {
                // Refund per-key launch record & fast-recurrence permit (and global token ONLY
                // when no physical A/B probe actually started), then re-queue the exact same wave
                // with bounded backoff while keeping original `sampled_at` and `expires_at` intact.
                if let Some(launches) = self.per_key_launches.get_mut(&ticket.key) {
                    let _ = launches.pop_back();
                    if launches.is_empty() {
                        self.per_key_launches.remove(&ticket.key);
                    }
                }
                if !probe_started {
                    self.tokens = self
                        .tokens
                        .saturating_add(1)
                        .min(RELAY_WAVE_BUCKET_CAPACITY);
                }
                if ticket.is_fast_recurrence
                    && let Some(&(latest_ts, latest_wave_id)) = self
                        .verified_strikes
                        .get(&ticket.key)
                        .and_then(|d| d.back())
                {
                    self.recurrence_permits.insert(
                        ticket.key.clone(),
                        RecurrencePermit {
                            wave_id: latest_wave_id,
                            issued_at: latest_ts,
                        },
                    );
                }
                let mut requeued_ok = false;
                if ticket.busy_retries < RELAY_WAVE_MAX_BUSY_RETRIES {
                    let backoff = RELAY_WAVE_BUSY_BACKOFFS
                        .get(ticket.busy_retries as usize)
                        .copied()
                        .unwrap_or(Duration::from_secs(30));
                    let next_try = now + backoff;
                    if next_try <= ticket.expires_at {
                        let mut requeued = ticket.clone();
                        requeued.busy_retries = requeued.busy_retries.saturating_add(1);
                        requeued.not_before = next_try;
                        self.pending.insert(requeued.key.clone(), requeued);
                        requeued_ok = true;
                    }
                }
                if !requeued_ok {
                    self.record_closure(&ticket, "busy_retries_exhausted_or_expired");
                }
                WaveApplyOutcome::NoAction
            }
            WaveReviewObservation::Untested { reason }
            | WaveReviewObservation::Incomplete { reason } => {
                tracing::debug!(
                    group_id = %ticket.key.group_id,
                    node_id = %ticket.key.node_id,
                    cohort_size = ticket.cohort_size,
                    reason,
                    review_latency_ms,
                    "retiring domestic-relay wave ticket without exit strike"
                );
                self.record_closure(&ticket, reason);
                WaveApplyOutcome::NoAction
            }
            WaveReviewObservation::RelayFault { .. } => unreachable!(),
            WaveReviewObservation::ControlHealthy {
                active_relay_name,
                reference_group_id,
                reference_node_id,
            } => {
                tracing::debug!(
                    group_id = %ticket.key.group_id,
                    node_id = %ticket.key.node_id,
                    active_relay = %active_relay_name,
                    cohort_size = ticket.cohort_size,
                    review_latency_ms,
                    "promoting wave ticket after ControlHealthy A/B verification"
                );
                self.promote_cleared_ticket(
                    ticket,
                    now,
                    live_group_active,
                    &active_relay_name,
                    &reference_group_id,
                    &reference_node_id,
                    "国内中转双源端到端复核健康",
                )
            }
            WaveReviewObservation::AllComparedFailed {
                active_relay_name,
                reference_group_id,
                reference_node_id,
                compared_count,
            } => {
                tracing::debug!(
                    group_id = %ticket.key.group_id,
                    node_id = %ticket.key.node_id,
                    active_relay = %active_relay_name,
                    compared_count,
                    cohort_size = ticket.cohort_size,
                    review_latency_ms,
                    "promoting wave ticket after AllComparedFailed A/B verification"
                );
                self.promote_cleared_ticket(
                    ticket,
                    now,
                    live_group_active,
                    &active_relay_name,
                    &reference_group_id,
                    &reference_node_id,
                    "多条独立国内中转测同一出口全败（单跳健康）",
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn promote_cleared_ticket(
        &mut self,
        ticket: RelayWaveTicket,
        now: Instant,
        live_group_active: &HashMap<String, (String, String)>,
        tested_relay_name: &str,
        reference_group_id: &str,
        reference_node_id: &str,
        evidence_label: &'static str,
    ) -> WaveApplyOutcome {
        // Strict target + tested-relay ABA guard + live route-fingerprint match before accepting
        // any cleared receipt (prevents relay A -> relay B -> relay A fallback ABA misattribution).
        if reference_group_id != ticket.key.group_id || reference_node_id != ticket.key.node_id {
            self.record_closure(&ticket, "reference_target_mismatch");
            return WaveApplyOutcome::NoAction;
        }
        if ticket.key.route_fingerprint.contains(":ri:")
            && !super::policy::route_fingerprint_uses_concrete_relay(
                &ticket.key.route_fingerprint,
                tested_relay_name,
                None,
            )
        {
            self.record_closure(&ticket, "tested_relay_aba_mismatch");
            return WaveApplyOutcome::NoAction;
        }
        let Some((live_node_id, live_fp)) = live_group_active.get(&ticket.key.group_id) else {
            self.record_closure(&ticket, "live_group_inactive");
            return WaveApplyOutcome::NoAction;
        };
        if live_node_id != &ticket.key.node_id || live_fp != &ticket.key.route_fingerprint {
            self.record_closure(&ticket, "live_route_drifted");
            return WaveApplyOutcome::NoAction;
        }

        let entry = self.verified_strikes.entry(ticket.key.clone()).or_default();
        Self::prune_strike_deque(entry, now);
        // Idempotency & wave-dedup guard: never double-count the same wave_id or two waves <45s apart.
        if entry.iter().any(|&(_, wid)| wid == ticket.wave_id) {
            self.record_closure(&ticket, "duplicate_wave_id");
            return WaveApplyOutcome::NoAction;
        }
        if entry.back().is_some_and(|&(prev_ts, _)| {
            ticket.sampled_at.saturating_duration_since(prev_ts) < SILENT_DROP_WAVE_DEDUP_COOLDOWN
        }) {
            self.record_closure(&ticket, "within_wave_dedup_cooldown");
            return WaveApplyOutcome::NoAction;
        }
        if entry.len() >= 16 {
            entry.pop_front();
        }
        // Always record the ORIGINAL raw wave `sampled_at`, never the review completion instant.
        entry.push_back((ticket.sampled_at, ticket.wave_id));
        let strikes_15m = entry
            .iter()
            .filter(|&&(ts, _)| now.saturating_duration_since(ts) <= SILENT_DROP_STRIKE_WINDOW)
            .count() as u32;
        let long_window_strikes = entry.len() as u32;
        let confirmed_for_failover = strikes_15m >= SILENT_DROP_STRIKE_THRESHOLD
            || long_window_strikes >= SILENT_DROP_LONG_STRIKE_THRESHOLD;

        if confirmed_for_failover {
            self.recurrence_permits.remove(&ticket.key);
            WaveApplyOutcome::Confirmed {
                hit: SilentDropHit {
                    group_id: ticket.key.group_id,
                    node_id: ticket.key.node_id,
                    route_fingerprint: ticket.key.route_fingerprint,
                    uses_domestic_preaccel: true,
                    routing_version: ticket.key.routing_version,
                    sampled_at: ticket.sampled_at,
                    dropped_count: ticket.stats.dropped_count,
                    prev_established: ticket.stats.prev_established,
                    distinct_procs: ticket.stats.distinct_procs,
                    distinct_hosts: ticket.stats.distinct_hosts,
                    new_conn_count: ticket.stats.new_conn_count,
                    correlated_new_conn_count: ticket.stats.correlated_new_conn_count,
                    strikes_in_window: strikes_15m,
                    long_window_strikes,
                    confirmed_for_failover: true,
                    chain_front_dropped_count: ticket.stats.chain_front_dropped_count,
                    chain_front_prev_established: ticket.stats.chain_front_prev_established,
                    escalated_from_chain_front: false,
                    relay_reviewed: true,
                },
                evidence_label,
            }
        } else {
            // Issue a single-use recurrence permit bound to this exact key + wave_id so an
            // independent 2nd wave >=45s later can obtain a fresh A/B check without waiting 180s.
            self.recurrence_permits.insert(
                ticket.key.clone(),
                RecurrencePermit {
                    wave_id: ticket.wave_id,
                    issued_at: ticket.sampled_at,
                },
            );
            WaveApplyOutcome::Observed {
                group_id: ticket.key.group_id,
                node_id: ticket.key.node_id,
                strikes_in_window: strikes_15m,
                long_window_strikes,
                stats: ticket.stats,
                evidence_label,
            }
        }
    }

    fn refill_tokens(&mut self, now: Instant) {
        if self.tokens >= RELAY_WAVE_BUCKET_CAPACITY {
            self.last_token_refill = Some(now);
            return;
        }
        let Some(last) = self.last_token_refill else {
            self.tokens = RELAY_WAVE_BUCKET_CAPACITY;
            self.last_token_refill = Some(now);
            return;
        };
        let elapsed_secs = now.saturating_duration_since(last).as_secs();
        let step = RELAY_WAVE_BUCKET_REFILL.as_secs().max(1);
        let gained = (elapsed_secs / step) as u32;
        if gained > 0 {
            self.tokens = self
                .tokens
                .saturating_add(gained)
                .min(RELAY_WAVE_BUCKET_CAPACITY);
            if self.tokens >= RELAY_WAVE_BUCKET_CAPACITY {
                self.last_token_refill = Some(now);
            } else {
                self.last_token_refill = Some(last + Duration::from_secs(u64::from(gained) * step));
            }
        }
    }

    fn global_budget_allows(&self, now: Instant) -> bool {
        if self.tokens == 0 {
            return false;
        }
        self.last_launch_at.is_none_or(|last| {
            now.saturating_duration_since(last) >= RELAY_WAVE_MIN_LAUNCH_GAP
        })
    }

    fn next_global_ready_at(&self, now: Instant) -> Instant {
        let gap_ready = self
            .last_launch_at
            .map(|last| last + RELAY_WAVE_MIN_LAUNCH_GAP)
            .unwrap_or(now);
        let token_ready = if self.tokens > 0 {
            now
        } else {
            self.last_token_refill
                .map(|last| last + RELAY_WAVE_BUCKET_REFILL)
                .unwrap_or(now)
        };
        now.max(gap_ready).max(token_ready)
    }

    fn per_key_budget_allows(&self, ticket: &RelayWaveTicket, now: Instant) -> bool {
        Self::per_key_budget_allows_with(
            &self.per_key_launches,
            &self.recurrence_permits,
            ticket,
            now,
        )
    }

    fn per_key_budget_allows_with(
        per_key_launches: &HashMap<RelayWaveKey, VecDeque<Instant>>,
        recurrence_permits: &HashMap<RelayWaveKey, RecurrencePermit>,
        ticket: &RelayWaveTicket,
        now: Instant,
    ) -> bool {
        let recent = per_key_launches
            .get(&ticket.key)
            .map(|deque| {
                deque
                    .iter()
                    .filter(|&&ts| now.saturating_duration_since(ts) < RELAY_WAVE_PER_KEY_WINDOW)
                    .count()
            })
            .unwrap_or(0);
        if recent == 0 {
            return true;
        }
        if recent == 1 {
            return recurrence_permits.get(&ticket.key).is_some_and(|p| {
                p.wave_id != ticket.wave_id
                    && ticket.sampled_at.saturating_duration_since(p.issued_at)
                        >= SILENT_DROP_WAVE_DEDUP_COOLDOWN
                    && now.saturating_duration_since(p.issued_at) <= SILENT_DROP_STRIKE_WINDOW
            });
        }
        false
    }

    fn next_key_ready_at(&self, ticket: &RelayWaveTicket, now: Instant) -> Instant {
        Self::compute_key_ready_at(
            &self.per_key_launches,
            &self.recurrence_permits,
            ticket,
            now,
        )
    }

    fn compute_key_ready_at(
        per_key_launches: &HashMap<RelayWaveKey, VecDeque<Instant>>,
        recurrence_permits: &HashMap<RelayWaveKey, RecurrencePermit>,
        ticket: &RelayWaveTicket,
        now: Instant,
    ) -> Instant {
        if Self::per_key_budget_allows_with(per_key_launches, recurrence_permits, ticket, now) {
            return now;
        }
        let Some(deque) = per_key_launches.get(&ticket.key) else {
            return now;
        };
        let active: Vec<Instant> = deque
            .iter()
            .copied()
            .filter(|&ts| now.saturating_duration_since(ts) < RELAY_WAVE_PER_KEY_WINDOW)
            .collect();
        if active.is_empty() {
            return now;
        }
        // If a valid recurrence permit authorizes a 2nd-slot launch, we only need `active` to
        // drop to 1 launch (so long as the permit itself has not expired by that instant).
        if let Some(permit) = recurrence_permits.get(&ticket.key)
            && permit.wave_id != ticket.wave_id
            && ticket.sampled_at.saturating_duration_since(permit.issued_at)
                >= SILENT_DROP_WAVE_DEDUP_COOLDOWN
        {
            let permit_expires_at = permit.issued_at + SILENT_DROP_STRIKE_WINDOW;
            if active.len() >= 2 {
                let shrink_to_one = active[active.len() - 2] + RELAY_WAVE_PER_KEY_WINDOW;
                if shrink_to_one <= permit_expires_at {
                    return shrink_to_one;
                }
            }
        }
        // Without a valid recurrence permit, `recent` must reach 0 -> wait until the NEWEST
        // active launch ages out of `RELAY_WAVE_PER_KEY_WINDOW`.
        active.last().copied().unwrap_or(now) + RELAY_WAVE_PER_KEY_WINDOW
    }

    fn prune_strike_deque(deque: &mut VecDeque<(Instant, u64)>, now: Instant) {
        while let Some(&(front, _)) = deque.front() {
            if now.saturating_duration_since(front) > SILENT_DROP_LONG_STRIKE_WINDOW {
                deque.pop_front();
            } else {
                break;
            }
        }
    }

    fn prune_launch_deque(deque: &mut VecDeque<Instant>, now: Instant) {
        while let Some(&front) = deque.front() {
            if now.saturating_duration_since(front) >= RELAY_WAVE_PER_KEY_WINDOW {
                deque.pop_front();
            } else {
                break;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn verified_strike_count(&self, key: &RelayWaveKey) -> usize {
        self.verified_strikes.get(key).map_or(0, VecDeque::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_ver(sel: u64) -> TopologyVersion {
        TopologyVersion {
            core_session_id: 1,
            topology_gen: 1,
            route_selection_gen: sel,
        }
    }

    fn mk_key(ver: TopologyVersion, gid: &str, nid: &str, fp: &str) -> RelayWaveKey {
        RelayWaveKey {
            routing_version: ver,
            group_id: gid.to_string(),
            node_id: nid.to_string(),
            route_fingerprint: fp.to_string(),
        }
    }

    fn mk_stats() -> RelayWaveStats {
        RelayWaveStats {
            dropped_count: 54,
            prev_established: 64,
            distinct_procs: 3,
            distinct_hosts: 4,
            new_conn_count: 5,
            correlated_new_conn_count: 4,
            chain_front_dropped_count: 0,
            chain_front_prev_established: 0,
        }
    }

    fn mk_live(gid: &str, nid: &str, fp: &str) -> HashMap<String, (String, String)> {
        HashMap::from([(gid.to_string(), (nid.to_string(), fp.to_string()))])
    }

    #[test]
    fn two_independent_waves_break_180s_throttle_via_recurrence_permit_and_confirm_recovery_only() {
        let mut book = RelayWaveBook::new();
        let ver = mk_ver(1);
        let fp = "sess:1:pa:global:ri:live:r1@ep1=Ali-HZ-443:palb:0:cflb:0:cf:";
        let key = mk_key(ver, "grp-tw", "tw-05", fp);
        let live = mk_live("grp-tw", "tw-05", fp);
        let t0 = Instant::now();

        // Wave 1 at t0: reserve -> take -> ControlHealthy -> 1st observation + recurrence permit.
        assert!(book.reserve(key.clone(), t0, mk_stats(), 1, t0));
        // Duplicate wave 20s later (<45s dedup) must be ignored.
        assert!(!book.reserve(
            key.clone(),
            t0 + Duration::from_secs(20),
            mk_stats(),
            1,
            t0 + Duration::from_secs(20)
        ));
        let ticket1 = book.take_due_ticket(t0, ver).expect("wave 1 due");
        assert!(!ticket1.is_fast_recurrence);
        let out1 = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: ticket1.ticket_seq,
                at: t0 + Duration::from_secs(2),
                observation: WaveReviewObservation::ControlHealthy {
                    active_relay_name: "Ali-HZ-443".into(),
                    reference_group_id: "grp-tw".into(),
                    reference_node_id: "tw-05".into(),
                },
            },
            t0 + Duration::from_secs(2),
            ver,
            &live,
            false,
            false,
        );
        assert!(matches!(
            out1,
            WaveApplyOutcome::Observed {
                strikes_in_window: 1,
                ..
            }
        ));

        // Wave 2 at t0+60s (< 180s generic throttle, >= 45s wave dedup): MUST launch fresh A/B check!
        let t60 = t0 + Duration::from_secs(60);
        assert!(book.reserve(key.clone(), t60, mk_stats(), 1, t60));
        let ticket2 = book
            .take_due_ticket(t60, ver)
            .expect("wave 2 must bypass 180s via recurrence permit");
        assert!(ticket2.is_fast_recurrence);
        let out2 = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: ticket2.ticket_seq,
                at: t60 + Duration::from_secs(3),
                observation: WaveReviewObservation::AllComparedFailed {
                    active_relay_name: "Ali-HZ-443".into(),
                    reference_group_id: "grp-tw".into(),
                    reference_node_id: "tw-05".into(),
                    compared_count: 2,
                },
            },
            t60 + Duration::from_secs(3),
            ver,
            &live,
            false,
            false,
        );
        match out2 {
            WaveApplyOutcome::Confirmed { hit, .. } => {
                assert!(hit.relay_reviewed);
                assert!(hit.confirmed_for_failover);
                assert_eq!(hit.strikes_in_window, 2);
                assert_eq!(hit.sampled_at, t60, "must preserve raw wave sampled_at");
                assert_eq!(hit.routing_version, ver);
            }
            other => panic!("expected Confirmed hit, got {other:?}"),
        }
    }

    #[test]
    fn untested_incomplete_and_relay_fault_never_credit_exit_and_relay_fault_wipes_history() {
        let mut book = RelayWaveBook::new();
        let ver = mk_ver(1);
        let fp = "fp-1";
        let key = mk_key(ver, "grp-tw", "tw-05", fp);
        let live = mk_live("grp-tw", "tw-05", fp);
        let t0 = Instant::now();

        // Untested / Incomplete must leave 0 strikes.
        assert!(book.reserve(key.clone(), t0, mk_stats(), 1, t0));
        let tk1 = book.take_due_ticket(t0, ver).unwrap();
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk1.ticket_seq,
                    at: t0 + Duration::from_secs(1),
                    observation: WaveReviewObservation::Untested {
                        reason: "no_backup"
                    },
                },
                t0 + Duration::from_secs(1),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::NoAction
        );
        assert_eq!(book.verified_strike_count(&key), 0);

        // Monotonic clock advance past 180s per-key window: wave at t=190s gets ControlHealthy -> 1 strike;
        // wave at t=250s (60s later, via recurrence permit) gets RelayFault -> wipes ALL strikes!
        let t190 = t0 + Duration::from_secs(190);
        assert!(book.reserve(key.clone(), t190, mk_stats(), 1, t190));
        let tk2 = book
            .take_due_ticket(t190, ver)
            .expect("launch eligible after 180s window expires");
        assert!(matches!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk2.ticket_seq,
                    at: t190 + Duration::from_secs(1),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "Ali-HZ-443".into(),
                        reference_group_id: "grp-tw".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                t190 + Duration::from_secs(1),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::Observed {
                strikes_in_window: 1,
                ..
            }
        ));
        assert_eq!(book.verified_strike_count(&key), 1);

        let t250 = t190 + Duration::from_secs(60);
        assert!(book.reserve(key.clone(), t250, mk_stats(), 1, t250));
        let tk3 = book.take_due_ticket(t250, ver).unwrap();
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk3.ticket_seq,
                    at: t250 + Duration::from_secs(2),
                    observation: WaveReviewObservation::RelayFault {
                        active_relay_name: "Ali-HZ-443".into(),
                    },
                },
                t250 + Duration::from_secs(2),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::RelayFaultCleared {
                active_relay_name: "Ali-HZ-443".into(),
            }
        );
        assert_eq!(book.verified_strike_count(&key), 0);
    }

    #[test]
    fn mismatched_group_or_node_or_drifted_version_receipt_is_rejected() {
        let mut book = RelayWaveBook::new();
        let ver = mk_ver(1);
        let fp = "fp-1";
        let key = mk_key(ver, "grp-tw", "tw-05", fp);
        let live = mk_live("grp-tw", "tw-05", fp);
        let t0 = Instant::now();

        assert!(book.reserve(key.clone(), t0, mk_stats(), 1, t0));
        let tk = book.take_due_ticket(t0, ver).unwrap();
        // Wrong group_id in receipt must be rejected.
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk.ticket_seq,
                    at: t0 + Duration::from_secs(1),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "Ali-HZ-443".into(),
                        reference_group_id: "grp-other".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                t0 + Duration::from_secs(1),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::NoAction
        );
        assert_eq!(book.verified_strike_count(&key), 0);

        // Version drift during in-flight check must reject receipt too (monotonic clock past 180s).
        let t190 = t0 + Duration::from_secs(190);
        assert!(book.reserve(key.clone(), t190, mk_stats(), 1, t190));
        let tk2 = book.take_due_ticket(t190, ver).unwrap();
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk2.ticket_seq,
                    at: t190 + Duration::from_secs(1),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "Ali-HZ-443".into(),
                        reference_group_id: "grp-tw".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                t190 + Duration::from_secs(1),
                mk_ver(2),
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::NoAction
        );
        assert_eq!(book.verified_strike_count(&key), 0);
    }

    #[test]
    fn retain_latest_strike_keeps_one_real_wave_so_77s_later_collapse_immediately_reconfirms() {
        let mut book = RelayWaveBook::new();
        let ver = mk_ver(1);
        let fp = "fp-1";
        let key = mk_key(ver, "grp-tw", "tw-05", fp);
        let live = mk_live("grp-tw", "tw-05", fp);
        let t0 = Instant::now();

        // Wave 1 (t=0) + Wave 2 (t=60) confirm strike 2.
        assert!(book.reserve(key.clone(), t0, mk_stats(), 1, t0));
        let tk1 = book.take_due_ticket(t0, ver).unwrap();
        let _ = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tk1.ticket_seq,
                at: t0 + Duration::from_secs(1),
                observation: WaveReviewObservation::ControlHealthy {
                    active_relay_name: "Ali-HZ-443".into(),
                    reference_group_id: "grp-tw".into(),
                    reference_node_id: "tw-05".into(),
                },
            },
            t0 + Duration::from_secs(1),
            ver,
            &live,
            false,
            false,
        );
        let t60 = t0 + Duration::from_secs(60);
        assert!(book.reserve(key.clone(), t60, mk_stats(), 1, t60));
        let tk2 = book.take_due_ticket(t60, ver).unwrap();
        assert!(matches!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk2.ticket_seq,
                    at: t60 + Duration::from_secs(1),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "Ali-HZ-443".into(),
                        reference_group_id: "grp-tw".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                t60 + Duration::from_secs(1),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::Confirmed { .. }
        ));

        // Backup review kept active node -> retain only latest real wave (t=60).
        book.retain_latest_strike_for("grp-tw", "tw-05", fp, ver, t60 + Duration::from_secs(5));
        assert_eq!(book.verified_strike_count(&key), 1);
        assert!(!book.has_due_ticket(t60 + Duration::from_secs(12), ver));

        // 77s later (t=137, STILL inside the original 180s window!): MUST launch IMMEDIATELY
        // using the single-use retain recurrence permit, preserving original `sampled_at == t137`!
        let t137 = t60 + Duration::from_secs(77);
        assert!(book.reserve(key.clone(), t137, mk_stats(), 1, t137));
        let tk3 = book
            .take_due_ticket(t137, ver)
            .expect("77s later recurrence must launch immediately at t=137 without waiting for t=180");
        assert_eq!(tk3.sampled_at, t137);
        assert!(tk3.is_fast_recurrence);
        match book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tk3.ticket_seq,
                at: t137 + Duration::from_secs(2),
                observation: WaveReviewObservation::ControlHealthy {
                    active_relay_name: "Ali-HZ-443".into(),
                    reference_group_id: "grp-tw".into(),
                    reference_node_id: "tw-05".into(),
                },
            },
            t137 + Duration::from_secs(2),
            ver,
            &live,
            false,
            false,
        ) {
            WaveApplyOutcome::Confirmed { hit, .. } => {
                assert_eq!(hit.strikes_in_window, 2);
                assert_eq!(hit.sampled_at, t137);
            }
            other => panic!("expected immediate 2nd-strike confirmation at t=137, got {other:?}"),
        }
    }

    #[test]
    fn wrong_seq_preserves_inflight_and_direct_outage_or_stale_version_relay_fault_keeps_history() {
        let mut book = RelayWaveBook::new();
        let ver1 = mk_ver(1);
        let ver2 = mk_ver(2);
        let fp = "fp-1";
        let key1 = mk_key(ver1, "grp-tw", "tw-05", fp);
        let live = mk_live("grp-tw", "tw-05", fp);
        let t0 = Instant::now();

        // Wave 1 establishes 1 verified strike on ver1.
        assert!(book.reserve(key1.clone(), t0, mk_stats(), 1, t0));
        let tk1 = book.take_due_ticket(t0, ver1).unwrap();
        // Wrong ticket_seq MUST NOT drop in_flight.
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk1.ticket_seq + 99,
                    at: t0 + Duration::from_secs(1),
                    observation: WaveReviewObservation::RelayFault {
                        active_relay_name: "Ali-HZ-443".into(),
                    },
                },
                t0 + Duration::from_secs(1),
                ver1,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::NoAction
        );
        // Real receipt for tk1 still succeeds!
        assert!(matches!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk1.ticket_seq,
                    at: t0 + Duration::from_secs(2),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "Ali-HZ-443".into(),
                        reference_group_id: "grp-tw".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                t0 + Duration::from_secs(2),
                ver1,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::Observed {
                strikes_in_window: 1,
                ..
            }
        ));
        assert_eq!(book.verified_strike_count(&key1), 1);

        // Wave 2 encounters `has_recent_direct_outage = true`: rejects THIS receipt WITHOUT
        // wiping the earlier verified strike from Wave 1.
        let t60 = t0 + Duration::from_secs(60);
        assert!(book.reserve(key1.clone(), t60, mk_stats(), 1, t60));
        let tk2 = book.take_due_ticket(t60, ver1).unwrap();
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk2.ticket_seq,
                    at: t60 + Duration::from_secs(1),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "Ali-HZ-443".into(),
                        reference_group_id: "grp-tw".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                t60 + Duration::from_secs(1),
                ver1,
                &live,
                false,
                true,
            ),
            WaveApplyOutcome::NoAction
        );
        assert_eq!(
            book.verified_strike_count(&key1),
            1,
            "recent DIRECT outage must ignore current receipt without erasing prior verified strike"
        );

        // Stale-version `RelayFault` MUST NOT wipe verified strikes belonging to the new version.
        let key2 = mk_key(ver2, "grp-tw", "tw-05", fp);
        let t250 = t0 + Duration::from_secs(250);
        assert!(book.reserve(key1.clone(), t250, mk_stats(), 1, t250));
        let tk_old = book.take_due_ticket(t250, ver1).unwrap();
        // Simulate a newer generation strike already recorded under ver2 before stale receipt arrives.
        book.verified_strikes
            .insert(key2.clone(), VecDeque::from([(t250, 999)]));
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk_old.ticket_seq,
                    at: t250 + Duration::from_secs(1),
                    observation: WaveReviewObservation::RelayFault {
                        active_relay_name: "Ali-HZ-443".into(),
                    },
                },
                t250 + Duration::from_secs(1),
                ver2,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::NoAction
        );
        assert_eq!(
            book.verified_strike_count(&key2),
            1,
            "obsolete-version RelayFault must never clear current-version strikes"
        );

        // ABA cross-relay guard: a ticket sampled on `Ali-HZ-443` MUST reject a `ControlHealthy`
        // receipt that actually tested `Tencent-SH-443` even if live controller flipped back!
        let aba_fp = "sess:1:pa:global:ri:live:r1@ep1=Ali-HZ-443:palb:0:cflb:0:cf:";
        let aba_key = mk_key(ver2, "grp-aba", "tw-05", aba_fp);
        let aba_live = mk_live("grp-aba", "tw-05", aba_fp);
        let t260 = t0 + Duration::from_secs(260);
        assert!(book.reserve(aba_key.clone(), t260, mk_stats(), 1, t260));
        let tk_aba = book.take_due_ticket(t260, ver2).unwrap();
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk_aba.ticket_seq,
                    at: t260 + Duration::from_secs(2),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "Tencent-SH-443".into(),
                        reference_group_id: "grp-aba".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                t260 + Duration::from_secs(2),
                ver2,
                &aba_live,
                false,
                false,
            ),
            WaveApplyOutcome::NoAction,
            "ABA cross-relay receipt tested on a different relay must never credit exit strike"
        );
        assert_eq!(book.verified_strike_count(&aba_key), 0);
    }

    #[test]
    fn busy_refunds_global_token_and_zombie_pending_pruned_before_blocking_new_wave() {
        let mut book = RelayWaveBook::new();
        let ver = mk_ver(1);
        let fp = "fp-1";
        let key_a = mk_key(ver, "grp-a", "node-a", fp);
        let key_b = mk_key(ver, "grp-b", "node-b", fp);
        let live = HashMap::from([
            ("grp-a".to_string(), ("node-a".to_string(), fp.to_string())),
            ("grp-b".to_string(), ("node-b".to_string(), fp.to_string())),
        ]);
        let t0 = Instant::now();

        // Launch key_a -> Busy(probe_started=false): global token refunded back to full capacity.
        assert!(book.reserve(key_a.clone(), t0, mk_stats(), 1, t0));
        let tka = book.take_due_ticket(t0, ver).unwrap();
        assert_eq!(book.tokens, RELAY_WAVE_BUCKET_CAPACITY - 1);
        let _ = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tka.ticket_seq,
                at: t0 + Duration::from_secs(1),
                observation: WaveReviewObservation::Busy {
                    probe_started: false,
                },
            },
            t0 + Duration::from_secs(1),
            ver,
            &live,
            false,
            false,
        );
        assert_eq!(book.tokens, RELAY_WAVE_BUCKET_CAPACITY);

        // Retry key_a -> Busy(probe_started=true): physical probe ran before drift, so global
        // token stays consumed while ticket still requeues with 30s backoff.
        let tka_retry = book
            .take_due_ticket(t0 + Duration::from_secs(16), ver)
            .expect("key_a retry due at t=16s");
        let _ = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tka_retry.ticket_seq,
                at: t0 + Duration::from_secs(17),
                observation: WaveReviewObservation::Busy {
                    probe_started: true,
                },
            },
            t0 + Duration::from_secs(17),
            ver,
            &live,
            false,
            false,
        );
        assert_eq!(
            book.tokens,
            RELAY_WAVE_BUCKET_CAPACITY - 1,
            "Busy after physical probe started must NOT refund global token"
        );
        // Drain key_a's final retry so key_b assertions below are isolated.
        let tka_final = book
            .take_due_ticket(t0 + Duration::from_secs(48), ver)
            .expect("key_a retry 2 due at t=48s");
        let _ = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tka_final.ticket_seq,
                at: t0 + Duration::from_secs(49),
                observation: WaveReviewObservation::Untested { reason: "done" },
            },
            t0 + Duration::from_secs(49),
            ver,
            &live,
            false,
            false,
        );

        // Exact 2-launch no-permit zombie test (without hitting 45s dedup, after global token
        // refills past t=48 + 45s = t=93s!):
        // - key_b wave 1 at t=100s -> ControlHealthy (issues recurrence permit)
        // - key_b wave 2 at t=160s (60s later >= 45s) -> consumes permit, gets Untested (NO permit left!)
        //   Now `per_key_launches[key_b] = [t=100, t=160]` with NO permit -> truly eligible at t=340 (160+180)!
        // - key_b wave 3 at t=210s (50s after t=160 >= 45s dedup; expires at t=300 < t=340!):
        //   MUST be rejected at reserve time instead of squatting `pending` / `last_reserved_wave_at`.
        // - key_b wave 4 at t=260s (expires at t=350 >= t=340!): MUST reserve cleanly and wake at t=340!
        let t100 = t0 + Duration::from_secs(100);
        assert!(book.reserve(key_b.clone(), t100, mk_stats(), 1, t100));
        let tkb1 = book.take_due_ticket(t100, ver).unwrap();
        let _ = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tkb1.ticket_seq,
                at: t100 + Duration::from_secs(1),
                observation: WaveReviewObservation::ControlHealthy {
                    active_relay_name: "Ali-HZ-443".into(),
                    reference_group_id: "grp-b".into(),
                    reference_node_id: "node-b".into(),
                },
            },
            t100 + Duration::from_secs(1),
            ver,
            &live,
            false,
            false,
        );
        let t160 = t0 + Duration::from_secs(160);
        assert!(book.reserve(key_b.clone(), t160, mk_stats(), 1, t160));
        let tkb2 = book.take_due_ticket(t160, ver).unwrap();
        let _ = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tkb2.ticket_seq,
                at: t160 + Duration::from_secs(1),
                observation: WaveReviewObservation::Untested { reason: "no_backup" },
            },
            t160 + Duration::from_secs(1),
            ver,
            &live,
            false,
            false,
        );
        let t210 = t0 + Duration::from_secs(210);
        assert!(
            !book.reserve(key_b.clone(), t210, mk_stats(), 1, t210),
            "2-launch no-permit wave expiring at t=300 (< t=340 newest+180) must be rejected as zombie"
        );
        assert!(!book.pending.contains_key(&key_b));
        assert!(book.next_wake_deadline(t210 + Duration::from_secs(1), ver).is_none());

        let t260 = t0 + Duration::from_secs(260);
        assert!(
            book.reserve(key_b.clone(), t260, mk_stats(), 1, t260),
            "fresher wave expiring at t=350 (>= t=340) must NOT be blocked by earlier zombie"
        );
        assert_eq!(
            book.next_wake_deadline(t260, ver),
            Some(t160 + RELAY_WAVE_PER_KEY_WINDOW)
        );
    }

    #[test]
    fn busy_requeue_preserves_original_sampled_at_and_bounds_retries() {
        let mut book = RelayWaveBook::new();
        let ver = mk_ver(1);
        let fp = "fp-1";
        let key = mk_key(ver, "grp-tw", "tw-05", fp);
        let live = mk_live("grp-tw", "tw-05", fp);
        let t0 = Instant::now();

        assert!(book.reserve(key.clone(), t0, mk_stats(), 1, t0));
        let tk1 = book.take_due_ticket(t0, ver).unwrap();
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk1.ticket_seq,
                    at: t0 + Duration::from_secs(1),
                    observation: WaveReviewObservation::Busy {
                        probe_started: false,
                    },
                },
                t0 + Duration::from_secs(1),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::NoAction
        );
        // Must wait 15s backoff, NOT immediately due at t+2s.
        assert!(!book.has_due_ticket(t0 + Duration::from_secs(2), ver));
        let tk2 = book
            .take_due_ticket(t0 + Duration::from_secs(16), ver)
            .expect("retry 1 due after 15s backoff");
        assert_eq!(tk2.sampled_at, t0, "Busy retry must preserve original sampled_at");
        assert_eq!(tk2.busy_retries, 1);

        // Retry 2 -> 30s backoff.
        let _ = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tk2.ticket_seq,
                at: t0 + Duration::from_secs(17),
                observation: WaveReviewObservation::Busy {
                    probe_started: false,
                },
            },
            t0 + Duration::from_secs(17),
            ver,
            &live,
            false,
            false,
        );
        let tk3 = book
            .take_due_ticket(t0 + Duration::from_secs(48), ver)
            .expect("retry 2 due after 30s backoff");
        assert_eq!(tk3.busy_retries, 2);

        // 3rd Busy exceeds MAX_BUSY_RETRIES -> retired cleanly.
        let _ = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tk3.ticket_seq,
                at: t0 + Duration::from_secs(49),
                observation: WaveReviewObservation::Busy {
                    probe_started: false,
                },
            },
            t0 + Duration::from_secs(49),
            ver,
            &live,
            false,
            false,
        );
        assert!(book.next_wake_deadline(t0 + Duration::from_secs(50), ver).is_none());
    }

    #[test]
    fn aba_prefix_collision_is_blocked_and_relay_fault_cleanup_is_carrier_scoped() {
        let mut book = RelayWaveBook::new();
        let ver = mk_ver(1);
        let fp_colon = "sess:1:pa:global:ri:live:r1@anytls:443:abc=阿里云:杭州:palb:0:cflb:0:cf:";
        let fp_other = "sess:1:pa:global:ri:live:r2@anytls:443:def=腾讯云:上海:palb:0:cflb:0:cf:";
        let key_colon = mk_key(ver, "grp-tw", "tw-05", fp_colon);
        let key_other = mk_key(ver, "grp-jp", "jp-01", fp_other);
        let mut live = mk_live("grp-tw", "tw-05", fp_colon);
        live.insert("grp-jp".to_string(), ("jp-01".to_string(), fp_other.to_string()));
        let t0 = Instant::now();

        // Prefix name "阿里云" MUST NOT pass ABA guard for "阿里云:杭州".
        assert!(book.reserve(key_colon.clone(), t0, mk_stats(), 1, t0));
        let tk1 = book.take_due_ticket(t0, ver).unwrap();
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk1.ticket_seq,
                    at: t0 + Duration::from_secs(1),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "阿里云".into(),
                        reference_group_id: "grp-tw".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                t0 + Duration::from_secs(1),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::NoAction
        );
        assert_eq!(book.verified_strike_count(&key_colon), 0);

        // Give key_other a verified strike, then trigger RelayFault on "阿里云:杭州":
        // key_other (distinct carrier) MUST survive!
        let t20 = t0 + Duration::from_secs(20);
        assert!(book.reserve(key_other.clone(), t20, mk_stats(), 1, t20));
        let tk_other = book.take_due_ticket(t20, ver).unwrap();
        assert!(matches!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk_other.ticket_seq,
                    at: t20 + Duration::from_secs(1),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "腾讯云:上海".into(),
                        reference_group_id: "grp-jp".into(),
                        reference_node_id: "jp-01".into(),
                    },
                },
                t20 + Duration::from_secs(1),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::Observed { .. }
        ));
        assert_eq!(book.verified_strike_count(&key_other), 1);

        let t200 = t0 + Duration::from_secs(200);
        assert!(book.reserve(key_colon.clone(), t200, mk_stats(), 1, t200));
        let tk_fault = book.take_due_ticket(t200, ver).unwrap();
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk_fault.ticket_seq,
                    at: t200 + Duration::from_secs(1),
                    observation: WaveReviewObservation::RelayFault {
                        active_relay_name: "阿里云:杭州".into(),
                    },
                },
                t200 + Duration::from_secs(1),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::RelayFaultCleared {
                active_relay_name: "阿里云:杭州".into(),
            }
        );
        assert_eq!(
            book.verified_strike_count(&key_other),
            1,
            "carrier-scoped RelayFault on relay A must NOT wipe verified strikes on relay B"
        );

        // Same `(group_id, node_id)` with a DIFFERENT carrier fingerprint MUST also survive
        // RelayFault on relay A (R4 G regression)!
        let key_same_gn_other_fp = mk_key(ver, "grp-tw", "tw-05", fp_other);
        let mut live_same_gn = live.clone();
        live_same_gn.insert("grp-tw".into(), ("tw-05".into(), fp_other.into()));
        let t250 = t0 + Duration::from_secs(250);
        assert!(book.reserve(key_same_gn_other_fp.clone(), t250, mk_stats(), 1, t250));
        let tk_b = book.take_due_ticket(t250, ver).unwrap();
        assert!(matches!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk_b.ticket_seq,
                    at: t250 + Duration::from_secs(1),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "腾讯云:上海".into(),
                        reference_group_id: "grp-tw".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                t250 + Duration::from_secs(1),
                ver,
                &live_same_gn,
                false,
                false,
            ),
            WaveApplyOutcome::Observed { .. }
        ));
        assert_eq!(book.verified_strike_count(&key_same_gn_other_fp), 1);

        let t450 = t0 + Duration::from_secs(450);
        assert!(book.reserve(key_colon.clone(), t450, mk_stats(), 1, t450));
        let tk_fault_2 = book.take_due_ticket(t450, ver).unwrap();
        assert!(matches!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk_fault_2.ticket_seq,
                    at: t450 + Duration::from_secs(1),
                    observation: WaveReviewObservation::RelayFault {
                        active_relay_name: "阿里云:杭州".into(),
                    },
                },
                t450 + Duration::from_secs(1),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::RelayFaultCleared { .. }
        ));
        assert_eq!(
            book.verified_strike_count(&key_same_gn_other_fp),
            1,
            "RelayFault on relay A must NOT wipe a sibling carrier fingerprint on the same (group, node)"
        );
    }

    #[test]
    fn ticket_closures_preserve_one_to_one_accounting_and_group_scoped_external_reconcile_clear() {
        let mut book = RelayWaveBook::new();
        let ver = TopologyVersion {
            core_session_id: 1,
            topology_gen: 1,
            route_selection_gen: 1,
        };
        let t0 = Instant::now();
        let key_a = mk_key(ver, "grp-tw", "tw-05", "fp-a");
        let key_b = mk_key(ver, "grp-jp", "jp-01", "fp-b");

        // 1. Pruned expired ticket emits exactly one `ticket_expired` closure.
        assert!(book.reserve(key_a.clone(), t0, mk_stats(), 1, t0));
        book.prune_stale(t0 + SILENT_DROP_HIT_MAX_AGE + Duration::from_secs(1), ver);
        let c1 = book.drain_closures();
        assert_eq!(c1.len(), 1);
        assert_eq!(c1[0].group_id, "grp-tw");
        assert_eq!(c1[0].reason, "ticket_expired");
        assert!(book.drain_closures().is_empty());

        // 2. Untested / Incomplete / Busy-exhausted tickets each emit a terminal closure.
        let t1 = t0 + Duration::from_secs(100);
        assert!(book.reserve(key_a.clone(), t1, mk_stats(), 1, t1));
        let tk1 = book.take_due_ticket(t1, ver).unwrap();
        let live = HashMap::new();
        assert_eq!(
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk1.ticket_seq,
                    at: t1 + Duration::from_secs(2),
                    observation: WaveReviewObservation::Incomplete {
                        reason: "verify_budget_elapsed",
                    },
                },
                t1 + Duration::from_secs(2),
                ver,
                &live,
                false,
                false,
            ),
            WaveApplyOutcome::NoAction
        );
        let c2 = book.drain_closures();
        assert_eq!(c2.len(), 1);
        assert_eq!(c2[0].reason, "verify_budget_elapsed");

        // 3. `clear_for_group` clears ONLY the reconciled group and leaves sibling group intact.
        let t2 = t0 + Duration::from_secs(300);
        assert!(book.reserve(key_a.clone(), t2, mk_stats(), 1, t2));
        assert!(book.reserve(key_b.clone(), t2, mk_stats(), 1, t2));
        book.clear_for_group("grp-tw");
        let c3 = book.drain_closures();
        assert_eq!(c3.len(), 1);
        assert_eq!(c3[0].group_id, "grp-tw");
        assert_eq!(c3[0].reason, "external_reconcile_cleared");
        assert!(book.has_due_ticket(t2, ver));
        let tk_b = book.take_due_ticket(t2, ver).unwrap();
        assert_eq!(tk_b.key.group_id, "grp-jp");
    }

    #[test]
    fn v0328_p1_3_relay_cleared_waves_confirm_on_third_19m_spaced_wave_in_75m_long_window() {
        let mut book = RelayWaveBook::new();
        let ver = mk_ver(1);
        let fp = "sess:1:pa:global:ri:live:r1@ep1=Ali-HZ-443:palb:0:cflb:0:cf:";
        let key = mk_key(ver, "grp-tw", "tw-05", fp);
        let live = mk_live("grp-tw", "tw-05", fp);
        let t0 = Instant::now();

        let run_cleared_wave = |book: &mut RelayWaveBook, at: Instant| {
            assert!(
                book.reserve(key.clone(), at, mk_stats(), 1, at),
                "expected wave at +{:?} to reserve",
                at.saturating_duration_since(t0)
            );
            let tk = book.take_due_ticket(at, ver).expect("expected due ticket");
            book.apply_receipt(
                WaveReviewReceipt {
                    ticket_seq: tk.ticket_seq,
                    at: at + Duration::from_secs(2),
                    observation: WaveReviewObservation::ControlHealthy {
                        active_relay_name: "Ali-HZ-443".into(),
                        reference_group_id: "grp-tw".into(),
                        reference_node_id: "tw-05".into(),
                    },
                },
                at + Duration::from_secs(2),
                ver,
                &live,
                false,
                false,
            )
        };

        // 1. Wave 1 (0m): 15m=1, 75m=1 -> Observed only.
        let o1 = run_cleared_wave(&mut book, t0);
        assert!(
            matches!(
                o1,
                WaveApplyOutcome::Observed {
                    strikes_in_window: 1,
                    long_window_strikes: 1,
                    ..
                }
            ),
            "wave 1 must observe 1/1, got {o1:?}"
        );

        // 2. Wave 2 (+19m > 15m): 15m=1, 75m=2 -> still Observed (15m guard preserved).
        let t19 = t0 + Duration::from_secs(19 * 60);
        let o2 = run_cleared_wave(&mut book, t19);
        assert!(
            matches!(
                o2,
                WaveApplyOutcome::Observed {
                    strikes_in_window: 1,
                    long_window_strikes: 2,
                    ..
                }
            ),
            "wave 2 (+19m) must observe 15m=1 / 75m=2 without confirming, got {o2:?}"
        );

        // 3. Wave 3 (+38m <= 75m): 15m=1, 75m=3 -> Confirmed via 75m chronic window!
        let t38 = t0 + Duration::from_secs(38 * 60);
        let o3 = run_cleared_wave(&mut book, t38);
        match o3 {
            WaveApplyOutcome::Confirmed { hit, .. } => {
                assert!(hit.relay_reviewed);
                assert!(hit.confirmed_for_failover);
                assert_eq!(hit.strikes_in_window, 1);
                assert_eq!(hit.long_window_strikes, 3);
                assert_eq!(hit.sampled_at, t38);
            }
            other => panic!("wave 3 (+38m) must confirm via 3/75m long window, got {other:?}"),
        }

        // 4. `retain_latest_strike_for` keeps only wave 3 so wave 4 (+57m, 19m later) counts as
        //    15m=1 / 75m=2 (Observed, no tight-loop confirmation when backups were temporarily dry).
        book.retain_latest_strike_for("grp-tw", "tw-05", fp, ver, t38 + Duration::from_secs(5));
        let t57 = t38 + Duration::from_secs(19 * 60);
        let o4 = run_cleared_wave(&mut book, t57);
        assert!(
            matches!(
                o4,
                WaveApplyOutcome::Observed {
                    strikes_in_window: 1,
                    long_window_strikes: 2,
                    ..
                }
            ),
            "wave 4 (+19m after retain_latest_strike_for) must observe 1/2, got {o4:?}"
        );

        // 5. Wave 1 expiring past 75m (0m -> 40m -> 78m) is pruned so 3rd wave sees only 2/75m.
        let mut book_exp = RelayWaveBook::new();
        assert!(matches!(
            run_cleared_wave(&mut book_exp, t0),
            WaveApplyOutcome::Observed {
                strikes_in_window: 1,
                long_window_strikes: 1,
                ..
            }
        ));
        let t40 = t0 + Duration::from_secs(40 * 60);
        assert!(matches!(
            run_cleared_wave(&mut book_exp, t40),
            WaveApplyOutcome::Observed {
                strikes_in_window: 1,
                long_window_strikes: 2,
                ..
            }
        ));
        let t78 = t0 + Duration::from_secs(78 * 60);
        assert!(matches!(
            run_cleared_wave(&mut book_exp, t78),
            WaveApplyOutcome::Observed {
                strikes_in_window: 1,
                long_window_strikes: 2,
                ..
            }
        ));
    }
}
