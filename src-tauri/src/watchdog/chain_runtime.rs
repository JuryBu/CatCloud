use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use catcloud_core::paths::AppPaths;
use chrono::Utc;
use serde::Serialize;
use serde_json::Value;

use super::chain_attribution::{self, ChainAttributionSummary};
use super::preaccel_guard::PreAccelGuardSnapshot;
pub use crate::commands::ChainAttributionRecord;
use crate::commands::{AppState, TopologyVersion};

const MAX_RECORDS: usize = 20;
const MAX_RECORDS_BY_GROUP: usize = 64;
const MAX_TARGET_ATTRIBUTION_IDS: usize = 8;
const INCIDENT_WINDOW: Duration = Duration::from_secs(90);
const SINGLE_EXIT_REPEAT_MIN_GAP: Duration = Duration::from_secs(10);
const PATH_COOLDOWN: Duration = Duration::from_secs(120);
/// Unified validity window for pending selector return inhibitions shared across both
/// same-session plan handoff (`mark_selector_write_with_plan`) and immediate/delayed settlement
/// (`preaccel_guard::commit_pending_selector_inhibitions`), covering the 180s unreadable
/// pending-selector retry budget plus scheduling/drain margin.
pub(super) const PENDING_SELECTOR_INHIBIT_WINDOW: Duration = Duration::from_secs(240);

#[derive(Debug, Clone, Serialize)]
struct PreAccelLiveHealthSnapshot {
    sampled_at: String,
    #[serde(skip)]
    selection_updated_at: Option<Instant>,
    #[serde(skip)]
    samples_sampled_at: Option<Instant>,
    #[serde(skip)]
    pinned_single_relay: bool,
    active_relay: Option<String>,
    degraded_direct: bool,
    samples: Vec<RelaySample>,
}

/// Live domestic pre-acceleration relay routing guidance derived from the latest fresh
/// `PreAccelLiveHealthSnapshot`, allowing isolated probes (`account_guard`, `pool_maintenance`)
/// to align with runtime failovers (`SwitchToBackup` / `DegradeToDirect` / cross-cloud switch)
/// instead of blindly hitting a quarantined primary relay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LivePreAccelRelayGuidance {
    pub(crate) degraded_direct: bool,
    pub(crate) pinned_single_relay: bool,
    pub(crate) active_relay_name: Option<String>,
    /// Relays confirmed hard-broken (`delay_ms == None` or `e2e_blackhole`).
    pub(crate) hard_unhealthy_relay_names: HashSet<String>,
    /// Relays currently showing live high latency (`>= PREACCEL_GUARD_HIGH_LATENCY_MS`).
    pub(crate) high_latency_relay_names: HashSet<String>,
    /// Relays flagged throughput-degraded only (still live on 204 and not E2E-blackholed).
    pub(crate) soft_degraded_relay_names: HashSet<String>,
}

#[derive(Debug, Clone, Serialize)]
struct RelaySample {
    name: String,
    delay_ms: Option<u64>,
    throughput_degraded: bool,
    #[serde(default)]
    throughput_collapsed: bool,
    e2e_blackhole: bool,
    #[serde(default)]
    probe_unknown: bool,
}

/// Proof returned by an explicit forced cross-cloud review for a pure repeated single-exit target.
/// Kept strictly orthogonal to `verified_healthy_for_request` so `AllComparedFailed` NEVER grants
/// E2E healthy immunity, stale-mux clearance, or parked silent-drop replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum RepeatReviewProof {
    #[default]
    None,
    /// Post-readback verified `Comparison::ControlHealthy` with independent backup coverage
    /// (and not `confirmed_domestic_cloud`).
    ControlHealthy,
    /// Post-readback verified `VerifyOutcome::AllComparedFailed` (>= 2 independent clouds
    /// confirmed dual-failed for this target exit — proves switching clouds cannot rescue this
    /// exit, NOT that the domestic cloud is globally healthy).
    AllComparedFailed,
}

#[derive(Debug, Clone)]
pub(super) struct CrossCloudTarget {
    pub cloud_id: String,
    pub node_id: String,
    /// Monotonic per-request sequence assigned when this target slot is created; checked BEFORE
    /// `take()` in `finish_cloud_review_inner` so a stale/expired finish can NEVER clobber a
    /// newer review slot for the same `(version, cloud_id, node_id)`.
    pub request_seq: u64,
    pub stale_suspected_at: Option<Instant>,
    pub stale_revision: u64,
    /// Orthogonal flag tracking whether this review also represents a shared cloud-wide outage
    /// concern (so merging with or upgrading to a per-exit `stale_suspected_at` never erases the
    /// shared cloud blocking scope).
    pub includes_shared_cloud_concern: bool,
    /// Monotonic revision bumped whenever a non-stale shared cloud concern is created or
    /// coalesced onto this target, allowing independent lifecycle tracking from `stale_revision`.
    pub shared_revision: u64,
    /// True when this target was confirmed as a non-stale domestic-cloud outage by isolated
    /// three-tier chain attribution (`proven_domestic_cloud && stale_suspected_at.is_none()`),
    /// instructing `cross_cloud::run_forced_tick` not to stamp long E2E healthy immunity on a
    /// single flash-green 204 and to run a same-lease confirmation probe / throughput audit
    /// follow-up instead.
    pub confirmed_domestic_cloud: bool,
    /// True ONLY when this request originated solely from a single-exit repeated suspect
    /// (`repeated_single_exit && !shared && !enqueue_immediately && stale_suspected_at.is_none()`).
    /// Any in-place coalesce/upgrade or stale-stripped requeue clears this monotonically to `false`.
    pub repeat_only_origin: bool,
    /// Explicit attribution record IDs associated with this review (including coalesced requests),
    /// ensuring asynchronous `cross_cloud` action writebacks update ONLY the exact originating
    /// record(s) without fuzzy fallback onto unrelated records sharing the same `(version, node)`.
    pub attribution_ids: Vec<String>,
}

fn push_unique_attribution_id(ids: &mut Vec<String>, aid: Option<&str>) {
    let Some(trimmed) = aid.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    if ids.iter().any(|existing| existing == trimmed) {
        return;
    }
    if ids.len() >= MAX_TARGET_ATTRIBUTION_IDS {
        ids.remove(0);
    }
    ids.push(trimmed.to_owned());
}

impl CrossCloudTarget {
    /// Returns `true` when this target's shared-cloud concern is still inside `INCIDENT_WINDOW`
    /// based on its own `enqueued_at` clock (never artificially extended by stale upgrades).
    fn shared_concern_alive(&self, enqueued_at: Instant, now: Instant) -> bool {
        self.includes_shared_cloud_concern
            && now.saturating_duration_since(enqueued_at) <= INCIDENT_WINDOW
    }

    /// Returns `true` when this target's per-exit stale hint is still inside `INCIDENT_WINDOW`
    /// based on its own `stale_suspected_at` clock (never artificially extended by shared merges).
    fn stale_concern_alive(&self, now: Instant) -> bool {
        self.stale_suspected_at
            .is_some_and(|ts| now.saturating_duration_since(ts) <= INCIDENT_WINDOW)
    }

    /// Returns `true` when at least one orthogonal concern (`shared` or `stale`) on this entry is
    /// still inside `INCIDENT_WINDOW`.
    fn entry_alive(&self, enqueued_at: Instant, now: Instant) -> bool {
        self.shared_concern_alive(enqueued_at, now)
            || self.stale_concern_alive(now)
            || (!self.includes_shared_cloud_concern
                && self.stale_suspected_at.is_none()
                && now.saturating_duration_since(enqueued_at) <= INCIDENT_WINDOW)
    }

    /// Strip an expired `stale_suspected_at` when an orthogonal shared-cloud concern is still
    /// alive, returning `true` if the target remains valid to dequeue/run (NEVER reviving expired
    /// stale timestamps).
    fn strip_expired_stale_if_shared_alive(&mut self, enqueued_at: Instant, now: Instant) -> bool {
        if self.stale_suspected_at.is_some() && !self.stale_concern_alive(now) {
            if self.shared_concern_alive(enqueued_at, now) {
                self.stale_suspected_at = None;
                self.stale_revision = 0;
                return true;
            }
            return false;
        }
        self.entry_alive(enqueued_at, now)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FinishCloudReviewResult {
    /// Review finished and released the `reviewing` slot:
    /// - `stale_cleared`: `true` ONLY when runtime actually wrote a valid in-window
    ///   `cleared_stale_reviews` record for a target that had `stale_suspected_at.is_some()`.
    /// - `replay_parked`: `true` when the owner target's parked confirmed silent-drop hit may be
    ///   replayed for ordinary re-evaluation (`stale_cleared` for stale targets, OR a verified
    ///   healthy pure-shared target whose shared concern is still in window — without writing
    ///   `cleared_stale_reviews` and never letting an expired stale target ride on a shared clock).
    /// - `shared_requeued`: `true` when an unverified or newly coalesced in-window shared-cloud
    ///   concern survived (with any expired/settled stale stripped) and was re-queued at front.
    Settled {
        stale_cleared: bool,
        replay_parked: bool,
        shared_requeued: bool,
    },
    /// The active `reviewing` entry was upgraded in-place with a newer `stale_revision` while
    /// an earlier (weaker/non-stale) review was in flight; clearance was NOT granted and the
    /// upgraded target was re-queued at the front for immediate re-verification.
    UpgradedRequeued,
    /// Caller specified an `expected_request_seq` that did not match the currently reviewing slot
    /// (empty or replaced by a newer request); the live slot was NOT touched and callers must NOT
    /// clear newer parked state.
    NoMatch,
}

const MAX_QUEUED_CLOUD_REQUESTS: usize = 8;

#[derive(Debug, Default)]
struct Incidents {
    observed: HashMap<String, (String, Instant)>,
    single_exit_suspects: HashMap<(u64, String, String), Instant>,
    cleared_stale_reviews: HashMap<(u64, String, String), Instant>,
    /// Short-lived (90s, non-sliding) per-`(selection_gen, cloud_id, node_id)` proof tickets
    /// issued strictly for settled `repeat_only_origin` reviews so the same exit does not loop
    /// `0 -> 1 -> Hold(0) -> 0 -> 1` forever. Never suppresses `observed` recording or sibling
    /// `shared`/`confirmed`/`stale` escalation.
    cleared_repeat_reviews: HashMap<(u64, String, String), (RepeatReviewProof, Instant)>,
    epoch: Option<(u64, u64)>,
    next_request_seq: u64,
    next_stale_rev: u64,
    next_shared_rev: u64,
    request: Option<(TopologyVersion, Instant, CrossCloudTarget)>,
    queued_requests: VecDeque<(TopologyVersion, Instant, CrossCloudTarget)>,
    reviewing: Option<(TopologyVersion, Instant, CrossCloudTarget)>,
    last_forced: Option<Instant>,
}

impl Incidents {
    fn alloc_request_seq(&mut self) -> u64 {
        self.next_request_seq = self.next_request_seq.saturating_add(1).max(1);
        self.next_request_seq
    }

    fn alloc_stale_rev(&mut self) -> u64 {
        self.next_stale_rev = self.next_stale_rev.saturating_add(1).max(1);
        self.next_stale_rev
    }

    fn alloc_shared_rev(&mut self) -> u64 {
        self.next_shared_rev = self.next_shared_rev.saturating_add(1).max(1);
        self.next_shared_rev
    }

    fn pending(&self, version: TopologyVersion, cloud: &str, now: Instant) -> bool {
        let current = |expected, at, target: &CrossCloudTarget| {
            expected == version && target.cloud_id == cloud && target.entry_alive(at, now)
        };
        self.request
            .as_ref()
            .is_some_and(|(expected, at, request)| current(*expected, *at, request))
            || self
                .reviewing
                .as_ref()
                .is_some_and(|(expected, at, target)| current(*expected, *at, target))
            || self
                .queued_requests
                .iter()
                .any(|(expected, at, request)| current(*expected, *at, request))
    }

    fn pending_shared_cloud_concern(
        &self,
        version: TopologyVersion,
        cloud: &str,
        now: Instant,
    ) -> bool {
        let current = |expected, at, target: &CrossCloudTarget| {
            expected == version
                && target.cloud_id == cloud
                && target.shared_concern_alive(at, now)
        };
        self.request
            .as_ref()
            .is_some_and(|(expected, at, target)| current(*expected, *at, target))
            || self
                .reviewing
                .as_ref()
                .is_some_and(|(expected, at, target)| current(*expected, *at, target))
            || self
                .queued_requests
                .iter()
                .any(|(expected, at, target)| current(*expected, *at, target))
    }

    fn pending_for_target(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        now: Instant,
    ) -> bool {
        let current = |expected, at, target: &CrossCloudTarget| {
            expected == version
                && target.cloud_id == cloud
                && target.node_id == node
                && target.entry_alive(at, now)
        };
        self.request
            .as_ref()
            .is_some_and(|(expected, at, request)| current(*expected, *at, request))
            || self
                .reviewing
                .as_ref()
                .is_some_and(|(expected, at, target)| current(*expected, *at, target))
            || self
                .queued_requests
                .iter()
                .any(|(expected, at, request)| current(*expected, *at, request))
    }

    fn stale_review_cleared(
        &mut self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        now: Instant,
    ) -> bool {
        let epoch = (version.core_session_id, version.topology_gen);
        if self.epoch != Some(epoch) {
            return false;
        }
        self.cleared_stale_reviews.retain(|(sel_gen, _, _), at| {
            *sel_gen == version.route_selection_gen
                && now.saturating_duration_since(*at) <= INCIDENT_WINDOW
        });
        self.cleared_stale_reviews.contains_key(&(
            version.route_selection_gen,
            cloud.to_owned(),
            node.to_owned(),
        ))
    }

    fn active_repeat_review_proof(
        &mut self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        now: Instant,
    ) -> RepeatReviewProof {
        let epoch = (version.core_session_id, version.topology_gen);
        if self.epoch != Some(epoch) {
            return RepeatReviewProof::None;
        }
        self.cleared_repeat_reviews.retain(|(sel_gen, _, _), (_, at)| {
            *sel_gen == version.route_selection_gen
                && now.saturating_duration_since(*at) <= INCIDENT_WINDOW
        });
        self.cleared_repeat_reviews
            .get(&(
                version.route_selection_gen,
                cloud.to_owned(),
                node.to_owned(),
            ))
            .map(|(proof, _)| *proof)
            .unwrap_or(RepeatReviewProof::None)
    }

    fn revoke_repeat_reviews_for_cloud(&mut self, cloud: &str) {
        self.cleared_repeat_reviews
            .retain(|(_, c, _), _| c != cloud);
    }

    #[cfg(test)]
    fn observe(
        &mut self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        confirmed: bool,
        now: Instant,
    ) -> bool {
        self.observe_detailed(version, cloud, node, confirmed, false, None, now)
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn observe_detailed(
        &mut self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        confirmed: bool,
        allow_repeated_single_exit: bool,
        stale_suspected_at: Option<Instant>,
        now: Instant,
    ) -> bool {
        self.observe_detailed_with_evidence(
            version,
            cloud,
            node,
            confirmed,
            confirmed,
            allow_repeated_single_exit,
            stale_suspected_at,
            None,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_detailed_with_evidence(
        &mut self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        enqueue_immediately: bool,
        proven_domestic_cloud: bool,
        allow_repeated_single_exit: bool,
        stale_suspected_at: Option<Instant>,
        attribution_id: Option<&str>,
        now: Instant,
    ) -> bool {
        if cloud.is_empty() || node.is_empty() {
            return false;
        }
        let epoch = (version.core_session_id, version.topology_gen);
        if self.epoch != Some(epoch) {
            *self = Self {
                epoch: Some(epoch),
                ..Self::default()
            };
        }
        self.observed
            .retain(|_, (_, at)| now.saturating_duration_since(*at) <= INCIDENT_WINDOW);
        self.single_exit_suspects.retain(|(sel_gen, _, _), at| {
            *sel_gen == version.route_selection_gen
                && now.saturating_duration_since(*at) <= INCIDENT_WINDOW
        });
        self.cleared_repeat_reviews.retain(|(sel_gen, _, _), (_, at)| {
            *sel_gen == version.route_selection_gen
                && now.saturating_duration_since(*at) <= INCIDENT_WINDOW
        });
        let shared = self
            .observed
            .get(cloud)
            .is_some_and(|(previous, _)| previous != node);
        self.observed
            .insert(cloud.to_owned(), (node.to_owned(), now));
        if shared || enqueue_immediately || proven_domestic_cloud || stale_suspected_at.is_some() {
            self.revoke_repeat_reviews_for_cloud(cloud);
        }
        let repeat_suppressed_by_proof = allow_repeated_single_exit
            && !shared
            && !enqueue_immediately
            && !proven_domestic_cloud
            && stale_suspected_at.is_none()
            && self
                .cleared_repeat_reviews
                .contains_key(&(version.route_selection_gen, cloud.to_owned(), node.to_owned()));
        let repeated_single_exit = if repeat_suppressed_by_proof {
            self.single_exit_suspects.remove(&(
                version.route_selection_gen,
                cloud.to_owned(),
                node.to_owned(),
            ));
            false
        } else if allow_repeated_single_exit {
            let key = (
                version.route_selection_gen,
                cloud.to_owned(),
                node.to_owned(),
            );
            match self.single_exit_suspects.get(&key).copied() {
                Some(first_at)
                    if now.saturating_duration_since(first_at) >= SINGLE_EXIT_REPEAT_MIN_GAP =>
                {
                    // Remove the consumed first-hit anchor so a subsequent single hit after
                    // review completes must again build two separated observations.
                    self.single_exit_suspects.remove(&key);
                    true
                }
                Some(_) => false,
                None => {
                    self.single_exit_suspects.insert(key, now);
                    false
                }
            }
        } else {
            false
        };
        self.queued_requests.retain(|(expected, at, target)| {
            *expected == version && target.entry_alive(*at, now)
        });
        let immediate_enqueue = enqueue_immediately || proven_domestic_cloud;
        if !(shared || immediate_enqueue || repeated_single_exit) {
            return false;
        }
        let is_confirmed_domestic_cloud = proven_domestic_cloud && stale_suspected_at.is_none();
        let is_pure_repeat_origin =
            repeated_single_exit && !shared && !immediate_enqueue && stale_suspected_at.is_none();
        // Only shared multi-exit faults or explicit strong/proven cloud signals establish a
        // shared-cloud blocking scope across sibling exits; pure single-exit repeat suspects and
        // per-exit stale-tunnel checks hold ONLY their own target exit (F5).
        let has_shared_cloud_concern = stale_suspected_at.is_none() && !is_pure_repeat_origin;
        // Exact `(version, cloud, node)` deduplication with in-place orthogonal upgrade of BOTH
        // `stale_suspected_at`/`stale_revision` AND `includes_shared_cloud_concern`/`shared_revision`
        // (keeping each concern's own timestamp independent so neither artificially extends the other's TTL).
        // Any coalescing monotonically revokes `repeat_only_origin` so merged reviews can never
        // mint a pure repeat-review suppression ticket.
        if let Some((expected, at, req)) = self.request.as_mut()
            && *expected == version
            && req.entry_alive(*at, now)
            && req.cloud_id == cloud
            && req.node_id == node
        {
            req.repeat_only_origin = false;
            push_unique_attribution_id(&mut req.attribution_ids, attribution_id);
            if has_shared_cloud_concern {
                let next_shared = self.next_shared_rev.saturating_add(1).max(1);
                self.next_shared_rev = next_shared;
                req.includes_shared_cloud_concern = true;
                req.shared_revision = next_shared;
                req.confirmed_domestic_cloud |= is_confirmed_domestic_cloud;
                *at = (*at).max(now);
            }
            if let Some(ts) = stale_suspected_at
                && req.stale_suspected_at.is_none_or(|old| ts > old)
            {
                let next_rev = self.next_stale_rev.saturating_add(1).max(1);
                self.next_stale_rev = next_rev;
                req.stale_suspected_at = Some(ts);
                req.stale_revision = next_rev;
            }
            return false;
        }
        if let Some((expected, at, rev_target)) = self.reviewing.as_mut()
            && *expected == version
            && rev_target.entry_alive(*at, now)
            && rev_target.cloud_id == cloud
            && rev_target.node_id == node
        {
            rev_target.repeat_only_origin = false;
            push_unique_attribution_id(&mut rev_target.attribution_ids, attribution_id);
            if has_shared_cloud_concern {
                let next_shared = self.next_shared_rev.saturating_add(1).max(1);
                self.next_shared_rev = next_shared;
                rev_target.includes_shared_cloud_concern = true;
                rev_target.shared_revision = next_shared;
                rev_target.confirmed_domestic_cloud |= is_confirmed_domestic_cloud;
                *at = (*at).max(now);
            }
            if let Some(ts) = stale_suspected_at
                && rev_target.stale_suspected_at.is_none_or(|old| ts > old)
            {
                let next_rev = self.next_stale_rev.saturating_add(1).max(1);
                self.next_stale_rev = next_rev;
                rev_target.stale_suspected_at = Some(ts);
                rev_target.stale_revision = next_rev;
            }
            return false;
        }
        if let Some((_, at, req)) = self
            .queued_requests
            .iter_mut()
            .find(|(_, _, req)| req.cloud_id == cloud && req.node_id == node)
        {
            req.repeat_only_origin = false;
            push_unique_attribution_id(&mut req.attribution_ids, attribution_id);
            if has_shared_cloud_concern {
                let next_shared = self.next_shared_rev.saturating_add(1).max(1);
                self.next_shared_rev = next_shared;
                req.includes_shared_cloud_concern = true;
                req.shared_revision = next_shared;
                req.confirmed_domestic_cloud |= is_confirmed_domestic_cloud;
                *at = (*at).max(now);
            }
            if let Some(ts) = stale_suspected_at
                && req.stale_suspected_at.is_none_or(|old| ts > old)
            {
                let next_rev = self.next_stale_rev.saturating_add(1).max(1);
                self.next_stale_rev = next_rev;
                req.stale_suspected_at = Some(ts);
                req.stale_revision = next_rev;
            }
            return false;
        }
        let request_seq = self.alloc_request_seq();
        let stale_revision = if stale_suspected_at.is_some() {
            self.alloc_stale_rev()
        } else {
            0
        };
        let shared_revision = if has_shared_cloud_concern {
            self.alloc_shared_rev()
        } else {
            0
        };
        let mut attribution_ids = Vec::new();
        push_unique_attribution_id(&mut attribution_ids, attribution_id);
        let target = CrossCloudTarget {
            cloud_id: cloud.to_owned(),
            node_id: node.to_owned(),
            request_seq,
            stale_suspected_at,
            stale_revision,
            includes_shared_cloud_concern: has_shared_cloud_concern,
            shared_revision,
            confirmed_domestic_cloud: is_confirmed_domestic_cloud,
            repeat_only_origin: is_pure_repeat_origin,
            attribution_ids,
        };
        let primary_request_occupied = self
            .request
            .as_ref()
            .is_some_and(|(pending, at, req)| *pending == version && req.entry_alive(*at, now));
        let same_cloud_pending = self.pending(version, cloud, now);
        // Non-stale shared-cloud observations coalesce onto the single active review for `cloud`
        // (sparing repeated identical probes when 4 exits fail on one broken cloud), while
        // orthogonally stamping `includes_shared_cloud_concern = true`, bumping `shared_revision`,
        // preserving stronger `confirmed_domestic_cloud` evidence, revoking `repeat_only_origin`,
        // attaching originating `attribution_id`, and updating the shared concern clock `*at`
        // without touching `stale_suspected_at`.
        if same_cloud_pending && has_shared_cloud_concern {
            let next_shared = self.alloc_shared_rev();
            if let Some((v, at, req)) = self.request.as_mut()
                && *v == version
                && req.cloud_id == cloud
                && req.entry_alive(*at, now)
            {
                req.includes_shared_cloud_concern = true;
                req.shared_revision = next_shared;
                req.confirmed_domestic_cloud |= is_confirmed_domestic_cloud;
                req.repeat_only_origin = false;
                push_unique_attribution_id(&mut req.attribution_ids, attribution_id);
                *at = (*at).max(now);
            }
            if let Some((v, at, rev)) = self.reviewing.as_mut()
                && *v == version
                && rev.cloud_id == cloud
                && rev.entry_alive(*at, now)
            {
                rev.includes_shared_cloud_concern = true;
                rev.shared_revision = next_shared;
                rev.confirmed_domestic_cloud |= is_confirmed_domestic_cloud;
                rev.repeat_only_origin = false;
                push_unique_attribution_id(&mut rev.attribution_ids, attribution_id);
                *at = (*at).max(now);
            }
            for (v, at, req) in &mut self.queued_requests {
                if *v == version && req.cloud_id == cloud && req.entry_alive(*at, now) {
                    req.includes_shared_cloud_concern = true;
                    req.shared_revision = next_shared;
                    req.confirmed_domestic_cloud |= is_confirmed_domestic_cloud;
                    req.repeat_only_origin = false;
                    push_unique_attribution_id(&mut req.attribution_ids, attribution_id);
                    *at = (*at).max(now);
                }
            }
            return false;
        }
        if !primary_request_occupied && !same_cloud_pending && self.queued_requests.is_empty() {
            self.request = Some((version, now, target));
        } else if self.queued_requests.len() < MAX_QUEUED_CLOUD_REQUESTS {
            self.queued_requests.push_back((version, now, target));
        } else {
            return false;
        }
        self.last_forced
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(3))
    }

    fn consume_queued(
        &mut self,
        version: TopologyVersion,
        now: Instant,
    ) -> Option<CrossCloudTarget> {
        while let Some((expected, at, mut target)) = self.queued_requests.pop_front() {
            if expected != version || !target.strip_expired_stale_if_shared_alive(at, now) {
                continue;
            }
            self.last_forced = Some(now);
            self.reviewing = Some((version, at, target.clone()));
            return Some(target);
        }
        None
    }

    fn consume(&mut self, version: TopologyVersion, now: Instant) -> Option<CrossCloudTarget> {
        let (expected, at, mut target) = self.request.take()?;
        if expected != version || !target.strip_expired_stale_if_shared_alive(at, now) {
            return None;
        }
        self.last_forced = Some(now);
        self.reviewing = Some((version, at, target.clone()));
        Some(target)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingSelectorInhibit {
    pub attempt_id: u64,
    pub expected_target: String,
    pub departed_relay_name: String,
    pub entry_key: String,
    pub relay_dial_keys: Vec<String>,
    pub recorded_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PendingSelectorOrigin {
    #[default]
    GuardSwitch,
    GuardRestore,
    CtrlReload,
    /// Control-plane settlement for an unowned external landing (e.g. `EmergencyPinReadback::LandedOther`):
    /// reconciles ONLY caller-owned soft graces and hard-drain entries; NEVER claims automatic
    /// `degraded_to_direct_by_guard` or `pinned_backup_by_guard`, NEVER mints a new ownership seq,
    /// and NEVER performs global grace clearing.
    CtrlUnownedSettlement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnedPendingGrace {
    pub departed_relay_name: String,
    pub grace_id: u64,
    pub is_soft_degraded_failover: bool,
    /// Optional 7-column endpoint fingerprint at reservation time so overlapping soft/hard
    /// classifications reconcile by endpoint identity rather than bare display name.
    pub dial_fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingHardDrainEntry {
    pub relay_name: String,
    /// True ONLY when this relay was positively confirmed carrying active global traffic BEFORE
    /// this switch/reload attempt (so it is eligible to count as a departed global egress in
    /// storm attribution). Inactive configured hard candidates stay `false`.
    pub was_active_before: bool,
    pub observed_at: Instant,
    pub dial_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum RestorePriorDirectKind {
    #[default]
    None,
    GuardOuterDirect,
    ManualOuterDirect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingSelectorQuarantine {
    pub attempt_id: u64,
    pub expected_target: String,
    pub relay_name: String,
    pub dial_key: Option<String>,
    pub throughput_version: Option<u64>,
    pub recorded_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PendingSelectorPlan {
    pub attempt_id: u64,
    pub origin: PendingSelectorOrigin,
    /// Monotonic guard ownership sequence captured when this selector write was initiated so
    /// `reconcile_selector` NEVER lets a stale pre-manual plan claim automatic DIRECT/pin
    /// ownership or reconstruct revoked graces after a newer explicit user/CLI selection.
    pub origin_ownership_seq: u64,
    /// Per-attempt return inhibitions strictly bound to their original `(attempt_id,
    /// expected_target, departed_relay_name)` — NEVER rebound onto a newer overlapping target!
    pub inhibitions: Vec<PendingSelectorInhibit>,
    /// Deferred 10m/15m runtime fault quarantines bound to `(attempt_id, expected_target,
    /// relay_name)` so even if a failover PUT succeeds on Mihomo while readback times out and
    /// settles later inside `reconcile_selector`, the departed bad cloud still enters quarantine
    /// idempotently without losing protection or double-escalating 10m -> 15m.
    pub pending_quarantines: Vec<PendingSelectorQuarantine>,
    pub owned_graces: Vec<OwnedPendingGrace>,
    /// Deferred hard-drain entries carrying explicit pre-switch active carrier provenance,
    /// freshness timestamp, and dial fingerprint; re-authorized against live DB/runtime/affinity
    /// during reconciliation and settled via the independent bounded drain debt slot on retry.
    pub hard_drain_entries: Vec<PendingHardDrainEntry>,
    /// Pre-switch DIRECT provenance so immediate and delayed `GuardRestore` settlement share the
    /// exact same four-state inner carrier commit and degraded-DIRECT teardown semantics.
    pub restore_prior_direct: RestorePriorDirectKind,
    /// True when ANY origin (`GuardSwitch`, `GuardRestore`, or `CtrlReload`) is departing from a
    /// degraded DIRECT carrier and therefore owes narrow degraded-DIRECT tunnel cleanup once a
    /// live non-DIRECT carrier is confirmed.
    pub owed_direct_teardown: bool,
    /// Bounded retry count for deferred unreadable outer/inner selector readbacks.
    pub drain_retry_count: u8,
    /// Monotonic creation instant populated on enqueue so pending selector verification is strictly
    /// bounded in wall-clock time (`<= 180s`) and can NEVER monopolize guard progress indefinitely.
    pub created_at: Option<Instant>,
}

#[derive(Debug)]
pub(crate) struct ChainRuntime {
    incidents: Mutex<Incidents>,
    unconfirmed_selection: Mutex<Option<(u64, String, PendingSelectorPlan)>>,
    /// Independent bounded deferred hard-drain retry debt `(core_session_id, entries, retry_count)`
    /// decoupled from `unconfirmed_selection` so transient controller/DB errors during deferred
    /// hard drain NEVER block normal watchdog health checks or DIRECT recovery!
    deferred_hard_drain_debt: Mutex<Option<(u64, Vec<PendingHardDrainEntry>, u8)>>,
    /// Session-scoped owed degraded-DIRECT teardown debt `Some((core_session_id, ownership_seq))`
    /// shared across BOTH control-plane (`ctrl.rs`) and runtime watchdog (`preaccel_guard.rs`) so
    /// immediate control-plane reloads that remain on DIRECT or fail teardown NEVER lose the
    /// DIRECT debt AND a delayed earlier same-session `clear_pin` can NEVER wipe debt written
    /// after that `clear_pin`!
    owed_degraded_direct_teardown: Mutex<Option<(u64, u64)>>,
    /// Monotonic high-water floor of the active `core_session_id` published under `routing.write()`
    /// so late async callbacks from a superseded core session can NEVER overwrite or clear a newer
    /// session's pending selector plan, deferred hard-drain debt, owed DIRECT teardown, or
    /// emergency backup-pin handoff.
    active_core_session_floor: AtomicU64,
    /// Monotonic manual-selection watermark synchronized lock-free from
    /// `AppState::request_preaccel_guard_clear_pin()` so same-session `mark_selector_write_with_plan`
    /// NEVER merges pre-manual stale plans/graces/debts into post-manual plans!
    manual_clear_seq: AtomicU64,
    next_selector_attempt_id: AtomicU64,
    next_emergency_handoff_id: AtomicU64,
    /// Emergency backup-pin handoff written when control-plane L2 failover falls back to a runtime
    /// controller PUT while `config.json` is rolled back: `(core_session_id, handoff_id,
    /// origin_ownership_seq, backup_proxy, departed_proxy)`.
    emergency_pinned_backup: Mutex<Option<(u64, u64, u64, String, String)>>,
    resets: Mutex<HashMap<String, Instant>>,
    pairs: Mutex<HashMap<(String, String), Instant>>,
    relay: RwLock<Option<PreAccelLiveHealthSnapshot>>,
    /// Shared process-wide monotonic domestic relay health publication epoch advanced INSIDE
    /// `self.relay.write()` so every live runtime health/blackhole/selection transition is
    /// atomically linearizable with local selection commits and controller dispatches.
    health_publish_epoch: Arc<AtomicU64>,
    records: Mutex<Option<VecDeque<ChainAttributionRecord>>>,
    records_by_group: Mutex<Option<HashMap<String, ChainAttributionRecord>>>,
}

impl Default for ChainRuntime {
    fn default() -> Self {
        Self::with_health_epoch(Arc::new(AtomicU64::new(1)))
    }
}

impl ChainRuntime {
    pub(crate) fn with_health_epoch(health_publish_epoch: Arc<AtomicU64>) -> Self {
        Self {
            incidents: Mutex::new(Incidents::default()),
            unconfirmed_selection: Mutex::new(None),
            deferred_hard_drain_debt: Mutex::new(None),
            owed_degraded_direct_teardown: Mutex::new(None),
            active_core_session_floor: AtomicU64::new(0),
            manual_clear_seq: AtomicU64::new(0),
            next_selector_attempt_id: AtomicU64::new(0),
            next_emergency_handoff_id: AtomicU64::new(0),
            emergency_pinned_backup: Mutex::new(None),
            resets: Mutex::new(HashMap::new()),
            pairs: Mutex::new(HashMap::new()),
            relay: RwLock::new(None),
            health_publish_epoch,
            records: Mutex::new(None),
            records_by_group: Mutex::new(None),
        }
    }

    #[inline]
    fn bump_health_epoch_locked(&self) {
        self.health_publish_epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Monotonically advance the authoritative `core_session_id` floor when routing publishes a
    /// new core session, blocking late callbacks from older sessions from mutating newer slots.
    pub(crate) fn advance_core_session_floor(&self, core_session_id: u64) {
        if core_session_id > 0 {
            self.active_core_session_floor
                .fetch_max(core_session_id, Ordering::SeqCst);
        }
    }

    /// Lock-free monotonic synchronization of the explicit user/CLI pin-clear watermark so
    /// same-session plan merges strictly stop at manual-selection boundaries.
    pub(crate) fn advance_manual_clear_seq(&self, seq: u64) {
        if seq > 0 {
            self.manual_clear_seq.fetch_max(seq, Ordering::SeqCst);
        }
    }

    #[inline]
    fn is_session_stale_or_transitional(&self, session: u64) -> bool {
        session == 0 || session < self.active_core_session_floor.load(Ordering::SeqCst)
    }
}

fn read_records(path: &Path) -> VecDeque<ChainAttributionRecord> {
    let mut records: VecDeque<ChainAttributionRecord> = std::fs::metadata(path)
        .ok()
        .filter(|metadata| metadata.len() <= 512 * 1024)
        .and_then(|_| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    records.truncate(MAX_RECORDS);
    records
}

fn extract_record_group_id(record: &ChainAttributionRecord) -> Option<String> {
    if let Some(gid) = record
        .summary
        .get("origin_group_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(gid.to_owned());
    }
    if record
        .summary
        .get("origin_route_unconfirmed")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }
    record
        .summary
        .get("business_group_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn read_records_by_group(
    dir: &Path,
    history: &VecDeque<ChainAttributionRecord>,
) -> HashMap<String, ChainAttributionRecord> {
    let path = dir.join("chain-attributions-by-group.json");
    let mut map: HashMap<String, ChainAttributionRecord> = std::fs::metadata(&path)
        .ok()
        .filter(|metadata| metadata.len() <= 512 * 1024)
        .and_then(|_| std::fs::read(&path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    map.retain(|k, _| !k.trim().is_empty());
    // Backfill from newest-first global history for backward compatibility after upgrades before
    // `chain-attributions-by-group.json` existed.
    for record in history {
        if let Some(gid) = extract_record_group_id(record) {
            map.entry(gid).or_insert_with(|| record.clone());
        }
    }
    prune_records_by_group(&mut map);
    map
}

fn prune_records_by_group(map: &mut HashMap<String, ChainAttributionRecord>) {
    while map.len() > MAX_RECORDS_BY_GROUP {
        let Some(oldest_key) = map
            .iter()
            .min_by(|(_, a), (_, b)| a.sampled_at.cmp(&b.sampled_at))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest_key);
    }
}

fn action_is_updatable_pending(action: &str) -> bool {
    matches!(
        action,
        "check_cloud" | "verify_backup" | "verified_exit_fault" | "observe_only"
    )
}

impl ChainRuntime {
    pub(crate) fn mark_group_reset(&self, group_name: &str) {
        let now = Instant::now();
        if let Ok(mut resets) = self.resets.lock() {
            resets.retain(|_, at| now.saturating_duration_since(*at) < INCIDENT_WINDOW);
            resets.insert(group_name.to_owned(), now);
        }
    }

    pub(super) fn was_reset(&self, group_name: &str, triggered_at: Instant) -> bool {
        self.resets
            .lock()
            .is_ok_and(|resets| resets.get(group_name).is_some_and(|at| *at >= triggered_at))
    }

    pub(super) fn cool_pair(&self, front_id: &str, landing_id: &str) {
        let now = Instant::now();
        if let Ok(mut pairs) = self.pairs.lock() {
            pairs.retain(|_, until| now < *until);
            pairs.insert(
                (front_id.to_owned(), landing_id.to_owned()),
                now + PATH_COOLDOWN,
            );
        }
    }

    pub(crate) fn pair_cooling(&self, front_id: &str, landing_id: &str) -> bool {
        self.pairs.lock().is_ok_and(|pairs| {
            pairs
                .get(&(front_id.to_owned(), landing_id.to_owned()))
                .is_some_and(|until| Instant::now() < *until)
        })
    }

    #[cfg(test)]
    pub(super) fn observe_failure(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        confirmed: bool,
    ) -> bool {
        self.incidents.lock().is_ok_and(|mut incidents| {
            incidents.observe(version, cloud, node, confirmed, Instant::now())
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn observe_cloud_incident(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        confirmed: bool,
        allow_repeated_single_exit: bool,
        stale_suspected_at: Option<Instant>,
    ) -> bool {
        self.observe_cloud_incident_with_evidence(
            version,
            cloud,
            node,
            confirmed,
            confirmed,
            allow_repeated_single_exit,
            stale_suspected_at,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn observe_cloud_incident_with_evidence(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        enqueue_immediately: bool,
        proven_domestic_cloud: bool,
        allow_repeated_single_exit: bool,
        stale_suspected_at: Option<Instant>,
        attribution_id: Option<&str>,
    ) -> bool {
        self.incidents.lock().is_ok_and(|mut incidents| {
            incidents.observe_detailed_with_evidence(
                version,
                cloud,
                node,
                enqueue_immediately,
                proven_domestic_cloud,
                allow_repeated_single_exit,
                stale_suspected_at,
                attribution_id,
                Instant::now(),
            )
        })
    }

    pub(super) fn take_cross_cloud_request(
        &self,
        version: TopologyVersion,
    ) -> Option<CrossCloudTarget> {
        let now = Instant::now();
        let mut incidents = self.incidents.lock().ok()?;
        // Never overwrite an active unexpired in-flight review on the same version (keeps sibling
        // clouds and sibling exits on the same cloud queued until the current target finishes).
        if incidents
            .reviewing
            .as_ref()
            .is_some_and(|(v, at, rev)| *v == version && rev.entry_alive(*at, now))
        {
            return None;
        }
        incidents
            .consume(version, now)
            .or_else(|| incidents.consume_queued(version, now))
    }

    /// Refresh a deferred retry target from the live `reviewing` slot so any in-place
    /// `stale_suspected_at` / `stale_revision` upgrade that arrived during retry backoff is
    /// included in the next forced check. Returns `None` if the reviewing slot has expired (or its
    /// explicit `stale_suspected_at` has aged past `INCIDENT_WINDOW`) or no longer matches
    /// `(version, cloud_id, node_id)` — NEVER falling back to an older weaker copy!
    pub(super) fn refresh_reviewing_target(
        &self,
        version: TopologyVersion,
        expected: &CrossCloudTarget,
    ) -> Option<CrossCloudTarget> {
        let now = Instant::now();
        let incidents = self.incidents.lock().ok()?;
        let (v, at, rev) = incidents.reviewing.as_ref()?;
        let stale_expired = rev.stale_suspected_at.is_some() && !rev.stale_concern_alive(now);
        if *v == version
            && !stale_expired
            && rev.entry_alive(*at, now)
            && rev.cloud_id == expected.cloud_id
            && rev.node_id == expected.node_id
            && (expected.request_seq == 0 || rev.request_seq == expected.request_seq)
        {
            Some(rev.clone())
        } else {
            None
        }
    }

    pub(super) fn has_queued_cross_cloud_request(&self, version: TopologyVersion) -> bool {
        let now = Instant::now();
        self.incidents.lock().is_ok_and(|incidents| {
            incidents
                .request
                .as_ref()
                .is_some_and(|(v, at, req)| *v == version && req.entry_alive(*at, now))
                || incidents
                    .queued_requests
                    .iter()
                    .any(|(v, at, req)| *v == version && req.entry_alive(*at, now))
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn cloud_review_pending(&self, version: TopologyVersion, cloud: &str) -> bool {
        self.incidents
            .lock()
            .is_ok_and(|incidents| incidents.pending(version, cloud, Instant::now()))
    }

    /// Returns `true` when an in-flight/queued cross-cloud review should block failover for
    /// `(version, cloud, node)`:
    /// - Always blocks if `(version, cloud, node)` itself owns an active or queued review;
    /// - For OTHER sibling exits on `cloud`, ONLY blocks when `cloud` has an active in-window
    ///   shared-cloud concern (`includes_shared_cloud_concern == true`: multi-exit fault, strong
    ///   cloud suspicion, or proven domestic cloud fault). Single-exit weak repeat suspects
    ///   (`repeat_only_origin`) and per-exit stale-mux reviews hold ONLY their own target exit and
    ///   never stall unrelated sibling groups sharing the same cloud (F5).
    pub(super) fn cloud_review_blocking_target(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        _stale_already_cleared: bool,
    ) -> bool {
        let now = Instant::now();
        self.incidents.lock().is_ok_and(|incidents| {
            if incidents.pending_for_target(version, cloud, node, now) {
                return true;
            }
            incidents.pending_shared_cloud_concern(version, cloud, now)
        })
    }

    pub(super) fn cloud_review_pending_for_target(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
    ) -> bool {
        self.incidents
            .lock()
            .is_ok_and(|incidents| incidents.pending_for_target(version, cloud, node, Instant::now()))
    }

    pub(super) fn stale_review_already_cleared(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
    ) -> bool {
        self.incidents.lock().is_ok_and(|mut incidents| {
            incidents.stale_review_cleared(version, cloud, node, Instant::now())
        })
    }

    pub(super) fn active_repeat_review_proof(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
    ) -> RepeatReviewProof {
        self.incidents
            .lock()
            .map(|mut incidents| {
                incidents.active_repeat_review_proof(version, cloud, node, Instant::now())
            })
            .unwrap_or(RepeatReviewProof::None)
    }

    pub(super) fn revoke_repeat_reviews_for_cloud(&self, cloud: &str) {
        if let Ok(mut incidents) = self.incidents.lock() {
            incidents.revoke_repeat_reviews_for_cloud(cloud);
        }
    }

    pub(super) fn revoke_all_repeat_reviews(&self) {
        if let Ok(mut incidents) = self.incidents.lock() {
            incidents.cleared_repeat_reviews.clear();
        }
    }

    pub(super) fn finish_cloud_review(&self, version: TopologyVersion) {
        self.finish_cloud_review_with_stale_clearance(version, false);
    }

    pub(super) fn finish_cloud_review_with_stale_clearance(
        &self,
        version: TopologyVersion,
        mark_healthy_cleared: bool,
    ) {
        let _ = self.finish_cloud_review_inner(
            version,
            None,
            None,
            None,
            None,
            mark_healthy_cleared,
            false,
            RepeatReviewProof::None,
        );
    }

    /// Finish an in-flight cross-cloud review strictly bound to `(version, cloud_id, node_id)` and
    /// `(verified_stale_revision, verified_shared_revision)`.
    /// - If `target.stale_revision > verified_stale_revision` while stale is in window, clearance
    ///   is NEVER granted and the upgraded target is re-queued (`UpgradedRequeued`).
    /// - If an unverified or newly coalesced in-window shared-cloud concern survives (either
    ///   `target.shared_revision > verified_shared_revision` OR `preserve_unverified_shared` when
    ///   retiring an expired stale review), the expired/settled stale fields are stripped and the
    ///   pure-shared concern is re-queued at front preserving its original `at` timestamp
    ///   (`shared_requeued: true`), NEVER reviving expired stale and NEVER extending TTL!
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_cloud_review_for_target(
        &self,
        version: TopologyVersion,
        cloud_id: &str,
        node_id: &str,
        verified_stale_revision: u64,
        verified_shared_revision: u64,
        mark_healthy_cleared: bool,
        preserve_unverified_shared: bool,
    ) -> FinishCloudReviewResult {
        self.finish_cloud_review_inner(
            version,
            Some((cloud_id, node_id)),
            None,
            Some(verified_stale_revision),
            Some(verified_shared_revision),
            mark_healthy_cleared,
            preserve_unverified_shared,
            RepeatReviewProof::None,
        )
        .0
    }

    /// Extended request-seq-verified finish that also mints a short-lived `RepeatReviewProof`
    /// suppression ticket strictly when a pure `repeat_only_origin` request settles cleanly inside
    /// `incidents.lock()` (never taking or clearing a mismatched newer request slot).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_cloud_review_for_target_with_proof(
        &self,
        version: TopologyVersion,
        cloud_id: &str,
        node_id: &str,
        expected_request_seq: u64,
        verified_stale_revision: u64,
        verified_shared_revision: u64,
        mark_healthy_cleared: bool,
        preserve_unverified_shared: bool,
        repeat_proof: RepeatReviewProof,
    ) -> (FinishCloudReviewResult, RepeatReviewProof) {
        self.finish_cloud_review_inner(
            version,
            Some((cloud_id, node_id)),
            (expected_request_seq > 0).then_some(expected_request_seq),
            Some(verified_stale_revision),
            Some(verified_shared_revision),
            mark_healthy_cleared,
            preserve_unverified_shared,
            repeat_proof,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_cloud_review_inner(
        &self,
        version: TopologyVersion,
        expected_target: Option<(&str, &str)>,
        expected_request_seq: Option<u64>,
        verified_stale_revision: Option<u64>,
        verified_shared_revision: Option<u64>,
        mark_healthy_cleared: bool,
        preserve_unverified_shared: bool,
        repeat_proof: RepeatReviewProof,
    ) -> (FinishCloudReviewResult, RepeatReviewProof) {
        let now = Instant::now();
        if let Ok(mut incidents) = self.incidents.lock() {
            let matches_review = incidents.reviewing.as_ref().is_some_and(
                |(expected, _, target)| {
                    *expected == version
                        && expected_target
                            .is_none_or(|(c, n)| target.cloud_id == c && target.node_id == n)
                        && expected_request_seq
                            .is_none_or(|seq| target.request_seq == seq)
                },
            );
            if !matches_review {
                if expected_request_seq.is_some() {
                    return (FinishCloudReviewResult::NoMatch, RepeatReviewProof::None);
                }
                return (
                    FinishCloudReviewResult::Settled {
                        stale_cleared: false,
                        replay_parked: false,
                        shared_requeued: false,
                    },
                    RepeatReviewProof::None,
                );
            }
            if let Some((expected, at, target)) = incidents.reviewing.take() {
                let stale_in_window = target.stale_concern_alive(now);
                let shared_in_window = target.shared_concern_alive(at, now);
                // HARD INVARIANT 1: if an in-place stale upgrade bumped `target.stale_revision`
                // past what this review actually verified, NEVER fall through to certifying!
                if let Some(verified_rev) = verified_stale_revision
                    && target.stale_revision > verified_rev
                {
                    if stale_in_window {
                        incidents
                            .queued_requests
                            .push_front((expected, at, target));
                        return (
                            FinishCloudReviewResult::UpgradedRequeued,
                            RepeatReviewProof::None,
                        );
                    }
                }
                let stale_cleared =
                    mark_healthy_cleared && target.stale_suspected_at.is_some() && stale_in_window;
                if stale_cleared {
                    incidents
                        .cleared_stale_reviews
                        .retain(|(sel_gen, _, _), recorded| {
                            *sel_gen == expected.route_selection_gen
                                && now.saturating_duration_since(*recorded) <= INCIDENT_WINDOW
                        });
                    incidents.cleared_stale_reviews.insert(
                        (
                            expected.route_selection_gen,
                            target.cloud_id.clone(),
                            target.node_id.clone(),
                        ),
                        now,
                    );
                }
                // HARD INVARIANT 2: never silently swallow a still-alive unverified or newly
                // coalesced shared-cloud concern when retiring an expired/settled stale review!
                let newer_shared_arrived = verified_shared_revision
                    .is_some_and(|verified_srev| target.shared_revision > verified_srev);
                let should_requeue_shared =
                    shared_in_window && (newer_shared_arrived || preserve_unverified_shared);
                let target_cloud_id = target.cloud_id.clone();
                let target_node_id = target.node_id.clone();
                let target_repeat_only = target.repeat_only_origin;
                let target_confirmed_cloud = target.confirmed_domestic_cloud;
                let target_had_stale = target.stale_suspected_at.is_some();
                let shared_requeued = if should_requeue_shared {
                    let requeued_seq = incidents.alloc_request_seq();
                    let pure_shared = CrossCloudTarget {
                        cloud_id: target.cloud_id,
                        node_id: target.node_id,
                        request_seq: requeued_seq,
                        stale_suspected_at: None,
                        stale_revision: 0,
                        includes_shared_cloud_concern: true,
                        shared_revision: target.shared_revision,
                        confirmed_domestic_cloud: target.confirmed_domestic_cloud,
                        repeat_only_origin: false,
                        attribution_ids: target.attribution_ids,
                    };
                    incidents
                        .queued_requests
                        .push_front((expected, at, pure_shared));
                    true
                } else {
                    false
                };
                // Pure repeat-origin proof ticket: issued ONLY inside `incidents.lock()` on an
                // unmerged, non-stale, non-confirmed, in-window review that did not requeue.
                let issued_repeat_proof = if repeat_proof != RepeatReviewProof::None
                    && target_repeat_only
                    && !target_had_stale
                    && !target_confirmed_cloud
                    && !shared_requeued
                    && !preserve_unverified_shared
                    && !newer_shared_arrived
                    && now.saturating_duration_since(at) <= INCIDENT_WINDOW
                {
                    incidents
                        .cleared_repeat_reviews
                        .retain(|(sel_gen, _, _), (_, recorded)| {
                            *sel_gen == expected.route_selection_gen
                                && now.saturating_duration_since(*recorded) <= INCIDENT_WINDOW
                        });
                    incidents.cleared_repeat_reviews.insert(
                        (
                            expected.route_selection_gen,
                            target_cloud_id,
                            target_node_id,
                        ),
                        (repeat_proof, now),
                    );
                    repeat_proof
                } else {
                    RepeatReviewProof::None
                };
                // Pure-shared verified healthy review replays its owner's parked hit ONLY when
                // no newer shared concern re-queued this target (and NEVER writes `cleared_stale_reviews`).
                let pure_shared_cleared = mark_healthy_cleared
                    && !target_had_stale
                    && shared_in_window
                    && !shared_requeued;
                let replay_parked = (stale_cleared || pure_shared_cleared) && !shared_requeued;
                return (
                    FinishCloudReviewResult::Settled {
                        stale_cleared,
                        replay_parked,
                        shared_requeued,
                    },
                    issued_repeat_proof,
                );
            }
        }
        (
            FinishCloudReviewResult::Settled {
                stale_cleared: false,
                replay_parked: false,
                shared_requeued: false,
            },
            RepeatReviewProof::None,
        )
    }

    #[cfg(test)]
    pub(super) fn mark_selector_write(&self, session: u64, target: &str) {
        self.mark_selector_write_with_inhibit(session, target, None);
    }

    #[allow(dead_code)]
    pub(super) fn mark_selector_write_with_inhibit(
        &self,
        session: u64,
        target: &str,
        pending_inhibit: Option<PendingSelectorInhibit>,
    ) {
        let _ = self.mark_selector_write_with_plan(
            session,
            target,
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: 0,
                inhibitions: pending_inhibit.into_iter().collect(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
    }

    /// Record a pending selector write plan for `(session, target)`.
    /// Returns `(attempt_id, superseded_grace_ids)` where:
    /// - When `session` is transitional/stale, older than the slotted session, OR
    ///   `plan.origin_ownership_seq < manual_clear_seq`, the incoming plan is rejected WITHOUT
    ///   touching or mutating the slot and `(0, rejected_graces)` is returned (deduplicated
    ///   non-zero grace IDs from `plan.owned_graces`) so the caller revokes them immediately.
    /// - Otherwise returns `(attempt_id > 0, superseded_grace_ids)` where `superseded_grace_ids`
    ///   are older provisional grace IDs overridden by a newer hard-drain classification, older
    ///   session, or pre-manual plan (caller MUST revoke them immediately via
    ///   `remove_preaccel_smooth_return_grace`).
    pub(crate) fn mark_selector_write_with_plan(
        &self,
        session: u64,
        target: &str,
        mut plan: PendingSelectorPlan,
    ) -> (u64, Vec<u64>) {
        let collect_nonzero_graces = |graces: Vec<OwnedPendingGrace>| -> Vec<u64> {
            let mut ids: Vec<u64> = Vec::with_capacity(graces.len());
            for g in graces {
                if g.grace_id != 0 && !ids.contains(&g.grace_id) {
                    ids.push(g.grace_id);
                }
            }
            ids
        };
        // Reject transitional `session == 0`, stale superseded sessions, or stale pre-manual plans
        // (`origin_ownership_seq < manual_clear_seq`) before touching the slot; return all
        // deduplicated non-zero incoming provisional grace IDs so the caller revokes them cleanly.
        if self.is_session_stale_or_transitional(session)
            || plan.origin_ownership_seq < self.manual_clear_seq.load(Ordering::SeqCst)
        {
            return (0, collect_nonzero_graces(plan.owned_graces));
        }
        let attempt_id = if plan.attempt_id != 0 {
            plan.attempt_id
        } else {
            self.next_selector_attempt_id
                .fetch_add(1, Ordering::SeqCst)
                .saturating_add(1)
        };
        plan.attempt_id = attempt_id;
        if plan.created_at.is_none() {
            plan.created_at = Some(Instant::now());
        }
        if matches!(plan.restore_prior_direct, RestorePriorDirectKind::GuardOuterDirect) {
            plan.owed_direct_teardown = true;
        }
        for inh in &mut plan.inhibitions {
            if inh.attempt_id == 0 {
                inh.attempt_id = attempt_id;
            }
            if inh.expected_target.trim().is_empty() {
                inh.expected_target = target.to_owned();
            }
        }
        for pq in &mut plan.pending_quarantines {
            if pq.attempt_id == 0 {
                pq.attempt_id = attempt_id;
            }
            if pq.expected_target.trim().is_empty() {
                pq.expected_target = target.to_owned();
            }
        }
        let mut superseded_grace_ids: Vec<u64> = Vec::new();
        let mut slot = self
            .unconfirmed_selection
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        // Re-verify monotonic session floor AND manual-selection watermark INSIDE the slot lock so
        // a concurrent `advance_core_session_floor` or `advance_manual_clear_seq` racing between
        // the pre-check and lock acquisition can NEVER corrupt an active slot or pollute an empty
        // slot with a stale pre-manual plan!
        let manual_wm = self.manual_clear_seq.load(Ordering::SeqCst);
        if self.is_session_stale_or_transitional(session)
            || plan.origin_ownership_seq < manual_wm
            || slot
                .as_ref()
                .is_some_and(|(prev_session, _, _)| *prev_session > session)
        {
            return (0, collect_nonzero_graces(plan.owned_graces));
        }
        // Strict identity matching for cross-attempt soft/hard superseding and `was_active_before`
        // inheritance: requires BOTH sides to carry the exact same non-empty 7-column dial
        // fingerprint — missing fingerprints (`None`/empty) are NEVER treated as proof of endpoint
        // identity!
        let exact_nonempty_same_endpoint =
            |name_a: &str, fp_a: Option<&str>, name_b: &str, fp_b: Option<&str>| -> bool {
                name_a == name_b
                    && matches!(
                        (fp_a, fp_b),
                        (Some(fa), Some(fb)) if !fa.is_empty() && fa == fb
                    )
            };
        // Preserve unresolved same-session obligations while strictly enforcing:
        // 1. Prior inhibitions keep their ORIGINAL `(attempt_id, expected_target,
        //    departed_relay_name, entry_key, recorded_at, relay_dial_keys)` without refreshing
        //    timestamps, survive across the unified `PENDING_SELECTOR_INHIBIT_WINDOW` (240s),
        //    deduplicate on `(attempt_id, expected_target, entry_key, relay_dial_keys)`, and are
        //    NEVER rebound onto a newer overlapping target;
        // 2. Latest per-relay-endpoint classification wins ONLY when both carry matching non-empty
        //    dial fingerprints: missing identity never cancels prior protection or inherits prior
        //    `was_active_before`;
        // 3. `was_active_before` merges ONLY across identical non-empty endpoint fingerprints and
        //    fresh (`<= 180s`) observations WITHOUT refreshing the older observation's timestamp!
        if let Some((prev_session, _, prev_plan)) = slot.take() {
            // Merge prior obligations ONLY when in the SAME core session AND strictly NOT across
            // an explicit manual-selection boundary (`prev_plan.origin_ownership_seq >= manual_wm`)!
            // Any pre-manual superseded plan MUST be discarded and its owned grace IDs returned
            // for revocation so stale pre-manual graces/debts can NEVER inherit a newer plan's
            // post-manual `origin_ownership_seq`!
            if prev_session == session && prev_plan.origin_ownership_seq >= manual_wm {
                plan.origin_ownership_seq = plan
                    .origin_ownership_seq
                    .min(prev_plan.origin_ownership_seq);
                for old_inh in prev_plan.inhibitions {
                    if old_inh.recorded_at.elapsed() <= PENDING_SELECTOR_INHIBIT_WINDOW
                        && !plan.inhibitions.iter().any(|cur| {
                            cur.attempt_id == old_inh.attempt_id
                                && cur.expected_target == old_inh.expected_target
                                && cur.entry_key == old_inh.entry_key
                                && cur.relay_dial_keys == old_inh.relay_dial_keys
                        })
                    {
                        plan.inhibitions.push(old_inh);
                    }
                }
                for old_pq in prev_plan.pending_quarantines {
                    if old_pq.recorded_at.elapsed() <= PENDING_SELECTOR_INHIBIT_WINDOW
                        && !plan.pending_quarantines.iter().any(|cur| {
                            cur.attempt_id == old_pq.attempt_id
                                && cur.expected_target == old_pq.expected_target
                                && cur.relay_name == old_pq.relay_name
                        })
                    {
                        plan.pending_quarantines.push(old_pq);
                    }
                }
                for old_grace in prev_plan.owned_graces {
                    let overridden_by_new_hard = plan.hard_drain_entries.iter().any(|h| {
                        exact_nonempty_same_endpoint(
                            &h.relay_name,
                            h.dial_fingerprint.as_deref(),
                            &old_grace.departed_relay_name,
                            old_grace.dial_fingerprint.as_deref(),
                        )
                    });
                    if overridden_by_new_hard {
                        if old_grace.grace_id != 0 {
                            superseded_grace_ids.push(old_grace.grace_id);
                        }
                        continue;
                    }
                    if !plan
                        .owned_graces
                        .iter()
                        .any(|g| g.grace_id == old_grace.grace_id)
                    {
                        plan.owned_graces.push(old_grace);
                    }
                }
                for old_hard in prev_plan.hard_drain_entries {
                    if old_hard.observed_at.elapsed() > Duration::from_secs(180) {
                        continue;
                    }
                    let overridden_by_new_grace = plan.owned_graces.iter().any(|g| {
                        exact_nonempty_same_endpoint(
                            &g.departed_relay_name,
                            g.dial_fingerprint.as_deref(),
                            &old_hard.relay_name,
                            old_hard.dial_fingerprint.as_deref(),
                        )
                    });
                    if overridden_by_new_grace {
                        // Newer attempt explicitly granted soft/smooth grace to this exact endpoint
                        // identity — drop the superseded stale hard candidate!
                        continue;
                    }
                    if let Some(existing) = plan
                        .hard_drain_entries
                        .iter_mut()
                        .find(|h| h.relay_name == old_hard.relay_name)
                    {
                        // Merge `was_active_before` ONLY when BOTH entries prove the exact same
                        // non-empty dial endpoint (`Some(fa) == Some(fb)`), preserving the earlier
                        // `observed_at` so new timestamps never refresh old provenance!
                        if exact_nonempty_same_endpoint(
                            &existing.relay_name,
                            existing.dial_fingerprint.as_deref(),
                            &old_hard.relay_name,
                            old_hard.dial_fingerprint.as_deref(),
                        ) && old_hard.was_active_before
                            && !existing.was_active_before
                        {
                            existing.was_active_before = true;
                            if old_hard.observed_at < existing.observed_at {
                                existing.observed_at = old_hard.observed_at;
                            }
                        }
                    } else {
                        plan.hard_drain_entries.push(old_hard);
                    }
                }
                if plan.restore_prior_direct == RestorePriorDirectKind::None
                    && prev_plan.restore_prior_direct != RestorePriorDirectKind::None
                {
                    plan.restore_prior_direct = prev_plan.restore_prior_direct;
                }
                plan.owed_direct_teardown |= prev_plan.owed_direct_teardown;
            } else {
                // Legitimate newer session superseding an older session's lingering plan: hand
                // back any superseded grace IDs for immediate cleanup.
                for old_grace in prev_plan.owned_graces {
                    if old_grace.grace_id != 0 {
                        superseded_grace_ids.push(old_grace.grace_id);
                    }
                }
            }
        }
        *slot = Some((session, target.to_owned(), plan));
        (attempt_id, superseded_grace_ids)
    }

    /// Re-queue an unsettled portion of a selector plan (e.g. unreadable inner fallback state)
    /// ONLY if `session` is still current (`!= 0` and `>= active_core_session_floor`),
    /// `plan.origin_ownership_seq >= manual_clear_seq`, AND the slot is currently empty so a newer
    /// concurrent selector write or manual selection is never overwritten.
    pub(crate) fn requeue_selector_plan_if_empty(
        &self,
        session: u64,
        target: &str,
        mut plan: PendingSelectorPlan,
    ) -> bool {
        if self.is_session_stale_or_transitional(session)
            || plan.origin_ownership_seq < self.manual_clear_seq.load(Ordering::SeqCst)
        {
            return false;
        }
        if plan.created_at.is_none() {
            plan.created_at = Some(Instant::now());
        }
        let mut slot = self
            .unconfirmed_selection
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if self.is_session_stale_or_transitional(session)
            || plan.origin_ownership_seq < self.manual_clear_seq.load(Ordering::SeqCst)
            || slot.is_some()
        {
            return false;
        }
        *slot = Some((session, target.to_owned(), plan));
        true
    }

    /// Advance the retry counter for the currently pending `(session, target)` selector plan when
    /// outer or inner controller readback is unreadable. If the plan has reached `max_attempts` or
    /// exceeded `max_age`, removes and returns `Some(expired_plan)` so the main selector slot is
    /// released (preventing indefinite starvation of normal health checks / DIRECT escape);
    /// otherwise keeps it queued with incremented `drain_retry_count` and returns `None`.
    pub(crate) fn advance_unreadable_pending_selector_attempt(
        &self,
        session: u64,
        target: &str,
        max_attempts: u8,
        max_age: Duration,
    ) -> Option<PendingSelectorPlan> {
        let mut slot = self
            .unconfirmed_selection
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let matches = slot
            .as_ref()
            .is_some_and(|(s, t, _)| *s == session && t == target);
        if !matches {
            return None;
        }
        let should_release = slot.as_mut().is_some_and(|(_, _, plan)| {
            plan.drain_retry_count = plan.drain_retry_count.saturating_add(1);
            let expired = plan
                .created_at
                .is_some_and(|ts| ts.elapsed() > max_age);
            plan.drain_retry_count >= max_attempts || expired
        });
        if should_release {
            slot.take().map(|(_, _, plan)| plan)
        } else {
            None
        }
    }

    /// Record bounded deferred hard-drain retry debt in an independent slot (decoupled from
    /// `unconfirmed_selection`) so unsettled hard drains NEVER block normal guard ticks.
    /// Ignores `session == 0` (live routing transition in progress) so debts are never overwritten.
    pub(crate) fn enqueue_deferred_hard_drain_debt(
        &self,
        session: u64,
        entries: Vec<PendingHardDrainEntry>,
        retry_count: u8,
    ) {
        if self.is_session_stale_or_transitional(session) {
            return;
        }
        let fresh: Vec<PendingHardDrainEntry> = entries
            .into_iter()
            .filter(|e| e.observed_at.elapsed() <= Duration::from_secs(180))
            .collect();
        if fresh.is_empty() || retry_count >= 3 {
            return;
        }
        let mut debt = self
            .deferred_hard_drain_debt
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if self.is_session_stale_or_transitional(session) {
            return;
        }
        match debt.as_mut() {
            Some((prev_session, _, _)) if *prev_session > session => {
                // Late callback from an older core session MUST NEVER overwrite a newer session's debt!
                return;
            }
            Some((prev_session, existing_entries, prev_retry)) if *prev_session == session => {
                existing_entries.retain(|e| e.observed_at.elapsed() <= Duration::from_secs(180));
                for incoming in fresh {
                    if let Some(ex) = existing_entries
                        .iter_mut()
                        .find(|e| e.relay_name == incoming.relay_name)
                    {
                        let same_nonempty_fp = matches!(
                            (ex.dial_fingerprint.as_deref(), incoming.dial_fingerprint.as_deref()),
                            (Some(a), Some(b)) if !a.is_empty() && a == b
                        );
                        if same_nonempty_fp {
                            ex.was_active_before |= incoming.was_active_before;
                            if incoming.observed_at < ex.observed_at {
                                ex.observed_at = incoming.observed_at;
                            }
                        } else {
                            *ex = incoming;
                        }
                    } else {
                        existing_entries.push(incoming);
                    }
                }
                *prev_retry = (*prev_retry).max(retry_count);
            }
            _ => {
                *debt = Some((session, fresh, retry_count));
            }
        }
    }

    /// Take pending deferred hard-drain retry debt for `session`, clearing ONLY strictly older
    /// sessions (`prev_session < session`). Stale or transitional (`0`) callers NEVER touch a newer
    /// session's debt slot.
    pub(crate) fn take_deferred_hard_drain_debt(
        &self,
        session: u64,
    ) -> Option<(Vec<PendingHardDrainEntry>, u8)> {
        if self.is_session_stale_or_transitional(session) {
            return None;
        }
        let mut debt = self
            .deferred_hard_drain_debt
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some((prev_session, _, _)) = debt.as_ref() {
            if *prev_session > session {
                return None;
            }
            if *prev_session < session {
                *debt = None;
                return None;
            }
        }
        let (_, mut entries, retry_count) = debt.take()?;
        entries.retain(|e| e.observed_at.elapsed() <= Duration::from_secs(180));
        if entries.is_empty() || retry_count >= 3 {
            None
        } else {
            Some((entries, retry_count))
        }
    }

    /// Record session-scoped owed degraded-DIRECT teardown debt (shared between control plane and
    /// runtime watchdog) stamped with `ownership_seq`. Ignores transitional `session == 0`, stale
    /// sessions below the active floor, and never overwrites a newer session's debt!
    pub(crate) fn mark_owed_degraded_direct_teardown_with_seq(
        &self,
        session: u64,
        ownership_seq: u64,
    ) {
        if self.is_session_stale_or_transitional(session) {
            return;
        }
        let mut slot = self
            .owed_degraded_direct_teardown
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if self.is_session_stale_or_transitional(session) {
            return;
        }
        match *slot {
            Some((prev_s, _)) if prev_s > session => return,
            Some((prev_s, prev_seq)) if prev_s == session => {
                *slot = Some((session, prev_seq.max(ownership_seq)));
            }
            _ => {
                *slot = Some((session, ownership_seq));
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn mark_owed_degraded_direct_teardown(&self, session: u64) {
        let seq = self.manual_clear_seq.load(Ordering::SeqCst);
        self.mark_owed_degraded_direct_teardown_with_seq(session, seq);
    }

    /// Return `Some(debt_seq)` when `session` currently has unresolved owed degraded-DIRECT
    /// teardown debt, or `None` when none exists (discarding older-session residue without
    /// touching a newer session's slot).
    pub(crate) fn peek_owed_degraded_direct_teardown_seq(&self, session: u64) -> Option<u64> {
        if self.is_session_stale_or_transitional(session) {
            return None;
        }
        let mut slot = self
            .owed_degraded_direct_teardown
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        match *slot {
            Some((s, seq)) if s == session => Some(seq),
            Some((s, _)) if s < session => {
                *slot = None;
                None
            }
            _ => None,
        }
    }

    /// Return `true` when `session` currently has unresolved owed degraded-DIRECT teardown debt.
    /// Transitional (`0`) or stale sessions return `false` without clearing a newer session's slot!
    pub(crate) fn has_owed_degraded_direct_teardown(&self, session: u64) -> bool {
        self.peek_owed_degraded_direct_teardown_seq(session)
            .is_some()
    }

    /// Clear owed degraded-DIRECT teardown debt strictly for matching `session` ONLY when the
    /// stored debt sequence is `<= max_debt_seq` (so a concurrent newer control-plane DIRECT debt
    /// recorded AFTER a Hold drain observed/cleared an earlier debt is NEVER wiped!).
    pub(crate) fn clear_owed_degraded_direct_teardown_if_at_most(
        &self,
        session: u64,
        max_debt_seq: u64,
    ) {
        if session == 0 {
            return;
        }
        let mut slot = self
            .owed_degraded_direct_teardown
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if slot.is_some_and(|(s, stored_seq)| s == session && stored_seq <= max_debt_seq) {
            *slot = None;
        }
    }

    /// Clear owed degraded-DIRECT teardown debt strictly for matching `session`.
    /// Ignores transitional `session == 0` (use `clear_all_owed_degraded_direct_teardown` for
    /// explicit pin/reset clearing so `0` is never overloaded).
    pub(crate) fn clear_owed_degraded_direct_teardown(&self, session: u64) {
        self.clear_owed_degraded_direct_teardown_if_at_most(session, u64::MAX);
    }

    /// Clear owed degraded-DIRECT teardown debt ONLY when the stored debt belongs to an older
    /// session (`stored_s < max_session`) OR the same session with `stored_seq <= max_ownership_seq`.
    /// Strictly ignores `max_session == 0` so a pre-session or delayed user pin-clear signal from
    /// an earlier session OR earlier in the same session can NEVER wipe debt newly written after
    /// that pin-clear!
    pub(crate) fn clear_owed_degraded_direct_teardown_up_to_seq(
        &self,
        max_session: u64,
        max_ownership_seq: u64,
    ) {
        if max_session == 0 {
            return;
        }
        let mut slot = self
            .owed_degraded_direct_teardown
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if slot.is_some_and(|(stored_s, stored_seq)| {
            stored_s < max_session || (stored_s == max_session && stored_seq <= max_ownership_seq)
        }) {
            *slot = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn clear_owed_degraded_direct_teardown_up_to(&self, max_session: u64) {
        self.clear_owed_degraded_direct_teardown_up_to_seq(max_session, u64::MAX);
    }

    /// Explicitly clear any owed degraded-DIRECT teardown debt across all sessions (for explicit
    /// full admin/test reset only — never for routine delayed pin-clear signals).
    #[cfg(test)]
    pub(crate) fn clear_all_owed_degraded_direct_teardown(&self) {
        let mut slot = self
            .owed_degraded_direct_teardown
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        *slot = None;
    }

    pub(crate) fn pending_selector(&self, session: u64) -> Option<String> {
        // Stale or transitional (`0`) callers MUST NEVER clear or overwrite a newer active slot!
        if self.is_session_stale_or_transitional(session) {
            return None;
        }
        let mut slot = self
            .unconfirmed_selection
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some((previous, _, _)) = slot.as_ref() {
            if *previous > session {
                return None;
            }
            if *previous < session {
                *slot = None;
            }
        }
        slot.as_ref().map(|(_, name, _)| name.clone())
    }

    #[allow(dead_code)]
    pub(super) fn resolve_selector(
        &self,
        session: u64,
        target: &str,
    ) -> Option<PendingSelectorInhibit> {
        self.resolve_selector_with_plan(session, target)
            .and_then(|plan| {
                plan.inhibitions
                    .into_iter()
                    .find(|inh| inh.expected_target == target)
            })
    }

    pub(crate) fn resolve_selector_attempt(
        &self,
        session: u64,
        target: &str,
        attempt_id: u64,
    ) -> Option<PendingSelectorPlan> {
        let mut slot = self
            .unconfirmed_selection
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if slot.as_ref().is_some_and(|(previous, name, plan)| {
            *previous == session && name == target && plan.attempt_id == attempt_id
        }) {
            return slot.take().map(|(_, _, plan)| plan);
        }
        None
    }

    pub(crate) fn resolve_selector_with_plan(
        &self,
        session: u64,
        target: &str,
    ) -> Option<PendingSelectorPlan> {
        let mut slot = self
            .unconfirmed_selection
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if slot
            .as_ref()
            .is_some_and(|(previous, name, _)| *previous == session && name == target)
        {
            return slot.take().map(|(_, _, plan)| plan);
        }
        None
    }

    #[allow(dead_code)]
    pub(crate) fn record_emergency_pinned_backup(
        &self,
        core_session_id: u64,
        backup_proxy: String,
        departed_proxy: String,
    ) {
        self.record_emergency_pinned_backup_with_seq(
            core_session_id,
            0,
            backup_proxy,
            departed_proxy,
        );
    }

    pub(crate) fn record_emergency_pinned_backup_with_seq(
        &self,
        core_session_id: u64,
        origin_ownership_seq: u64,
        backup_proxy: String,
        departed_proxy: String,
    ) {
        if self.is_session_stale_or_transitional(core_session_id) {
            return;
        }
        if let Ok(mut slot) = self.emergency_pinned_backup.lock() {
            if self.is_session_stale_or_transitional(core_session_id)
                || slot
                    .as_ref()
                    .is_some_and(|(prev_session, _, _, _, _)| *prev_session > core_session_id)
            {
                return;
            }
            let handoff_id = self
                .next_emergency_handoff_id
                .fetch_add(1, Ordering::SeqCst)
                .saturating_add(1);
            *slot = Some((
                core_session_id,
                handoff_id,
                origin_ownership_seq,
                backup_proxy,
                departed_proxy,
            ));
        }
    }

    /// Non-destructively inspect a pending emergency backup-pin handoff for `core_session_id`,
    /// returning `(handoff_id, origin_ownership_seq, backup_proxy, departed_proxy)`.
    /// - Stale or transitional (`0`) callers NEVER clear or overwrite a newer session's handoff.
    /// - When a newer non-zero core session inspects the slot (`prev < core_session_id`), discards
    ///   the stale handoff from the superseded core session.
    pub(super) fn peek_emergency_pinned_backup_with_seq(
        &self,
        core_session_id: u64,
    ) -> Option<(u64, u64, String, String)> {
        if self.is_session_stale_or_transitional(core_session_id) {
            return None;
        }
        let mut slot = self.emergency_pinned_backup.lock().ok()?;
        match slot.as_ref() {
            Some((session, handoff_id, origin_seq, backup, departed))
                if *session == core_session_id =>
            {
                Some((*handoff_id, *origin_seq, backup.clone(), departed.clone()))
            }
            Some((session, _, _, _, _)) if *session < core_session_id => {
                *slot = None;
                None
            }
            _ => None,
        }
    }

    #[cfg(test)]
    pub(super) fn peek_emergency_pinned_backup(
        &self,
        core_session_id: u64,
    ) -> Option<(String, String)> {
        self.peek_emergency_pinned_backup_with_seq(core_session_id)
            .map(|(_, _, backup, departed)| (backup, departed))
    }

    /// Clear a consumed or confirmed-obsolete emergency backup-pin handoff ONLY when it still
    /// matches the exact non-repeatable `(core_session_id, expected_handoff_id)` instance token
    /// we inspected, so a newer same-name replacement handoff can NEVER be accidentally deleted!
    pub(super) fn clear_emergency_pinned_backup_by_id(
        &self,
        core_session_id: u64,
        expected_handoff_id: u64,
    ) {
        if let Ok(mut slot) = self.emergency_pinned_backup.lock() {
            if slot.as_ref().is_some_and(|(session, handoff_id, _, _, _)| {
                *session == core_session_id && *handoff_id == expected_handoff_id
            }) {
                *slot = None;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn clear_emergency_pinned_backup(
        &self,
        core_session_id: u64,
        expected_backup: &str,
    ) {
        if let Ok(mut slot) = self.emergency_pinned_backup.lock() {
            if slot
                .as_ref()
                .is_some_and(|(session, _, _, backup, _)| {
                    *session == core_session_id && backup == expected_backup
                })
            {
                *slot = None;
            }
        }
    }

    pub(crate) fn clear_relay_health(&self) {
        if let Ok(mut health) = self.relay.write() {
            *health = None;
            self.bump_health_epoch_locked();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_live_relay_delays(&self, samples: Vec<(String, Option<u64>)>) {
        let snap = PreAccelGuardSnapshot {
            select_target: catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME.into(),
            effective_relay_name: samples.first().map(|(n, _)| n.clone()),
            fallback_group_now: samples.first().map(|(n, _)| n.clone()),
            samples: samples
                .into_iter()
                .map(|(proxy_name, live_delay_ms)| {
                    crate::watchdog::preaccel_guard::RelayLiveSample {
                        proxy_name,
                        live_delay_ms,
                        e2e_blackhole: false,
                        throughput_degraded: false,
                        throughput_collapsed: false,
                        low_down_debouncing: false,
                    }
                })
                .collect(),
        };
        self.update_relay_health_with_unknown_and_direct(&snap, &HashSet::new(), false);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn update_relay_health(&self, snapshot: &PreAccelGuardSnapshot) {
        self.update_relay_health_with_unknown(snapshot, &HashSet::new());
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn update_relay_health_with_unknown(
        &self,
        snapshot: &PreAccelGuardSnapshot,
        unknown_relays: &HashSet<String>,
    ) {
        self.update_relay_health_with_unknown_and_direct(
            snapshot,
            unknown_relays,
            snapshot.select_target.eq_ignore_ascii_case("DIRECT"),
        );
    }

    /// Publish live pre-accel relay samples while preserving effective `DIRECT` truth even when
    /// outer `PREACCEL_SELECT_GROUP` is pointed at `PREACCEL_FALLBACK_GROUP` whose inner carrier
    /// is still `DIRECT` (preventing `degraded_direct` from being whitewashed to `false`).
    pub(crate) fn update_relay_health_with_unknown_and_direct(
        &self,
        snapshot: &PreAccelGuardSnapshot,
        unknown_relays: &HashSet<String>,
        effective_direct: bool,
    ) {
        let now = Instant::now();
        let samples = snapshot
            .samples
            .iter()
            .map(|sample| RelaySample {
                name: sample.proxy_name.clone(),
                delay_ms: sample.live_delay_ms,
                throughput_degraded: sample.throughput_degraded,
                throughput_collapsed: sample.throughput_collapsed,
                e2e_blackhole: sample.e2e_blackhole,
                probe_unknown: sample.live_delay_ms.is_none()
                    && !sample.e2e_blackhole
                    && unknown_relays.contains(&sample.proxy_name),
            })
            .collect();
        let pinned_single_relay = !snapshot.select_target.eq_ignore_ascii_case("DIRECT")
            && !catcloud_core::preaccel::generator::is_preaccel_dialer_target(
                snapshot.select_target.trim(),
            );
        if let Ok(mut health) = self.relay.write() {
            *health = Some(PreAccelLiveHealthSnapshot {
                sampled_at: Utc::now().to_rfc3339(),
                selection_updated_at: Some(now),
                samples_sampled_at: Some(now),
                pinned_single_relay,
                active_relay: snapshot.effective_relay_name.clone(),
                degraded_direct: effective_direct,
                samples,
            });
            self.bump_health_epoch_locked();
        }
    }

    /// Immediately reflect a confirmed runtime domestic relay selection transition
    /// (`SwitchToBackup`, `DegradeToDirect`, `RestoreAutoFallback`, `reconcile_selector`, or
    /// cross-cloud failover) without reviving expired historical samples:
    /// - Existing samples older than `max_sample_age` are discarded rather than refreshed.
    /// - Any `newly_blackholed` relays are explicitly recorded as `e2e_blackhole = true` with
    ///   `delay_ms = None` so isolated probes immediately exclude them (even under LB/Auto).
    /// - A freshly verified `active_relay` clears any stale `e2e_blackhole` or `delay_ms = None`
    ///   flag on its sample so isolated probes never sink the newly selected live backup.
    pub(crate) fn update_relay_selection(
        &self,
        active_relay: Option<String>,
        degraded_direct: bool,
        pinned_single_relay: bool,
        newly_blackholed: &[String],
        max_sample_age: Duration,
    ) {
        let now = Instant::now();
        if let Ok(mut health) = self.relay.write() {
            let (mut samples, mut samples_sampled_at) = match health.as_ref() {
                Some(snap)
                    if snap
                        .samples_sampled_at
                        .is_some_and(|ts| ts.elapsed() <= max_sample_age) =>
                {
                    (snap.samples.clone(), snap.samples_sampled_at)
                }
                _ => (Vec::new(), None),
            };
            for failed in newly_blackholed {
                let trimmed = failed.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(existing) = samples.iter_mut().find(|s| s.name == trimmed) {
                    existing.delay_ms = None;
                    existing.e2e_blackhole = true;
                    existing.probe_unknown = false;
                } else {
                    samples.push(RelaySample {
                        name: trimmed.to_string(),
                        delay_ms: None,
                        throughput_degraded: false,
                        throughput_collapsed: false,
                        e2e_blackhole: true,
                        probe_unknown: false,
                    });
                }
                samples_sampled_at = Some(now);
            }
            if let Some(ref active) = active_relay {
                let trimmed = active.trim();
                let active_is_blackholed =
                    newly_blackholed.iter().any(|f| f.trim() == trimmed);
                if !trimmed.is_empty() && !active_is_blackholed {
                    if let Some(existing) = samples.iter_mut().find(|s| s.name == trimmed) {
                        existing.e2e_blackhole = false;
                        existing.probe_unknown = false;
                        if existing.delay_ms.is_none() {
                            existing.delay_ms = Some(1);
                        }
                    } else if !newly_blackholed.is_empty() {
                        samples.push(RelaySample {
                            name: trimmed.to_string(),
                            delay_ms: Some(1),
                            throughput_degraded: false,
                            throughput_collapsed: false,
                            e2e_blackhole: false,
                            probe_unknown: false,
                        });
                    }
                }
            }
            *health = Some(PreAccelLiveHealthSnapshot {
                sampled_at: Utc::now().to_rfc3339(),
                selection_updated_at: Some(now),
                samples_sampled_at,
                pinned_single_relay,
                active_relay,
                degraded_direct,
                samples,
            });
            self.bump_health_epoch_locked();
        }
    }

    /// Narrowly synchronize the live selected relay pointer after a confirmed L2 failover without
    /// synthesizing fake latency samples (`Some(1)`), extending stale sample ages, or clearing
    /// concurrent health/blackhole observations.
    pub(crate) fn sync_active_relay_selection_only(
        &self,
        active_relay: String,
        pinned_single_relay: bool,
    ) {
        let trimmed = active_relay.trim();
        if trimmed.is_empty() {
            return;
        }
        let now = Instant::now();
        if let Ok(mut health) = self.relay.write() {
            let (samples, samples_sampled_at) = match health.as_ref() {
                Some(snap) => (snap.samples.clone(), snap.samples_sampled_at),
                None => (Vec::new(), None),
            };
            *health = Some(PreAccelLiveHealthSnapshot {
                sampled_at: Utc::now().to_rfc3339(),
                selection_updated_at: Some(now),
                samples_sampled_at,
                pinned_single_relay,
                active_relay: Some(trimmed.to_string()),
                degraded_direct: false,
                samples,
            });
            self.bump_health_epoch_locked();
        }
    }

    /// Synchronize non-single-relay outer/fallback states (`DIRECT` or LB pool) without keeping a
    /// stale concrete single-relay pointer in runtime guidance.
    pub(crate) fn sync_non_relay_selection(&self, degraded_direct: bool) {
        let now = Instant::now();
        if let Ok(mut health) = self.relay.write() {
            let (samples, samples_sampled_at) = match health.as_ref() {
                Some(snap) => (snap.samples.clone(), snap.samples_sampled_at),
                None => (Vec::new(), None),
            };
            *health = Some(PreAccelLiveHealthSnapshot {
                sampled_at: Utc::now().to_rfc3339(),
                selection_updated_at: Some(now),
                samples_sampled_at,
                pinned_single_relay: false,
                active_relay: None,
                degraded_direct,
                samples,
            });
            self.bump_health_epoch_locked();
        }
    }

    /// Clear stale cached blackhole/unhealthy sample for a specific explicitly selected relay so
    /// manual/CLI re-selection is not immediately treated as hard-unhealthy by stale memory while
    /// preserving genuine fault samples for all other relays.
    pub(crate) fn clear_relay_blackhole_sample(&self, relay_name: &str) {
        let trimmed = relay_name.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut health) = self.relay.write()
            && let Some(snap) = health.as_mut()
        {
            snap.samples.retain(|s| {
                !(s.name == trimmed
                    && (s.e2e_blackhole || s.throughput_collapsed || s.delay_ms.is_none()))
            });
            self.bump_health_epoch_locked();
        }
    }

    /// Return `true` if the latest recorded pre-acceleration guard state is `degraded_direct`,
    /// regardless of snapshot age so stale guidance (> 180s) can never fail-open and whitewash a
    /// live `DIRECT` fallback into "healthy preaccel".
    pub(crate) fn last_known_degraded_direct(&self) -> bool {
        self.relay
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|snap| snap.degraded_direct))
            .unwrap_or(false)
    }

    /// Return fresh (`<= max_age`) runtime domestic relay guidance for isolated probes, or `None`
    /// if neither selection state nor samples are fresh. Expired samples are never trusted even
    /// when a recent selection transition occurred.
    pub(crate) fn live_preaccel_relay_guidance(
        &self,
        max_age: Duration,
    ) -> Option<LivePreAccelRelayGuidance> {
        let guard = self.relay.read().ok()?;
        let snap = guard.as_ref()?;
        let updated_at = snap.selection_updated_at?;
        if updated_at.elapsed() > max_age {
            return None;
        }
        let samples_fresh = snap
            .samples_sampled_at
            .is_some_and(|ts| ts.elapsed() <= max_age);
        let mut hard_unhealthy_relay_names = HashSet::new();
        let mut high_latency_relay_names = HashSet::new();
        let mut soft_degraded_relay_names = HashSet::new();
        if samples_fresh {
            for s in &snap.samples {
                if s.e2e_blackhole
                    || s.throughput_collapsed
                    || (s.delay_ms.is_none() && !s.probe_unknown)
                {
                    hard_unhealthy_relay_names.insert(s.name.clone());
                } else {
                    if s.delay_ms
                        .is_some_and(|ms| ms >= super::preaccel_guard::PREACCEL_GUARD_HIGH_LATENCY_MS)
                    {
                        high_latency_relay_names.insert(s.name.clone());
                    }
                    if s.throughput_degraded {
                        soft_degraded_relay_names.insert(s.name.clone());
                    }
                }
            }
        }
        Some(LivePreAccelRelayGuidance {
            degraded_direct: snap.degraded_direct,
            pinned_single_relay: snap.pinned_single_relay,
            active_relay_name: snap.active_relay.clone(),
            hard_unhealthy_relay_names,
            high_latency_relay_names,
            soft_degraded_relay_names,
        })
    }

    pub(super) fn alloc_attribution_id(&self) -> String {
        format!("attr-{}", uuid::Uuid::new_v4().simple())
    }

    #[cfg(test)]
    pub(super) fn record(
        &self,
        dir: &Path,
        version: TopologyVersion,
        summary: &ChainAttributionSummary,
        action: &str,
        recovered: Option<bool>,
    ) -> Option<String> {
        self.record_with_id(dir, version, summary, action, recovered, None)
    }

    pub(super) fn record_with_id(
        &self,
        dir: &Path,
        version: TopologyVersion,
        summary: &ChainAttributionSummary,
        action: &str,
        recovered: Option<bool>,
        attribution_id: Option<String>,
    ) -> Option<String> {
        let Ok(details) = serde_json::to_value(summary) else {
            return None;
        };
        let Ok(revision) = serde_json::to_value(version) else {
            return None;
        };
        let aid = attribution_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.alloc_attribution_id());
        self.append_record(
            dir,
            ChainAttributionRecord {
                attribution_id: Some(aid.clone()),
                sampled_at: Utc::now().to_rfc3339(),
                version: revision,
                summary: details,
                action: action.to_owned(),
                recovered,
            },
        );
        Some(aid)
    }

    #[cfg(test)]
    pub(crate) fn append_test_record(&self, dir: &Path, record: ChainAttributionRecord) {
        self.append_record(dir, record);
    }

    fn append_record(&self, dir: &Path, record: ChainAttributionRecord) {
        let path = dir.join("chain-attributions.json");
        let by_group_path = dir.join("chain-attributions-by-group.json");
        let Ok(mut records) = self.records.lock() else {
            return;
        };
        let items = records.get_or_insert_with(|| read_records(&path));
        items.push_front(record.clone());
        items.truncate(MAX_RECORDS);
        Self::write_records(&path, items);
        if let Ok(mut by_group_guard) = self.records_by_group.lock() {
            let map = by_group_guard.get_or_insert_with(|| read_records_by_group(dir, items));
            if let Some(gid) = extract_record_group_id(&record) {
                map.insert(gid, record);
                prune_records_by_group(map);
                Self::write_records_by_group(&by_group_path, map);
            }
        }
    }

    /// Update the action on the exact attribution record identified by `attribution_id` without
    /// appending or reordering records. Returns `true` if a pending record matched and was
    /// updated; returns `false` (safe no-op) if the ID was already evicted, terminal, or unknown.
    pub(super) fn record_action_by_id(
        &self,
        dir: &Path,
        attribution_id: &str,
        action: &str,
    ) -> bool {
        let aid = attribution_id.trim();
        if aid.is_empty() {
            return false;
        }
        let path = dir.join("chain-attributions.json");
        let by_group_path = dir.join("chain-attributions-by-group.json");
        let Ok(mut records) = self.records.lock() else {
            return false;
        };
        let items = records.get_or_insert_with(|| read_records(&path));
        let mut updated_history = false;
        if let Some(record) = items.iter_mut().find(|item| {
            item.attribution_id.as_deref() == Some(aid)
                && action_is_updatable_pending(item.action.as_str())
        }) {
            record.action = action.to_owned();
            Self::write_records(&path, items);
            updated_history = true;
        }
        let mut updated_by_group = false;
        if let Ok(mut by_group_guard) = self.records_by_group.lock() {
            let map = by_group_guard.get_or_insert_with(|| read_records_by_group(dir, items));
            for rec in map.values_mut() {
                if rec.attribution_id.as_deref() == Some(aid)
                    && action_is_updatable_pending(rec.action.as_str())
                {
                    rec.action = action.to_owned();
                    updated_by_group = true;
                }
            }
            if updated_by_group {
                Self::write_records_by_group(&by_group_path, map);
            }
        }
        updated_history || updated_by_group
    }

    pub(super) fn record_action(
        &self,
        dir: &Path,
        version: TopologyVersion,
        node: &str,
        action: &str,
    ) {
        let Ok(mut records) = self.records.lock() else {
            return;
        };
        let Some(items) = records.as_mut() else {
            return;
        };
        let Ok(revision) = serde_json::to_value(version) else {
            return;
        };
        let Some(record) = items.iter_mut().find(|item| {
            item.version == revision
                && item.summary["node_id"] == node
                && action_is_updatable_pending(item.action.as_str())
        }) else {
            return;
        };
        let matched_aid = record.attribution_id.clone();
        let matched_ts = record.sampled_at.clone();
        record.action = action.to_owned();
        Self::write_records(&dir.join("chain-attributions.json"), items);
        if let Ok(mut by_group_guard) = self.records_by_group.lock() {
            let map = by_group_guard.get_or_insert_with(|| read_records_by_group(dir, items));
            let mut changed = false;
            for rec in map.values_mut() {
                let is_same = match matched_aid.as_deref() {
                    Some(aid) => rec.attribution_id.as_deref() == Some(aid),
                    None => {
                        rec.sampled_at == matched_ts
                            && rec.version == revision
                            && rec.summary["node_id"] == node
                    }
                };
                if is_same && action_is_updatable_pending(rec.action.as_str()) {
                    rec.action = action.to_owned();
                    changed = true;
                }
            }
            if changed {
                Self::write_records_by_group(&dir.join("chain-attributions-by-group.json"), map);
            }
        }
    }

    fn write_records(path: &Path, items: &VecDeque<ChainAttributionRecord>) {
        if let Ok(payload) = serde_json::to_vec(items) {
            if AppPaths::atomic_write(path, &payload).is_err() {
                tracing::warn!("chain decision retained in memory; snapshot write failed");
            }
        }
    }

    fn write_records_by_group(path: &Path, map: &HashMap<String, ChainAttributionRecord>) {
        if let Ok(payload) = serde_json::to_vec(map) {
            if AppPaths::atomic_write(path, &payload).is_err() {
                tracing::warn!("per-group chain decision retained in memory; snapshot write failed");
            }
        }
    }
}

impl AppState {
    pub fn snapshot_chain_attributions(&self) -> Vec<Value> {
        let Ok(mut records) = self.chain_runtime.records.lock() else {
            return Vec::new();
        };
        records
            .get_or_insert_with(|| {
                read_records(&self.paths.runtime_dir.join("chain-attributions.json"))
            })
            .iter()
            .filter_map(|record| serde_json::to_value(record).ok())
            .collect()
    }

    pub fn snapshot_latest_chain_attributions_by_group(
        &self,
    ) -> HashMap<String, ChainAttributionRecord> {
        let Ok(mut records) = self.chain_runtime.records.lock() else {
            return HashMap::new();
        };
        let items = records.get_or_insert_with(|| {
            read_records(&self.paths.runtime_dir.join("chain-attributions.json"))
        });
        let Ok(mut by_group) = self.chain_runtime.records_by_group.lock() else {
            return HashMap::new();
        };
        by_group
            .get_or_insert_with(|| read_records_by_group(&self.paths.runtime_dir, items))
            .clone()
    }

    pub fn snapshot_single_latest_chain_attribution(
        &self,
        node_id: &str,
    ) -> Option<ChainAttributionRecord> {
        let target = node_id.trim();
        if target.is_empty() {
            return None;
        }
        let Ok(mut records) = self.chain_runtime.records.lock() else {
            return None;
        };
        let items = records.get_or_insert_with(|| {
            read_records(&self.paths.runtime_dir.join("chain-attributions.json"))
        });
        items
            .iter()
            .find(|rec| {
                extract_record_group_id(rec).is_none()
                    && !rec
                        .summary
                        .get("origin_route_unconfirmed")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    && rec.summary.get("node_id").and_then(Value::as_str) == Some(target)
            })
            .cloned()
    }

    pub fn snapshot_preaccel_live_health(&self) -> Option<Value> {
        let guard = self.chain_runtime.relay.read().ok()?;
        serde_json::to_value(guard.as_ref()?).ok()
    }

    pub fn snapshot_active_chain_topology(&self, node_id: &str) -> Option<Value> {
        chain_attribution::active_chain_topology(self, node_id)
    }

    pub async fn diagnose_chain_three_tier_core(&self, node_id: &str) -> Result<Value, String> {
        let version = self.routing_snapshot().0;
        let summary = chain_attribution::diagnose_chain_three_tier(self, node_id).await?;
        if !self.is_routing_version(version) {
            return Err("线路已变化，请重新诊断".to_owned());
        }
        serde_json::to_value(summary).map_err(|_| "无法生成线路诊断结果".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalation_requires_distinct_exits_on_same_cloud_within_one_epoch() {
        let mut window = Incidents::default();
        let mut version = TopologyVersion::default();
        let now = Instant::now();
        assert!(!window.observe(version, "cloud-a", "exit-1", false, now));
        assert!(!window.observe(version, "cloud-b", "exit-2", false, now));
        assert!(!window.observe(version, "cloud-a", "exit-1", false, now));
        assert!(window.observe(version, "cloud-a", "exit-2", false, now));
        let request = window.consume(version, now).unwrap();
        assert_eq!(request.cloud_id, "cloud-a");
        assert_eq!(request.node_id, "exit-2");
        assert!(window.consume(version, now).is_none());
        assert!(window.pending(version, "cloud-a", now));
        assert!(!window.observe(version, "cloud-a", "exit-3", true, now));
        assert!(!window.pending(version, "cloud-b", now));
        assert!(!window.pending(version, "cloud-a", now + Duration::from_secs(91)));
        version.topology_gen += 1;
        assert!(!window.observe(version, "cloud-a", "exit-3", false, now));
        assert!(!window.observe(
            version,
            "cloud-a",
            "exit-4",
            false,
            now + Duration::from_secs(91)
        ));
        assert!(window.observe(
            version,
            "cloud-a",
            "exit-1",
            true,
            now + Duration::from_secs(92)
        ));
        version.route_selection_gen += 2;
        assert!(
            window
                .consume(version, now + Duration::from_secs(93))
                .is_none()
        );
    }

    #[test]
    fn single_exit_repeated_suspect_escalates_after_min_gap_and_propagates_stale_hint() {
        let mut window = Incidents::default();
        let version = TopologyVersion::default();
        let now = Instant::now();
        // First inconclusive hit on a single exit must not immediately force cross-cloud.
        assert!(!window.observe_detailed(version, "cloud-a", "exit-1", false, true, None, now));
        // Rapid back-to-back retry under the 10s gap still holds.
        assert!(!window.observe_detailed(
            version,
            "cloud-a",
            "exit-1",
            false,
            true,
            None,
            now + Duration::from_secs(5),
        ));
        // Sustained recurrence on the same single exit after >= 10s escalates to cross-cloud.
        assert!(window.observe_detailed(
            version,
            "cloud-a",
            "exit-1",
            false,
            true,
            None,
            now + Duration::from_secs(11),
        ));
        let request = window
            .consume(version, now + Duration::from_secs(11))
            .unwrap();
        assert_eq!(request.cloud_id, "cloud-a");
        assert_eq!(request.node_id, "exit-1");
        assert!(request.stale_suspected_at.is_none());

        // Separate cloud with confirmed stale-tunnel suspect propagates timestamp cleanly.
        let stale_at = now + Duration::from_secs(15);
        assert!(window.observe_detailed(
            version,
            "cloud-b",
            "exit-1",
            true,
            false,
            Some(stale_at),
            stale_at,
        ));
        let stale_req = window.consume(version, stale_at).unwrap();
        assert_eq!(stale_req.cloud_id, "cloud-b");
        assert_eq!(stale_req.stale_suspected_at, Some(stale_at));

        // After cloud-a review finishes, a single new hit on cloud-a must NOT immediately escalate
        // because the previous first-hit anchor was removed on escalation.
        let mut next_window = Incidents::default();
        assert!(!next_window.observe_detailed(version, "cloud-a", "exit-1", false, true, None, now));
        assert!(next_window.observe_detailed(
            version,
            "cloud-a",
            "exit-1",
            false,
            true,
            None,
            now + Duration::from_secs(11),
        ));
        let _ = next_window.consume(version, now + Duration::from_secs(11));
        next_window.reviewing = None;
        assert!(!next_window.observe_detailed(
            version,
            "cloud-a",
            "exit-1",
            false,
            true,
            None,
            now + Duration::from_secs(25),
        ));

        // Route selection generation bump (front/cloud/exit switch) clears stale single-exit
        // suspects so the newly selected route does not escalate on its very first hit.
        let mut switched_version = version;
        switched_version.route_selection_gen += 1;
        assert!(!next_window.observe_detailed(
            switched_version,
            "cloud-a",
            "exit-1",
            false,
            true,
            None,
            now + Duration::from_secs(40),
        ));
    }

    #[test]
    fn selector_uncertainty_belongs_to_one_live_session_not_one_selection_generation() {
        let runtime = ChainRuntime::default();
        runtime.mark_selector_write(10, "cloud-b");
        runtime.resolve_selector(10, "cloud-c");
        assert_eq!(runtime.pending_selector(10).as_deref(), Some("cloud-b"));
        runtime.resolve_selector(10, "cloud-b");
        assert_eq!(runtime.pending_selector(10), None);
        runtime.mark_selector_write(10, "cloud-b");
        assert_eq!(runtime.pending_selector(11), None);
    }

    #[test]
    fn path_cooldowns_and_resets_do_not_spill_over() {
        let runtime = ChainRuntime::default();
        let before = Instant::now();
        runtime.cool_pair("front", "first");
        assert!(runtime.pair_cooling("front", "first"));
        assert!(!runtime.pair_cooling("front", "other"));
        assert!(!runtime.pair_cooling("other", "first"));
        runtime.mark_group_reset("first");
        assert!(runtime.was_reset("first", before));
        assert!(!runtime.was_reset("other", before));
    }

    #[test]
    fn latest_twenty_redacted_events_survive_restart() {
        let folder = std::env::temp_dir().join(format!(
            "catcloud-chain-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        std::fs::create_dir_all(&folder).unwrap();
        let runtime = ChainRuntime::default();
        for index in 0..22 {
            runtime.append_record(
                &folder,
                ChainAttributionRecord {
                    attribution_id: None,
                    sampled_at: index.to_string(),
                    version: Value::Null,
                    summary: Value::Null,
                    action: "hold".into(),
                    recovered: None,
                },
            );
        }
        let path = folder.join("chain-attributions.json");
        let records = read_records(&path);
        assert_eq!(records.len(), 20);
        assert_eq!(records.front().unwrap().sampled_at, "21");
        assert_eq!(records.back().unwrap().sampled_at, "2");
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(folder).unwrap();
    }

    #[test]
    fn sync_active_relay_selection_only_preserves_existing_samples_without_fabricating_latency() {
        let runtime = ChainRuntime::default();
        runtime.update_relay_selection(
            Some("Ali-HZ-Main".to_string()),
            false,
            true,
            &["Ali-HZ-Main".to_string(), "Ali-SH-Self".to_string()],
            Duration::from_secs(180),
        );
        let before_ts = runtime
            .relay
            .read()
            .unwrap()
            .as_ref()
            .and_then(|s| s.samples_sampled_at);
        runtime.sync_active_relay_selection_only("Ali-SH-Self".to_string(), false);
        let guard = runtime.relay.read().unwrap();
        let snap = guard.as_ref().unwrap();
        assert_eq!(snap.active_relay.as_deref(), Some("Ali-SH-Self"));
        assert!(!snap.pinned_single_relay);
        assert!(!snap.degraded_direct);
        assert_eq!(snap.samples_sampled_at, before_ts);
        let sh = snap.samples.iter().find(|s| s.name == "Ali-SH-Self").unwrap();
        assert_eq!(
            sh.delay_ms, None,
            "narrow selection sync must NOT synthesize fake Some(1) latency on previously failed sample"
        );
        assert!(sh.e2e_blackhole);
    }

    #[test]
    fn in_flight_cloud_review_is_not_clobbered_by_second_cloud_and_finish_is_target_bound() {
        let runtime = ChainRuntime::default();
        let ver = TopologyVersion {
            core_session_id: 1,
            topology_gen: 1,
            route_selection_gen: 1,
        };
        let now = Instant::now();

        // Cloud A requests stale-mux review and is consumed into `reviewing`.
        assert!(runtime.observe_cloud_incident(ver, "cloud-a", "exit-a", true, false, Some(now)));
        let req_a = runtime.take_cross_cloud_request(ver).expect("cloud-a request");
        assert_eq!(req_a.cloud_id, "cloud-a");
        assert!(runtime.cloud_review_pending(ver, "cloud-a"));

        // While cloud A is still reviewing (deferred retry), cloud B submits a request on the
        // same TopologyVersion (immediate wake may be debounced by 3s `last_forced`, yet cloud B
        // is still queued): `take_cross_cloud_request` MUST NOT overwrite cloud A's reviewing
        // slot, and cloud B's request stays queued for later!
        let _ = runtime.observe_cloud_incident(ver, "cloud-b", "exit-b", true, false, Some(now));
        assert!(runtime.cloud_review_pending(ver, "cloud-b"));
        assert!(
            runtime.take_cross_cloud_request(ver).is_none(),
            "second cloud MUST NOT overwrite in-flight cloud A review"
        );
        assert!(runtime.cloud_review_pending(ver, "cloud-a"));

        // Finishing with mismatched target ("cloud-b") MUST NOT clear or grant clearance to cloud A!
        assert_eq!(
            runtime.finish_cloud_review_for_target(ver, "cloud-b", "exit-b", 1, 0, true, false),
            FinishCloudReviewResult::Settled {
                stale_cleared: false,
                replay_parked: false,
                shared_requeued: false,
            }
        );
        assert!(runtime.cloud_review_pending(ver, "cloud-a"));
        assert!(!runtime.stale_review_already_cleared(ver, "cloud-a", "exit-a"));
        assert!(!runtime.stale_review_already_cleared(ver, "cloud-b", "exit-b"));

        // Finishing cloud A with `mark_healthy_cleared = false` (unverified Noop / timeout) MUST NOT
        // grant stale clearance, yet frees the slot so cloud B can now be consumed cleanly.
        assert_eq!(
            runtime.finish_cloud_review_for_target(
                ver,
                "cloud-a",
                "exit-a",
                req_a.stale_revision,
                req_a.shared_revision,
                false,
                false,
            ),
            FinishCloudReviewResult::Settled {
                stale_cleared: false,
                replay_parked: false,
                shared_requeued: false,
            }
        );
        assert!(!runtime.cloud_review_pending(ver, "cloud-a"));
        assert!(!runtime.stale_review_already_cleared(ver, "cloud-a", "exit-a"));

        let req_b = runtime
            .take_cross_cloud_request(ver)
            .expect("cloud-b now dequeues cleanly after cloud-a settles");
        assert_eq!(req_b.cloud_id, "cloud-b");
        assert_eq!(
            runtime.finish_cloud_review_for_target(
                ver,
                "cloud-b",
                "exit-b",
                req_b.stale_revision,
                req_b.shared_revision,
                true,
                false,
            ),
            FinishCloudReviewResult::Settled {
                stale_cleared: true,
                replay_parked: true,
                shared_requeued: false,
            }
        );
        assert!(runtime.stale_review_already_cleared(ver, "cloud-b", "exit-b"));
        assert!(!runtime.stale_review_already_cleared(ver, "cloud-a", "exit-a"));
    }

    #[test]
    fn same_cloud_distinct_exits_get_independent_fifo_reviews_and_midflight_stale_upgrade_requeues() {
        let runtime = ChainRuntime::default();
        let ver = TopologyVersion {
            core_session_id: 2,
            topology_gen: 1,
            route_selection_gen: 1,
        };
        let now = Instant::now();

        // 1. Exit-1 starts as a non-stale shared-cloud review (`stale_revision == 0`,
        //    `includes_shared_cloud_concern == true`), then receives a stale upgrade mid-flight:
        //    both `stale_revision` upgrades AND `includes_shared_cloud_concern` stays true!
        assert!(runtime.observe_cloud_incident(ver, "cloud-a", "exit-1", true, false, None));
        let req_1_weak = runtime.take_cross_cloud_request(ver).expect("exit-1 active");
        assert_eq!(req_1_weak.stale_revision, 0);
        assert!(req_1_weak.includes_shared_cloud_concern);
        let _ = runtime.observe_cloud_incident(ver, "cloud-a", "exit-1", true, false, Some(now));
        let refreshed = runtime
            .refresh_reviewing_target(ver, &req_1_weak)
            .expect("upgraded target still active");
        assert!(refreshed.stale_suspected_at.is_some());
        assert!(refreshed.stale_revision > req_1_weak.stale_revision);
        assert!(
            refreshed.includes_shared_cloud_concern,
            "upgrading a shared-cloud request with stale hint MUST preserve shared scope"
        );

        // 2. Sibling exit-2 on the SAME cloud-a queues behind exit-1, AND a later distinct cloud-c
        //    MUST enqueue FIFO behind exit-2 (never jumping ahead via an empty primary slot!).
        let _ = runtime.observe_cloud_incident(ver, "cloud-a", "exit-2", true, false, Some(now));
        let _ = runtime.observe_cloud_incident(ver, "cloud-c", "exit-3", true, false, Some(now));
        assert!(runtime.cloud_review_pending_for_target(ver, "cloud-a", "exit-2"));
        assert!(runtime.cloud_review_pending_for_target(ver, "cloud-c", "exit-3"));

        // Finishing exit-1 with the stale weaker `rev=0` MUST re-queue upgraded exit-1 at front.
        assert_eq!(
            runtime.finish_cloud_review_for_target(
                ver,
                "cloud-a",
                "exit-1",
                req_1_weak.stale_revision,
                req_1_weak.shared_revision,
                true,
                false,
            ),
            FinishCloudReviewResult::UpgradedRequeued
        );
        assert!(!runtime.stale_review_already_cleared(ver, "cloud-a", "exit-1"));

        // Dequeue order: upgraded exit-1 -> exit-2 -> cloud-c exit-3 (strict FIFO fairness!).
        let req_1_upgraded = runtime.take_cross_cloud_request(ver).expect("upgraded exit-1 first");
        assert_eq!((req_1_upgraded.cloud_id.as_str(), req_1_upgraded.node_id.as_str()), ("cloud-a", "exit-1"));
        assert_eq!(req_1_upgraded.stale_revision, refreshed.stale_revision);
        assert_eq!(
            runtime.finish_cloud_review_for_target(
                ver,
                "cloud-a",
                "exit-1",
                req_1_upgraded.stale_revision,
                req_1_upgraded.shared_revision,
                true,
                false,
            ),
            FinishCloudReviewResult::Settled {
                stale_cleared: true,
                replay_parked: true,
                shared_requeued: false,
            }
        );
        assert!(runtime.stale_review_already_cleared(ver, "cloud-a", "exit-1"));

        // 3. Even while sibling exit-2 is still queued on cloud-a with a pure per-exit stale
        //    review, already-cleared exit-1 MUST NOT be blocked from replaying its failover!
        assert!(
            !runtime.cloud_review_blocking_target(ver, "cloud-a", "exit-1", true),
            "already-cleared exit-1 must NOT be blocked by sibling per-exit stale queue"
        );
        // However, if a NEW shared non-stale cloud-a outage observation coalesces onto exit-2,
        // `includes_shared_cloud_concern` MUST flip true and block even already-cleared exit-1!
        let _ = runtime.observe_cloud_incident(ver, "cloud-a", "exit-4", true, false, None);
        assert!(
            runtime.cloud_review_blocking_target(ver, "cloud-a", "exit-1", true),
            "coalesced shared non-stale cloud observation MUST restore shared blocking scope"
        );

        let req_2 = runtime.take_cross_cloud_request(ver).expect("exit-2 before later cloud-c");
        assert_eq!((req_2.cloud_id.as_str(), req_2.node_id.as_str()), ("cloud-a", "exit-2"));
        assert!(req_2.includes_shared_cloud_concern);
        assert!(req_2.shared_revision > 0);
        assert_eq!(
            runtime.finish_cloud_review_for_target(
                ver,
                "cloud-a",
                "exit-2",
                req_2.stale_revision,
                req_2.shared_revision,
                true,
                false,
            ),
            FinishCloudReviewResult::Settled {
                stale_cleared: true,
                replay_parked: true,
                shared_requeued: false,
            }
        );

        let req_3 = runtime.take_cross_cloud_request(ver).expect("cloud-c exit-3 last");
        assert_eq!((req_3.cloud_id.as_str(), req_3.node_id.as_str()), ("cloud-c", "exit-3"));
        assert_eq!(
            runtime.finish_cloud_review_for_target(
                ver,
                "cloud-c",
                "exit-3",
                req_3.stale_revision,
                req_3.shared_revision,
                true,
                false,
            ),
            FinishCloudReviewResult::Settled {
                stale_cleared: true,
                replay_parked: true,
                shared_requeued: false,
            }
        );
        assert!(!runtime.has_queued_cross_cloud_request(ver));

        // 4. Regression for R5 P1-1 & orthogonal dual-clock invariants:
        //    (a) Even if the original enqueue `at` exceeded 90s while a weaker `rev=0` review was
        //        deferred, `finish_cloud_review_for_target(..., 0, 1, true, false)` MUST NEVER certify
        //        clearance for a newer `rev=5` upgrade; the upgraded stale target is requeued and
        //        remains consumable even though `old_at` aged past 90s, while the expired shared
        //        concern is NOT artificially extended by the stale upgrade!
        {
            let mut guard = runtime.incidents.lock().unwrap();
            let old_at = Instant::now() - Duration::from_secs(95);
            guard.reviewing = Some((
                ver,
                old_at,
                CrossCloudTarget {
                    cloud_id: "cloud-z".into(),
                    node_id: "exit-z".into(),
                    request_seq: 0,
                    stale_suspected_at: Some(Instant::now()),
                    stale_revision: 5,
                    includes_shared_cloud_concern: true,
                    shared_revision: 1,
                    confirmed_domestic_cloud: false,
                    repeat_only_origin: false,
                    attribution_ids: Vec::new(),
                },
            ));
        }
        assert!(
            !runtime.cloud_review_blocking_target(ver, "cloud-z", "exit-other", true),
            "expired shared concern must NOT be artificially extended by a newer stale upgrade"
        );
        assert!(
            runtime.cloud_review_pending_for_target(ver, "cloud-z", "exit-z"),
            "fresh stale upgrade must remain pending even after original enqueue clock expired"
        );
        assert_eq!(
            runtime.finish_cloud_review_for_target(ver, "cloud-z", "exit-z", 0, 1, true, false),
            FinishCloudReviewResult::UpgradedRequeued
        );
        assert!(!runtime.stale_review_already_cleared(ver, "cloud-z", "exit-z"));
        let requeued_z = runtime
            .take_cross_cloud_request(ver)
            .expect("requeued upgraded stale target must be consumable");
        assert_eq!(requeued_z.stale_revision, 5);
        assert_eq!(
            runtime.finish_cloud_review_for_target(ver, "cloud-z", "exit-z", 5, 1, true, false),
            FinishCloudReviewResult::Settled {
                stale_cleared: true,
                replay_parked: true,
                shared_requeued: false,
            }
        );

        //    (b) R6 B (P1): When stale aged past 90s while a FRESH shared concern (`shared_rev=2`)
        //        is still inside 90s:
        //        - `refresh_reviewing_target` refuses to resume the expired stale review;
        //        - Retiring it (`preserve_unverified_shared=true` OR `verified_shared_rev < 2`)
        //          NEVER certifies expired stale, yet re-queues the stripped pure-shared concern
        //          at front (`shared_requeued=true`) keeping sibling exits protected!
        let expired_stale_target = CrossCloudTarget {
            cloud_id: "cloud-y".into(),
            node_id: "exit-y".into(),
            request_seq: 0,
            stale_suspected_at: Some(Instant::now() - Duration::from_secs(95)),
            stale_revision: 7,
            includes_shared_cloud_concern: true,
            shared_revision: 2,
            confirmed_domestic_cloud: false,
            repeat_only_origin: false,
            attribution_ids: Vec::new(),
        };
        {
            let mut guard = runtime.incidents.lock().unwrap();
            guard.reviewing = Some((ver, Instant::now(), expired_stale_target.clone()));
        }
        assert!(
            runtime.cloud_review_blocking_target(ver, "cloud-y", "exit-other", true),
            "fresh shared concern remains blocking"
        );
        assert!(
            runtime
                .refresh_reviewing_target(ver, &expired_stale_target)
                .is_none(),
            "expired stale target must NOT be resumed by refresh_reviewing_target"
        );
        assert_eq!(
            runtime.finish_cloud_review_for_target(ver, "cloud-y", "exit-y", 7, 2, false, true),
            FinishCloudReviewResult::Settled {
                stale_cleared: false,
                replay_parked: false,
                shared_requeued: true,
            },
            "retiring expired stale must strip stale yet preserve alive unverified shared concern"
        );
        assert!(!runtime.stale_review_already_cleared(ver, "cloud-y", "exit-y"));
        assert!(
            runtime.cloud_review_blocking_target(ver, "cloud-y", "exit-other", true),
            "sibling exit MUST stay protected after expired stale is stripped into pure-shared"
        );

        //    (c) R6 A (P1): Pure-shared review dequeues with `stale_suspected_at == None`;
        //        completing it healthy returns `stale_cleared=false, replay_parked=true` (replays
        //        owner's parked hit without forging `cleared_stale_reviews`!) and releases sibling.
        let req_y_shared = runtime
            .take_cross_cloud_request(ver)
            .expect("stripped pure-shared concern dequeues cleanly");
        assert!(req_y_shared.stale_suspected_at.is_none());
        assert_eq!(req_y_shared.stale_revision, 0);
        assert!(req_y_shared.includes_shared_cloud_concern);
        assert_eq!(req_y_shared.shared_revision, 2);
        assert_eq!(
            runtime.finish_cloud_review_for_target(ver, "cloud-y", "exit-y", 0, 2, true, false),
            FinishCloudReviewResult::Settled {
                stale_cleared: false,
                replay_parked: true,
                shared_requeued: false,
            }
        );
        assert!(
            !runtime.stale_review_already_cleared(ver, "cloud-y", "exit-y"),
            "pure-shared clearance must NEVER write cleared_stale_reviews"
        );
        assert!(
            !runtime.cloud_review_blocking_target(ver, "cloud-y", "exit-other", true),
            "sibling exit released after pure-shared concern settles"
        );
    }

    #[test]
    fn clear_relay_blackhole_sample_clears_throughput_collapsed_and_pending_plan_merges_same_session() {
        let runtime = ChainRuntime::default();
        // 1. Seed a low-RTT throughput_collapsed sample alongside another relay's collapsed sample.
        {
            let mut health = runtime.relay.write().unwrap();
            *health = Some(PreAccelLiveHealthSnapshot {
                sampled_at: Utc::now().to_rfc3339(),
                selection_updated_at: Some(Instant::now()),
                samples_sampled_at: Some(Instant::now()),
                pinned_single_relay: false,
                active_relay: Some("Relay-A".to_string()),
                degraded_direct: false,
                samples: vec![
                    RelaySample {
                        name: "Relay-A".to_string(),
                        delay_ms: Some(20),
                        throughput_degraded: true,
                        throughput_collapsed: true,
                        e2e_blackhole: false,
                        probe_unknown: false,
                    },
                    RelaySample {
                        name: "Relay-B".to_string(),
                        delay_ms: Some(25),
                        throughput_degraded: true,
                        throughput_collapsed: true,
                        e2e_blackhole: false,
                        probe_unknown: false,
                    },
                ],
            });
        }
        runtime.clear_relay_blackhole_sample("Relay-A");
        let guidance = runtime
            .live_preaccel_relay_guidance(Duration::from_secs(600))
            .expect("guidance");
        assert!(
            !guidance.hard_unhealthy_relay_names.contains("Relay-A"),
            "clear_relay_blackhole_sample must clear throughput_collapsed for the edited relay"
        );
        assert!(
            guidance.hard_unhealthy_relay_names.contains("Relay-B"),
            "clear_relay_blackhole_sample must preserve other relays' collapsed samples"
        );

        // 2. Overlapping same-session PendingSelectorPlan preserves each inhibition's ORIGINAL
        //    expected_target (never rebinding it to the newer target) AND resolves same-relay
        //    hard-vs-grace conflicts in favor of the latest attempt!
        let (a1, sup1) = runtime.mark_selector_write_with_plan(
            7,
            "Relay-B",
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: 0,
                inhibitions: vec![PendingSelectorInhibit {
                    attempt_id: 0,
                    expected_target: "Relay-B".into(),
                    departed_relay_name: "Relay-A".into(),
                    entry_key: "exit:443".into(),
                    relay_dial_keys: vec!["rA@fp1".into()],
                    recorded_at: Instant::now(),
                }],
                pending_quarantines: Vec::new(),
                owned_graces: vec![
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-A".into(),
                        grace_id: 101,
                        is_soft_degraded_failover: true,
                        dial_fingerprint: Some("fp-a".into()),
                    },
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-TurnedHard".into(),
                        grace_id: 109,
                        is_soft_degraded_failover: true,
                        dial_fingerprint: Some("fp-th".into()),
                    },
                ],
                hard_drain_entries: vec![
                    PendingHardDrainEntry {
                        relay_name: "Relay-OldHard".into(),
                        was_active_before: true,
                        observed_at: Instant::now(),
                        dial_fingerprint: Some("fp-old".into()),
                    },
                    PendingHardDrainEntry {
                        relay_name: "Relay-NowSmooth".into(),
                        was_active_before: false,
                        observed_at: Instant::now(),
                        dial_fingerprint: Some("fp-sm".into()),
                    },
                ],
                restore_prior_direct: RestorePriorDirectKind::GuardOuterDirect,
                owed_direct_teardown: true,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        assert!(sup1.is_empty());
        let (a2, sup2) = runtime.mark_selector_write_with_plan(
            7,
            "PREACCEL_FALLBACK",
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: 0,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: vec![OwnedPendingGrace {
                    departed_relay_name: "Relay-NowSmooth".into(),
                    grace_id: 202,
                    is_soft_degraded_failover: false,
                    dial_fingerprint: Some("fp-sm".into()),
                }],
                hard_drain_entries: vec![PendingHardDrainEntry {
                    relay_name: "Relay-TurnedHard".into(),
                    was_active_before: true,
                    observed_at: Instant::now(),
                    dial_fingerprint: Some("fp-th".into()),
                }],
                restore_prior_direct: RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(Instant::now()),
            },
        );
        assert!(a2 > a1);
        assert_eq!(
            sup2,
            vec![109],
            "newer hard classification must return superseded prior grace_id for immediate revocation"
        );
        assert!(
            runtime
                .resolve_selector_attempt(7, "PREACCEL_FALLBACK", a1)
                .is_none(),
            "stale attempt_id must not consume newer attempt's plan"
        );
        let merged = runtime
            .resolve_selector_attempt(7, "PREACCEL_FALLBACK", a2)
            .expect("exact attempt_id consumes merged plan");
        assert_eq!(merged.origin, PendingSelectorOrigin::CtrlReload);
        assert_eq!(merged.restore_prior_direct, RestorePriorDirectKind::GuardOuterDirect);
        assert_eq!(merged.inhibitions.len(), 1);
        assert_eq!(
            merged.inhibitions[0].expected_target, "Relay-B",
            "prior inhibition MUST stay bound to its original target, never rebound to PREACCEL_FALLBACK"
        );
        assert_eq!(merged.inhibitions[0].departed_relay_name, "Relay-A");
        assert_eq!(merged.owned_graces.len(), 2);
        assert!(merged.owned_graces.iter().any(|g| g.grace_id == 101 && g.is_soft_degraded_failover));
        assert!(merged.owned_graces.iter().any(|g| g.grace_id == 202 && !g.is_soft_degraded_failover));
        assert!(
            !merged.owned_graces.iter().any(|g| g.grace_id == 109),
            "superseded grace must be stripped from merged plan"
        );
        assert!(merged.hard_drain_entries.iter().any(|h| h.relay_name == "Relay-OldHard" && h.was_active_before));
        assert!(merged.hard_drain_entries.iter().any(|h| h.relay_name == "Relay-TurnedHard" && h.was_active_before));
        assert!(
            !merged.hard_drain_entries.iter().any(|h| h.relay_name == "Relay-NowSmooth"),
            "newer smooth grace classification must strip stale older hard candidate for the same relay"
        );
        // 3. Requeue preserves unsettled plan ONLY when slot is empty.
        assert!(merged.owed_direct_teardown, "GuardOuterDirect debt MUST survive CtrlReload merge");
        assert!(runtime.requeue_selector_plan_if_empty(7, "PREACCEL_FALLBACK", merged.clone()));
        assert!(!runtime.requeue_selector_plan_if_empty(7, "PREACCEL_FALLBACK", merged));

        // 4. Unreadable pending selector hits 3-attempt bound and frees slot without losing debt!
        assert!(runtime
            .advance_unreadable_pending_selector_attempt(
                7,
                "PREACCEL_FALLBACK",
                3,
                Duration::from_secs(180),
            )
            .is_none());
        assert!(runtime
            .advance_unreadable_pending_selector_attempt(
                7,
                "PREACCEL_FALLBACK",
                3,
                Duration::from_secs(180),
            )
            .is_none());
        let released = runtime
            .advance_unreadable_pending_selector_attempt(
                7,
                "PREACCEL_FALLBACK",
                3,
                Duration::from_secs(180),
            )
            .expect("3rd unreadable attempt must release pending_selector slot");
        assert!(runtime.pending_selector(7).is_none());
        assert!(released.owed_direct_teardown);

        // 5. Independent deferred hard-drain debt slot does NOT occupy `pending_selector`.
        runtime.enqueue_deferred_hard_drain_debt(7, released.hard_drain_entries, 1);
        assert!(runtime.pending_selector(7).is_none());
        let (debt_entries, debt_retry) = runtime
            .take_deferred_hard_drain_debt(7)
            .expect("independent debt slot must yield queued entries");
        assert_eq!(debt_retry, 1);
        assert_eq!(debt_entries.len(), 2);

        // 6. Cross-fingerprint same-name hard merge MUST NOT inherit `was_active_before` across
        //    endpoint generations!
        let _ = runtime.mark_selector_write_with_plan(
            8,
            "Relay-New",
            PendingSelectorPlan {
                hard_drain_entries: vec![PendingHardDrainEntry {
                    relay_name: "Relay-SharedName".into(),
                    was_active_before: true,
                    observed_at: Instant::now() - Duration::from_secs(5),
                    dial_fingerprint: Some("fp-gen1".into()),
                }],
                ..Default::default()
            },
        );
        let (a_gen2, _) = runtime.mark_selector_write_with_plan(
            8,
            "Relay-New",
            PendingSelectorPlan {
                hard_drain_entries: vec![PendingHardDrainEntry {
                    relay_name: "Relay-SharedName".into(),
                    was_active_before: false,
                    observed_at: Instant::now(),
                    dial_fingerprint: Some("fp-gen2".into()),
                }],
                ..Default::default()
            },
        );
        let gen2_plan = runtime
            .resolve_selector_attempt(8, "Relay-New", a_gen2)
            .expect("resolve gen2 plan");
        assert!(
            !gen2_plan.hard_drain_entries[0].was_active_before,
            "old endpoint generation's `was_active_before` MUST NOT leak into new fingerprint"
        );

        // 7. Shared `health_publish_epoch` advances atomically inside `relay.write()` on runtime
        //    selection/blackhole updates AND `high_latency_relay_names` captures `>= 120ms` samples.
        let shared_ep = Arc::new(AtomicU64::new(1));
        let rt_ep = ChainRuntime::with_health_epoch(Arc::clone(&shared_ep));
        let ep0 = shared_ep.load(Ordering::SeqCst);
        rt_ep.update_relay_selection(
            Some("Relay-B".into()),
            false,
            true,
            &["Relay-A".into()],
            Duration::from_secs(180),
        );
        assert!(shared_ep.load(Ordering::SeqCst) > ep0);
        let ep1 = shared_ep.load(Ordering::SeqCst);
        rt_ep.clear_relay_blackhole_sample("Relay-A");
        assert!(shared_ep.load(Ordering::SeqCst) > ep1);
        // 4. Inner fallback DIRECT must NOT whitewash degraded_direct to false.
        let snap = PreAccelGuardSnapshot {
            select_target: catcloud_core::preaccel::generator::PREACCEL_FALLBACK_GROUP.into(),
            effective_relay_name: None,
            fallback_group_now: None,
            samples: Vec::new(),
        };
        runtime.update_relay_health_with_unknown_and_direct(&snap, &HashSet::new(), true);
        assert!(runtime.last_known_degraded_direct());

        // R7 regressions (P1-2, B1, P2-E):
        // 8. Transitional `session == 0` queries MUST NOT evaporate active session's pending
        //    selector, deferred hard-drain debt, or persistent owed degraded-DIRECT teardown!
        let rt_r7 = ChainRuntime::default();
        rt_r7.mark_owed_degraded_direct_teardown(12);
        assert!(rt_r7.has_owed_degraded_direct_teardown(12));
        assert!(
            !rt_r7.has_owed_degraded_direct_teardown(0),
            "transitional session 0 must return false without clearing session 12's DIRECT debt"
        );
        assert!(
            rt_r7.has_owed_degraded_direct_teardown(12),
            "session 12's persistent DIRECT debt must survive transitional session 0 read"
        );
        let _ = rt_r7.mark_selector_write_with_plan(
            12,
            "Relay-Target",
            PendingSelectorPlan {
                hard_drain_entries: vec![PendingHardDrainEntry {
                    relay_name: "Relay-NoFp".into(),
                    was_active_before: true,
                    observed_at: Instant::now() - Duration::from_secs(3),
                    dial_fingerprint: None,
                }],
                ..Default::default()
            },
        );
        rt_r7.enqueue_deferred_hard_drain_debt(
            12,
            vec![PendingHardDrainEntry {
                relay_name: "Relay-Debt".into(),
                was_active_before: true,
                observed_at: Instant::now(),
                dial_fingerprint: Some("fp-debt".into()),
            }],
            0,
        );
        assert!(rt_r7.pending_selector(0).is_none());
        assert!(rt_r7.take_deferred_hard_drain_debt(0).is_none());
        assert_eq!(
            rt_r7.pending_selector(12).as_deref(),
            Some("Relay-Target"),
            "session 0 peek must NEVER wipe session 12's pending_selector"
        );
        assert!(
            rt_r7.take_deferred_hard_drain_debt(12).is_some(),
            "session 0 take must NEVER wipe session 12's deferred_hard_drain_debt"
        );

        // 9. Missing (`None`) dial fingerprints MUST NOT merge or inherit `was_active_before`!
        let (a_nofp, _) = rt_r7.mark_selector_write_with_plan(
            12,
            "Relay-Target",
            PendingSelectorPlan {
                hard_drain_entries: vec![PendingHardDrainEntry {
                    relay_name: "Relay-NoFp".into(),
                    was_active_before: false,
                    observed_at: Instant::now(),
                    dial_fingerprint: None,
                }],
                ..Default::default()
            },
        );
        let nofp_plan = rt_r7
            .resolve_selector_attempt(12, "Relay-Target", a_nofp)
            .expect("resolve nofp plan");
        assert!(
            !nofp_plan.hard_drain_entries[0].was_active_before,
            "None/None fingerprints MUST NOT inherit prior `was_active_before` without non-empty identity proof"
        );
        rt_r7.clear_owed_degraded_direct_teardown(12);
        assert!(!rt_r7.has_owed_degraded_direct_teardown(12));

        // R8 regressions (P1-2 + P1-3):
        // 10. Monotonic `active_core_session_floor` blocks late callbacks from older sessions AND
        //     transitional `session == 0` writes from overwriting or clearing newer session slots;
        //     `clear_owed_degraded_direct_teardown(0)` is strictly a no-op!
        let rt_r8 = ChainRuntime::default();
        rt_r8.advance_core_session_floor(20);
        rt_r8.mark_owed_degraded_direct_teardown(20);
        rt_r8.clear_owed_degraded_direct_teardown(0);
        assert!(
            rt_r8.has_owed_degraded_direct_teardown(20),
            "clear_owed_degraded_direct_teardown(0) must be a no-op, never wiping active session 20"
        );
        rt_r8.enqueue_deferred_hard_drain_debt(
            20,
            vec![PendingHardDrainEntry {
                relay_name: "Relay-NewSession".into(),
                was_active_before: true,
                observed_at: Instant::now(),
                dial_fingerprint: Some("fp-20".into()),
            }],
            0,
        );
        let (a20, _) = rt_r8.mark_selector_write_with_plan(
            20,
            "Relay-S20",
            PendingSelectorPlan::default(),
        );
        assert!(a20 > 0);
        rt_r8.record_emergency_pinned_backup(20, "Pin-S20".into(), "Old-S20".into());

        // Late callbacks from superseded session 19 or transitional session 0 MUST fail closed
        // without touching session 20's pending_selector, deferred debt, DIRECT debt, or pin!
        rt_r8.enqueue_deferred_hard_drain_debt(
            19,
            vec![PendingHardDrainEntry {
                relay_name: "Relay-Stale19".into(),
                was_active_before: true,
                observed_at: Instant::now(),
                dial_fingerprint: Some("fp-19".into()),
            }],
            0,
        );
        let (a0, rej0) = rt_r8.mark_selector_write_with_plan(
            0,
            "Relay-Zero",
            PendingSelectorPlan {
                owned_graces: vec![OwnedPendingGrace {
                    departed_relay_name: "R".into(),
                    grace_id: 777,
                    is_soft_degraded_failover: true,
                    dial_fingerprint: None,
                }],
                ..Default::default()
            },
        );
        assert_eq!(a0, 0);
        assert_eq!(rej0, vec![777]);
        let (a19, rej19) = rt_r8.mark_selector_write_with_plan(
            19,
            "Relay-Stale19",
            PendingSelectorPlan {
                owned_graces: vec![OwnedPendingGrace {
                    departed_relay_name: "R".into(),
                    grace_id: 888,
                    is_soft_degraded_failover: true,
                    dial_fingerprint: None,
                }],
                ..Default::default()
            },
        );
        assert_eq!(a19, 0);
        assert_eq!(rej19, vec![888]);
        assert!(rt_r8.pending_selector(19).is_none());
        assert!(rt_r8.take_deferred_hard_drain_debt(19).is_none());
        assert!(!rt_r8.has_owed_degraded_direct_teardown(19));
        rt_r8.record_emergency_pinned_backup(19, "Pin-Stale19".into(), "Old".into());
        assert!(rt_r8.peek_emergency_pinned_backup(19).is_none());

        // Session 20's state remains 100% intact!
        assert_eq!(rt_r8.pending_selector(20).as_deref(), Some("Relay-S20"));
        assert!(rt_r8.has_owed_degraded_direct_teardown(20));
        assert_eq!(
            rt_r8.peek_emergency_pinned_backup(20),
            Some(("Pin-S20".into(), "Old-S20".into()))
        );
        let (d20, _) = rt_r8
            .take_deferred_hard_drain_debt(20)
            .expect("session 20 debt preserved");
        assert_eq!(d20.len(), 1);
        assert_eq!(d20[0].relay_name, "Relay-NewSession");
        rt_r8.clear_all_owed_degraded_direct_teardown();
        assert!(!rt_r8.has_owed_degraded_direct_teardown(20));

        // R9: Delayed pin-clear carrying an earlier session (or 0) MUST NOT clear debt recorded
        // by a newer core session (`stored > max_session`), while `max_session >= stored` clears it.
        rt_r8.advance_core_session_floor(21);
        rt_r8.mark_owed_degraded_direct_teardown(21);
        rt_r8.clear_owed_degraded_direct_teardown_up_to(0);
        rt_r8.clear_owed_degraded_direct_teardown_up_to(20);
        assert!(
            rt_r8.has_owed_degraded_direct_teardown(21),
            "delayed clear_pin from session 0 or 20 MUST NOT wipe session 21's DIRECT teardown debt"
        );
        rt_r8.clear_owed_degraded_direct_teardown_up_to(21);
        assert!(
            !rt_r8.has_owed_degraded_direct_teardown(21),
            "clear_pin from session 21 MUST clear session 21's DIRECT teardown debt"
        );
        // `requeue_selector_plan_if_empty` rejects stale session inside lock even when slot is empty.
        assert!(
            !rt_r8.requeue_selector_plan_if_empty(20, "Relay-Stale20", PendingSelectorPlan::default()),
            "stale session 20 MUST NOT requeue into empty slot once floor advanced to 21"
        );
    }

    #[test]
    fn pending_selector_inhibit_handoff_uses_unified_240s_window_and_dedups_by_dial_keys() {
        assert_eq!(PENDING_SELECTOR_INHIBIT_WINDOW, Duration::from_secs(240));
        let now = Instant::now();
        let t_150s = now
            .checked_sub(Duration::from_secs(150))
            .expect("monotonic clock uptime >= 150s");
        let t_245s = now
            .checked_sub(PENDING_SELECTOR_INHIBIT_WINDOW + Duration::from_secs(5))
            .expect("monotonic clock uptime >= 245s");

        let runtime = ChainRuntime::default();
        let (a1, _) = runtime.mark_selector_write_with_plan(
            15,
            "Ali-HZ-443",
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: 4,
                inhibitions: vec![
                    PendingSelectorInhibit {
                        attempt_id: 0,
                        expected_target: "Ali-HZ-443".into(),
                        departed_relay_name: "Ali-SH-443".into(),
                        entry_key: crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY
                            .to_string(),
                        relay_dial_keys: vec!["relay-sh@fp1".into()],
                        recorded_at: t_150s,
                    },
                    // Same attempt/target/entry_key with distinct relay_dial_keys MUST be preserved.
                    PendingSelectorInhibit {
                        attempt_id: 0,
                        expected_target: "Ali-HZ-443".into(),
                        departed_relay_name: "Ali-BJ-443".into(),
                        entry_key: crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY
                            .to_string(),
                        relay_dial_keys: vec!["relay-bj@fp2".into()],
                        recorded_at: t_150s,
                    },
                    // Exact 4-tuple duplicate MUST deduplicate cleanly during handoff.
                    PendingSelectorInhibit {
                        attempt_id: 0,
                        expected_target: "Ali-HZ-443".into(),
                        departed_relay_name: "Ali-SH-443".into(),
                        entry_key: crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY
                            .to_string(),
                        relay_dial_keys: vec!["relay-sh@fp1".into()],
                        recorded_at: t_150s,
                    },
                    // Expired beyond 240s MUST be dropped.
                    PendingSelectorInhibit {
                        attempt_id: 0,
                        expected_target: "Ali-HZ-443".into(),
                        departed_relay_name: "Ali-Old-443".into(),
                        entry_key: crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY
                            .to_string(),
                        relay_dial_keys: vec!["relay-old@fp3".into()],
                        recorded_at: t_245s,
                    },
                ],
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(t_150s),
            },
        );
        let (a2, _) = runtime.mark_selector_write_with_plan(
            15,
            "PREACCEL_FALLBACK",
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: 4,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: Vec::new(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct: RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(now),
            },
        );
        let merged = runtime
            .resolve_selector_attempt(15, "PREACCEL_FALLBACK", a2)
            .expect("same-session handoff must yield merged plan");
        assert_eq!(
            merged.inhibitions.len(),
            2,
            "150s inhibitions with distinct relay_dial_keys must survive 240s handoff while exact duplicates and >240s entries are dropped"
        );
        assert_eq!(merged.inhibitions[0].attempt_id, a1);
        assert_eq!(merged.inhibitions[0].expected_target, "Ali-HZ-443");
        assert_eq!(merged.inhibitions[0].departed_relay_name, "Ali-SH-443");
        assert_eq!(
            merged.inhibitions[0].entry_key,
            crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY
        );
        assert_eq!(merged.inhibitions[0].relay_dial_keys, vec!["relay-sh@fp1"]);
        assert_eq!(
            merged.inhibitions[0].recorded_at, t_150s,
            "handoff MUST preserve original recorded_at without refreshing timestamps"
        );
        assert_eq!(merged.inhibitions[1].attempt_id, a1);
        assert_eq!(merged.inhibitions[1].expected_target, "Ali-HZ-443");
        assert_eq!(merged.inhibitions[1].departed_relay_name, "Ali-BJ-443");
        assert_eq!(merged.inhibitions[1].relay_dial_keys, vec!["relay-bj@fp2"]);
        assert_eq!(merged.inhibitions[1].recorded_at, t_150s);

        // Crossing a newer manual high-watermark MUST still discard pre-manual inhibitions.
        let _ = runtime.mark_selector_write_with_plan(
            15,
            "Ali-HZ-443",
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: 4,
                inhibitions: vec![PendingSelectorInhibit {
                    attempt_id: 0,
                    expected_target: "Ali-HZ-443".into(),
                    departed_relay_name: "Ali-SH-443".into(),
                    entry_key: crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
                    relay_dial_keys: vec!["relay-sh@fp1".into()],
                    recorded_at: t_150s,
                }],
                ..Default::default()
            },
        );
        runtime.advance_manual_clear_seq(5);
        let (a_post_manual, _) = runtime.mark_selector_write_with_plan(
            15,
            "PREACCEL_FALLBACK",
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: 5,
                inhibitions: Vec::new(),
                ..Default::default()
            },
        );
        let post_manual = runtime
            .resolve_selector_attempt(15, "PREACCEL_FALLBACK", a_post_manual)
            .expect("resolve post-manual plan");
        assert!(
            post_manual.inhibitions.is_empty(),
            "inhibitions predating manual_clear_seq watermark MUST be discarded on handoff"
        );
    }

    #[test]
    fn stale_pre_manual_plan_rejected_without_corrupting_post_manual_slot() {
        let runtime = ChainRuntime::default();
        runtime.advance_manual_clear_seq(5);
        let now = Instant::now();

        let (post_attempt, post_sup) = runtime.mark_selector_write_with_plan(
            15,
            "Relay-PostManual",
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: 6,
                inhibitions: vec![PendingSelectorInhibit {
                    attempt_id: 0,
                    expected_target: "Relay-PostManual".into(),
                    departed_relay_name: "Relay-Old".into(),
                    entry_key: crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
                    relay_dial_keys: vec!["relay-old@fp-old".into()],
                    recorded_at: now,
                }],
                pending_quarantines: Vec::new(),
                owned_graces: vec![OwnedPendingGrace {
                    departed_relay_name: "Relay-Old".into(),
                    grace_id: 601,
                    is_soft_degraded_failover: true,
                    dial_fingerprint: Some("fp-old".into()),
                }],
                hard_drain_entries: vec![PendingHardDrainEntry {
                    relay_name: "Relay-Hard".into(),
                    was_active_before: true,
                    observed_at: now,
                    dial_fingerprint: Some("fp-hard".into()),
                }],
                restore_prior_direct: RestorePriorDirectKind::GuardOuterDirect,
                owed_direct_teardown: true,
                drain_retry_count: 0,
                created_at: Some(now),
            },
        );
        assert!(post_attempt > 0);
        assert!(post_sup.is_empty());

        // Late task carrying pre-manual `origin_ownership_seq = 3 < manual_wm = 5` MUST be
        // rejected with `attempt_id == 0`, return its own deduplicated non-zero grace IDs for
        // immediate revocation, and leave the post-manual `seq = 6` slot 100% untouched.
        let (stale_attempt, revoked_graces) = runtime.mark_selector_write_with_plan(
            15,
            "Relay-Stale",
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::CtrlReload,
                origin_ownership_seq: 3,
                inhibitions: vec![PendingSelectorInhibit {
                    attempt_id: 0,
                    expected_target: "Relay-Stale".into(),
                    departed_relay_name: "Relay-PreManual".into(),
                    entry_key: crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
                    relay_dial_keys: vec!["relay-pre@fp-pre".into()],
                    recorded_at: now,
                }],
                pending_quarantines: Vec::new(),
                owned_graces: vec![
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-PreA".into(),
                        grace_id: 301,
                        is_soft_degraded_failover: true,
                        dial_fingerprint: Some("fp-pre-a".into()),
                    },
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-PreZero".into(),
                        grace_id: 0,
                        is_soft_degraded_failover: true,
                        dial_fingerprint: None,
                    },
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-PreA-Dup".into(),
                        grace_id: 301,
                        is_soft_degraded_failover: true,
                        dial_fingerprint: Some("fp-pre-a".into()),
                    },
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-PreB".into(),
                        grace_id: 302,
                        is_soft_degraded_failover: false,
                        dial_fingerprint: Some("fp-pre-b".into()),
                    },
                ],
                hard_drain_entries: vec![PendingHardDrainEntry {
                    relay_name: "Relay-Old".into(),
                    was_active_before: true,
                    observed_at: now,
                    dial_fingerprint: Some("fp-old".into()),
                }],
                restore_prior_direct: RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(now),
            },
        );
        assert_eq!(stale_attempt, 0);
        assert_eq!(
            revoked_graces,
            vec![301, 302],
            "rejected stale plan must return its own deduplicated non-zero grace IDs only"
        );
        assert_eq!(
            runtime.pending_selector(15).as_deref(),
            Some("Relay-PostManual"),
            "rejected stale plan must NEVER overwrite slot target"
        );

        let intact = runtime
            .resolve_selector_attempt(15, "Relay-PostManual", post_attempt)
            .expect("post-manual slot must remain completely intact");
        assert_eq!(
            intact.origin_ownership_seq, 6,
            "post-manual origin_ownership_seq MUST stay 6 and NEVER be pulled down to 3"
        );
        assert_eq!(intact.attempt_id, post_attempt);
        assert_eq!(intact.origin, PendingSelectorOrigin::GuardSwitch);
        assert_eq!(intact.inhibitions.len(), 1);
        assert_eq!(intact.inhibitions[0].attempt_id, post_attempt);
        assert_eq!(intact.inhibitions[0].expected_target, "Relay-PostManual");
        assert_eq!(intact.inhibitions[0].departed_relay_name, "Relay-Old");
        assert_eq!(intact.inhibitions[0].relay_dial_keys, vec!["relay-old@fp-old"]);
        assert_eq!(intact.owned_graces.len(), 1);
        assert_eq!(intact.owned_graces[0].grace_id, 601);
        assert_eq!(intact.owned_graces[0].departed_relay_name, "Relay-Old");
        assert_eq!(intact.hard_drain_entries.len(), 1);
        assert_eq!(intact.hard_drain_entries[0].relay_name, "Relay-Hard");
        assert!(intact.hard_drain_entries[0].was_active_before);
        assert_eq!(
            intact.restore_prior_direct,
            RestorePriorDirectKind::GuardOuterDirect
        );
        assert!(intact.owed_direct_teardown);
    }

    #[test]
    fn stale_pre_manual_plan_rejected_on_empty_slot_without_writing() {
        let runtime = ChainRuntime::default();
        runtime.advance_manual_clear_seq(5);
        let now = Instant::now();

        let (attempt_id, revoked_graces) = runtime.mark_selector_write_with_plan(
            15,
            "Relay-StaleEmpty",
            PendingSelectorPlan {
                attempt_id: 0,
                origin: PendingSelectorOrigin::GuardSwitch,
                origin_ownership_seq: 3,
                inhibitions: vec![PendingSelectorInhibit {
                    attempt_id: 0,
                    expected_target: "Relay-StaleEmpty".into(),
                    departed_relay_name: "Relay-Old".into(),
                    entry_key: crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY.to_string(),
                    relay_dial_keys: vec!["relay-old@fp1".into()],
                    recorded_at: now,
                }],
                pending_quarantines: Vec::new(),
                owned_graces: vec![
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-OldA".into(),
                        grace_id: 401,
                        is_soft_degraded_failover: true,
                        dial_fingerprint: Some("fp-a".into()),
                    },
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-Zero".into(),
                        grace_id: 0,
                        is_soft_degraded_failover: false,
                        dial_fingerprint: None,
                    },
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-OldB".into(),
                        grace_id: 402,
                        is_soft_degraded_failover: false,
                        dial_fingerprint: Some("fp-b".into()),
                    },
                    OwnedPendingGrace {
                        departed_relay_name: "Relay-OldA-Dup".into(),
                        grace_id: 401,
                        is_soft_degraded_failover: true,
                        dial_fingerprint: Some("fp-a".into()),
                    },
                ],
                hard_drain_entries: vec![PendingHardDrainEntry {
                    relay_name: "Relay-OldHard".into(),
                    was_active_before: true,
                    observed_at: now,
                    dial_fingerprint: Some("fp-h".into()),
                }],
                restore_prior_direct: RestorePriorDirectKind::GuardOuterDirect,
                owed_direct_teardown: true,
                drain_retry_count: 0,
                created_at: Some(now),
            },
        );
        assert_eq!(attempt_id, 0);
        assert_eq!(
            revoked_graces,
            vec![401, 402],
            "stale pre-manual plan on empty slot must return its own deduplicated non-zero graces"
        );
        assert!(
            runtime.pending_selector(15).is_none(),
            "empty slot MUST remain empty when stale pre-manual plan is rejected"
        );
        assert!(
            runtime
                .resolve_selector_with_plan(15, "Relay-StaleEmpty")
                .is_none()
        );
        assert!(
            !runtime.requeue_selector_plan_if_empty(
                15,
                "Relay-StaleEmpty",
                PendingSelectorPlan {
                    origin_ownership_seq: 3,
                    ..Default::default()
                },
            ),
            "requeue_selector_plan_if_empty must also reject pre-manual plans on an empty slot"
        );
        assert!(runtime.pending_selector(15).is_none());
    }

    #[test]
    fn repeat_review_proof_mints_only_for_pure_repeat_and_rejects_stale_seq_or_shared_coalesce() {
        let runtime = ChainRuntime::default();
        let ver = TopologyVersion {
            core_session_id: 7,
            topology_gen: 2,
            route_selection_gen: 11,
        };
        let t0 = Instant::now();
        {
            let mut inc = runtime.incidents.lock().unwrap();
            // Beat 1: records single-exit anchor without enqueuing.
            assert!(!inc.observe_detailed(ver, "cloud-sh", "tw-06", false, true, None, t0));
            // Beat 2 (>= 10s later): promotes pure repeat_only_origin request.
            let t1 = t0 + SINGLE_EXIT_REPEAT_MIN_GAP + Duration::from_secs(1);
            assert!(inc.observe_detailed(ver, "cloud-sh", "tw-06", false, true, None, t1));
        }
        let req = runtime
            .take_cross_cloud_request(ver)
            .expect("pure repeat request dequeued");
        assert!(req.repeat_only_origin);
        assert!(req.request_seq > 0);

        // Wrong request_seq MUST return NoMatch and leave the live reviewing slot untouched.
        let (stale_res, stale_proof) = runtime.finish_cloud_review_for_target_with_proof(
            ver,
            "cloud-sh",
            "tw-06",
            req.request_seq + 999,
            req.stale_revision,
            req.shared_revision,
            false,
            false,
            RepeatReviewProof::AllComparedFailed,
        );
        assert_eq!(stale_res, FinishCloudReviewResult::NoMatch);
        assert_eq!(stale_proof, RepeatReviewProof::None);
        assert!(runtime.cloud_review_pending_for_target(ver, "cloud-sh", "tw-06"));

        // Exact request_seq with AllComparedFailed mints a short-lived repeat-review proof ticket.
        let (ok_res, minted) = runtime.finish_cloud_review_for_target_with_proof(
            ver,
            "cloud-sh",
            "tw-06",
            req.request_seq,
            req.stale_revision,
            req.shared_revision,
            false,
            false,
            RepeatReviewProof::AllComparedFailed,
        );
        assert!(matches!(
            ok_res,
            FinishCloudReviewResult::Settled {
                stale_cleared: false,
                shared_requeued: false,
                ..
            }
        ));
        assert_eq!(minted, RepeatReviewProof::AllComparedFailed);
        assert_eq!(
            runtime.active_repeat_review_proof(ver, "cloud-sh", "tw-06"),
            RepeatReviewProof::AllComparedFailed
        );
        // Any route_selection_gen bump immediately invalidates the ticket.
        let next_ver = TopologyVersion {
            route_selection_gen: ver.route_selection_gen + 1,
            ..ver
        };
        assert_eq!(
            runtime.active_repeat_review_proof(next_ver, "cloud-sh", "tw-06"),
            RepeatReviewProof::None
        );
        // A sibling exit on the SAME cloud immediately revokes the ticket and escalates shared.
        let _ = runtime.observe_cloud_incident(ver, "cloud-sh", "tw-07", false, true, None);
        assert_eq!(
            runtime.active_repeat_review_proof(ver, "cloud-sh", "tw-06"),
            RepeatReviewProof::None
        );
        let shared_req = runtime
            .take_cross_cloud_request(ver)
            .expect("shared cloud incident must enqueue");
        assert!(!shared_req.repeat_only_origin);
        let (_, shared_minted) = runtime.finish_cloud_review_for_target_with_proof(
            ver,
            "cloud-sh",
            &shared_req.node_id,
            shared_req.request_seq,
            shared_req.stale_revision,
            shared_req.shared_revision,
            false,
            false,
            RepeatReviewProof::AllComparedFailed,
        );
        assert_eq!(
            shared_minted,
            RepeatReviewProof::None,
            "non-repeat shared cloud review must NEVER mint a repeat-review proof"
        );
    }

    #[test]
    fn f4_attribution_id_out_of_order_writeback_updates_exact_record_and_evicted_is_noop() {
        let folder = std::env::temp_dir().join(format!(
            "catcloud-f4-attr-id-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&folder).unwrap();
        let runtime = ChainRuntime::default();
        let ver = TopologyVersion {
            core_session_id: 4,
            topology_gen: 1,
            route_selection_gen: 1,
        };
        let rev = serde_json::to_value(ver).unwrap();

        // Two records A and B sharing the exact same (version, node_id, pending action) on different groups.
        runtime.append_record(
            &folder,
            ChainAttributionRecord {
                attribution_id: Some("attr-A".into()),
                sampled_at: "2026-12-24T10:00:00Z".into(),
                version: rev.clone(),
                summary: serde_json::json!({
                    "node_id": "shared-exit",
                    "origin_group_id": "grp-main",
                    "business_group_id": "grp-main"
                }),
                action: "check_cloud".into(),
                recovered: None,
            },
        );
        runtime.append_record(
            &folder,
            ChainAttributionRecord {
                attribution_id: Some("attr-B".into()),
                sampled_at: "2026-12-24T10:00:05Z".into(),
                version: rev.clone(),
                summary: serde_json::json!({
                    "node_id": "shared-exit",
                    "origin_group_id": "grp-indep",
                    "business_group_id": "grp-indep"
                }),
                action: "check_cloud".into(),
                recovered: None,
            },
        );

        // Out-of-order: B settles first, then A arrives late — each must ONLY mutate itself.
        assert!(runtime.record_action_by_id(&folder, "attr-B", "fresh_control_healthy"));
        assert!(runtime.record_action_by_id(&folder, "attr-A", "cloud_not_blamed"));
        // Terminal records cannot be overwritten by a second duplicate callback.
        assert!(!runtime.record_action_by_id(&folder, "attr-A", "business_switched"));
        // Unknown / evicted ID is a strict no-op without changing count or order.
        assert!(!runtime.record_action_by_id(&folder, "attr-evicted", "cloud_switched"));

        let items = runtime.records.lock().unwrap().clone().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].attribution_id.as_deref(), Some("attr-B"));
        assert_eq!(items[0].action, "fresh_control_healthy");
        assert_eq!(items[1].attribution_id.as_deref(), Some("attr-A"));
        assert_eq!(items[1].action, "cloud_not_blamed");

        let by_group = runtime.records_by_group.lock().unwrap().clone().unwrap();
        assert_eq!(by_group["grp-main"].action, "cloud_not_blamed");
        assert_eq!(by_group["grp-indep"].action, "fresh_control_healthy");

        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn f5_f6_strong_suspicion_does_not_set_confirmed_domestic_cloud_and_weak_repeat_does_not_block_sibling()
    {
        let runtime = ChainRuntime::default();
        let ver = TopologyVersion {
            core_session_id: 9,
            topology_gen: 1,
            route_selection_gen: 3,
        };
        let t0 = Instant::now();

        // F6: strong suspicion (e.g. domestic_cloud=Incomplete) enqueues immediately with
        // `enqueue_immediately = true, proven_domestic_cloud = false` -> MUST NOT stamp
        // `confirmed_domestic_cloud = true`, while preserving exact attribution_id.
        assert!(runtime.observe_cloud_incident_with_evidence(
            ver,
            "cloud-sh",
            "exit-1",
            true,
            false,
            true,
            None,
            Some("attr-suspicion-1"),
        ));
        let req_susp = runtime
            .take_cross_cloud_request(ver)
            .expect("strong suspicion enqueues cross-cloud review");
        assert!(
            !req_susp.confirmed_domestic_cloud,
            "Incomplete/strong suspicion must NEVER set confirmed_domestic_cloud=true"
        );
        assert_eq!(req_susp.attribution_ids, vec!["attr-suspicion-1".to_string()]);
        runtime.finish_cloud_review(ver);

        // F5: pure single-exit repeat suspect holds ONLY its own target exit and MUST NOT block
        // an unrelated sibling exit on the same cloud until genuine shared evidence exists.
        let rt_f5 = ChainRuntime::default();
        {
            let mut inc = rt_f5.incidents.lock().unwrap();
            assert!(!inc.observe_detailed_with_evidence(
                ver,
                "cloud-hz",
                "exit-indep",
                false,
                false,
                true,
                None,
                Some("attr-r1"),
                t0,
            ));
            let t1 = t0 + SINGLE_EXIT_REPEAT_MIN_GAP + Duration::from_secs(1);
            assert!(inc.observe_detailed_with_evidence(
                ver,
                "cloud-hz",
                "exit-indep",
                false,
                false,
                true,
                None,
                Some("attr-r2"),
                t1,
            ));
        }
        assert!(
            rt_f5.cloud_review_blocking_target(ver, "cloud-hz", "exit-indep", false),
            "owning exit must still be held for its own repeat review"
        );
        assert!(
            !rt_f5.cloud_review_blocking_target(ver, "cloud-hz", "exit-primary", false),
            "single-exit weak repeat suspect MUST NOT block an unrelated primary exit on the same cloud"
        );
        // Once a second distinct exit on the same cloud genuinely faults -> shared cloud concern
        // activates and protects all sibling exits.
        let _ = rt_f5.observe_cloud_incident_with_evidence(
            ver,
            "cloud-hz",
            "exit-primary",
            false,
            false,
            false,
            None,
            Some("attr-shared-2"),
        );
        assert!(
            rt_f5.cloud_review_blocking_target(ver, "cloud-hz", "exit-third", false),
            "genuine multi-exit shared fault must still protect sibling exits"
        );
    }
}
