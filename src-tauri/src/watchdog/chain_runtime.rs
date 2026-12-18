use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use catcloud_core::paths::AppPaths;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::chain_attribution::{self, ChainAttributionSummary};
use super::preaccel_guard::PreAccelGuardSnapshot;
use crate::commands::{AppState, TopologyVersion};

const MAX_RECORDS: usize = 20;
const INCIDENT_WINDOW: Duration = Duration::from_secs(90);
const SINGLE_EXIT_REPEAT_MIN_GAP: Duration = Duration::from_secs(10);
const PATH_COOLDOWN: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChainAttributionRecord {
    sampled_at: String,
    version: Value,
    summary: Value,
    action: String,
    recovered: Option<bool>,
}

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
    /// Relays flagged throughput-degraded only (still live on 204 and not E2E-blackholed).
    pub(crate) soft_degraded_relay_names: HashSet<String>,
}

#[derive(Debug, Clone, Serialize)]
struct RelaySample {
    name: String,
    delay_ms: Option<u64>,
    throughput_degraded: bool,
    e2e_blackhole: bool,
    #[serde(default)]
    probe_unknown: bool,
}

#[derive(Debug, Clone)]
pub(super) struct CrossCloudTarget {
    pub cloud_id: String,
    pub node_id: String,
    pub stale_suspected_at: Option<Instant>,
    pub stale_revision: u64,
    /// Orthogonal flag tracking whether this review also represents a shared cloud-wide outage
    /// concern (so merging with or upgrading to a per-exit `stale_suspected_at` never erases the
    /// shared cloud blocking scope).
    pub includes_shared_cloud_concern: bool,
    /// Monotonic revision bumped whenever a non-stale shared cloud concern is created or
    /// coalesced onto this target, allowing independent lifecycle tracking from `stale_revision`.
    pub shared_revision: u64,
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
}

const MAX_QUEUED_CLOUD_REQUESTS: usize = 8;

#[derive(Debug, Default)]
struct Incidents {
    observed: HashMap<String, (String, Instant)>,
    single_exit_suspects: HashMap<(u64, String, String), Instant>,
    cleared_stale_reviews: HashMap<(u64, String, String), Instant>,
    epoch: Option<(u64, u64)>,
    next_stale_rev: u64,
    next_shared_rev: u64,
    request: Option<(TopologyVersion, Instant, CrossCloudTarget)>,
    queued_requests: VecDeque<(TopologyVersion, Instant, CrossCloudTarget)>,
    reviewing: Option<(TopologyVersion, Instant, CrossCloudTarget)>,
    last_forced: Option<Instant>,
}

impl Incidents {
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
        let shared = self
            .observed
            .get(cloud)
            .is_some_and(|(previous, _)| previous != node);
        self.observed
            .insert(cloud.to_owned(), (node.to_owned(), now));
        let repeated_single_exit = if allow_repeated_single_exit {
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
        if !(shared || confirmed || repeated_single_exit) {
            return false;
        }
        // Exact `(version, cloud, node)` deduplication with in-place orthogonal upgrade of BOTH
        // `stale_suspected_at`/`stale_revision` AND `includes_shared_cloud_concern`/`shared_revision`
        // (keeping each concern's own timestamp independent so neither artificially extends the other's TTL).
        if let Some((expected, at, req)) = self.request.as_mut()
            && *expected == version
            && req.entry_alive(*at, now)
            && req.cloud_id == cloud
            && req.node_id == node
        {
            if stale_suspected_at.is_none() {
                let next_shared = self.next_shared_rev.saturating_add(1).max(1);
                self.next_shared_rev = next_shared;
                req.includes_shared_cloud_concern = true;
                req.shared_revision = next_shared;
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
            if stale_suspected_at.is_none() {
                let next_shared = self.next_shared_rev.saturating_add(1).max(1);
                self.next_shared_rev = next_shared;
                rev_target.includes_shared_cloud_concern = true;
                rev_target.shared_revision = next_shared;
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
            if stale_suspected_at.is_none() {
                let next_shared = self.next_shared_rev.saturating_add(1).max(1);
                self.next_shared_rev = next_shared;
                req.includes_shared_cloud_concern = true;
                req.shared_revision = next_shared;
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
        let stale_revision = if stale_suspected_at.is_some() {
            self.alloc_stale_rev()
        } else {
            0
        };
        let shared_revision = if stale_suspected_at.is_none() {
            self.alloc_shared_rev()
        } else {
            0
        };
        let target = CrossCloudTarget {
            cloud_id: cloud.to_owned(),
            node_id: node.to_owned(),
            stale_suspected_at,
            stale_revision,
            includes_shared_cloud_concern: stale_suspected_at.is_none(),
            shared_revision,
        };
        let primary_request_occupied = self
            .request
            .as_ref()
            .is_some_and(|(pending, at, req)| *pending == version && req.entry_alive(*at, now));
        let same_cloud_pending = self.pending(version, cloud, now);
        // Non-stale shared-cloud observations coalesce onto the single active review for `cloud`
        // (sparing repeated identical probes when 4 exits fail on one broken cloud), while
        // orthogonally stamping `includes_shared_cloud_concern = true`, bumping `shared_revision`,
        // and updating the shared concern clock `*at` without touching `stale_suspected_at`.
        if same_cloud_pending && stale_suspected_at.is_none() {
            let next_shared = self.alloc_shared_rev();
            if let Some((v, at, req)) = self.request.as_mut()
                && *v == version
                && req.cloud_id == cloud
                && req.entry_alive(*at, now)
            {
                req.includes_shared_cloud_concern = true;
                req.shared_revision = next_shared;
                *at = (*at).max(now);
            }
            if let Some((v, at, rev)) = self.reviewing.as_mut()
                && *v == version
                && rev.cloud_id == cloud
                && rev.entry_alive(*at, now)
            {
                rev.includes_shared_cloud_concern = true;
                rev.shared_revision = next_shared;
                *at = (*at).max(now);
            }
            for (v, at, req) in &mut self.queued_requests {
                if *v == version && req.cloud_id == cloud && req.entry_alive(*at, now) {
                    req.includes_shared_cloud_concern = true;
                    req.shared_revision = next_shared;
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

#[derive(Debug, Clone)]
pub(super) struct PendingSelectorInhibit {
    pub entry_key: String,
    pub relay_dial_keys: Vec<String>,
    pub recorded_at: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct ChainRuntime {
    incidents: Mutex<Incidents>,
    unconfirmed_selection: Mutex<Option<(u64, String, Option<PendingSelectorInhibit>)>>,
    emergency_pinned_backup: Mutex<Option<(u64, String, String)>>,
    resets: Mutex<HashMap<String, Instant>>,
    pairs: Mutex<HashMap<(String, String), Instant>>,
    relay: RwLock<Option<PreAccelLiveHealthSnapshot>>,
    records: Mutex<Option<VecDeque<ChainAttributionRecord>>>,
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

    pub(super) fn observe_cloud_incident(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        confirmed: bool,
        allow_repeated_single_exit: bool,
        stale_suspected_at: Option<Instant>,
    ) -> bool {
        self.incidents.lock().is_ok_and(|mut incidents| {
            incidents.observe_detailed(
                version,
                cloud,
                node,
                confirmed,
                allow_repeated_single_exit,
                stale_suspected_at,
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
    /// - When `stale_already_cleared == true` (this exact exit already passed its own isolated
    ///   stale-mux review on `cloud`), ONLY a shared non-stale cloud-wide outage review still
    ///   blocks it — sibling per-exit stale-mux reviews queued for OTHER exits on `cloud` do NOT
    ///   block replaying this already-cleared exit!
    /// - Otherwise blocks whenever `cloud` has any pending review (sparing innocent exits).
    pub(super) fn cloud_review_blocking_target(
        &self,
        version: TopologyVersion,
        cloud: &str,
        node: &str,
        stale_already_cleared: bool,
    ) -> bool {
        let now = Instant::now();
        self.incidents.lock().is_ok_and(|incidents| {
            if incidents.pending_for_target(version, cloud, node, now) {
                return true;
            }
            if stale_already_cleared {
                incidents.pending_shared_cloud_concern(version, cloud, now)
            } else {
                incidents.pending(version, cloud, now)
            }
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
            mark_healthy_cleared,
            false,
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
            Some(verified_stale_revision),
            Some(verified_shared_revision),
            mark_healthy_cleared,
            preserve_unverified_shared,
        )
    }

    fn finish_cloud_review_inner(
        &self,
        version: TopologyVersion,
        expected_target: Option<(&str, &str)>,
        verified_stale_revision: Option<u64>,
        verified_shared_revision: Option<u64>,
        mark_healthy_cleared: bool,
        preserve_unverified_shared: bool,
    ) -> FinishCloudReviewResult {
        let now = Instant::now();
        if let Ok(mut incidents) = self.incidents.lock() {
            let matches_review = incidents.reviewing.as_ref().is_some_and(
                |(expected, _, target)| {
                    *expected == version
                        && expected_target
                            .is_none_or(|(c, n)| target.cloud_id == c && target.node_id == n)
                },
            );
            if matches_review
                && let Some((expected, at, target)) = incidents.reviewing.take()
            {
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
                        return FinishCloudReviewResult::UpgradedRequeued;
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
                let shared_requeued = if should_requeue_shared {
                    let pure_shared = CrossCloudTarget {
                        cloud_id: target.cloud_id,
                        node_id: target.node_id,
                        stale_suspected_at: None,
                        stale_revision: 0,
                        includes_shared_cloud_concern: true,
                        shared_revision: target.shared_revision,
                    };
                    incidents
                        .queued_requests
                        .push_front((expected, at, pure_shared));
                    true
                } else {
                    false
                };
                // Pure-shared verified healthy review replays its owner's parked hit ONLY when
                // no newer shared concern re-queued this target (and NEVER writes `cleared_stale_reviews`).
                let pure_shared_cleared = mark_healthy_cleared
                    && target.stale_suspected_at.is_none()
                    && shared_in_window
                    && !shared_requeued;
                let replay_parked = (stale_cleared || pure_shared_cleared) && !shared_requeued;
                return FinishCloudReviewResult::Settled {
                    stale_cleared,
                    replay_parked,
                    shared_requeued,
                };
            }
        }
        FinishCloudReviewResult::Settled {
            stale_cleared: false,
            replay_parked: false,
            shared_requeued: false,
        }
    }

    #[cfg(test)]
    pub(super) fn mark_selector_write(&self, session: u64, target: &str) {
        self.mark_selector_write_with_inhibit(session, target, None);
    }

    pub(super) fn mark_selector_write_with_inhibit(
        &self,
        session: u64,
        target: &str,
        pending_inhibit: Option<PendingSelectorInhibit>,
    ) {
        *self
            .unconfirmed_selection
            .lock()
            .unwrap_or_else(|err| err.into_inner()) =
            Some((session, target.to_owned(), pending_inhibit));
    }

    pub(super) fn pending_selector(&self, session: u64) -> Option<String> {
        let mut slot = self
            .unconfirmed_selection
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if slot
            .as_ref()
            .is_some_and(|(previous, _, _)| *previous != session)
        {
            *slot = None;
        }
        slot.as_ref().map(|(_, name, _)| name.clone())
    }

    pub(super) fn resolve_selector(
        &self,
        session: u64,
        target: &str,
    ) -> Option<PendingSelectorInhibit> {
        let mut slot = self
            .unconfirmed_selection
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if slot
            .as_ref()
            .is_some_and(|(previous, name, _)| *previous == session && name == target)
        {
            return slot.take().and_then(|(_, _, inhibit)| inhibit);
        }
        None
    }

    pub(crate) fn record_emergency_pinned_backup(
        &self,
        core_session_id: u64,
        backup_proxy: String,
        departed_proxy: String,
    ) {
        if let Ok(mut slot) = self.emergency_pinned_backup.lock() {
            *slot = Some((core_session_id, backup_proxy, departed_proxy));
        }
    }

    /// Non-destructively inspect a pending emergency backup-pin handoff for `core_session_id`.
    /// - When `core_session_id == 0` (live routing transition in progress), returns `None`
    ///   without clearing the slot so concurrent reloads never drop an in-flight handoff.
    /// - When a newer non-zero core session has started (`session != core_session_id`), discards
    ///   the stale handoff from the superseded core session.
    pub(super) fn peek_emergency_pinned_backup(
        &self,
        core_session_id: u64,
    ) -> Option<(String, String)> {
        if core_session_id == 0 {
            return None;
        }
        let mut slot = self.emergency_pinned_backup.lock().ok()?;
        match slot.as_ref() {
            Some((session, backup, departed)) if *session == core_session_id => {
                Some((backup.clone(), departed.clone()))
            }
            Some(_) => {
                *slot = None;
                None
            }
            None => None,
        }
    }

    /// Clear a consumed or confirmed-obsolete emergency backup-pin handoff only when it still
    /// matches the exact `(core_session_id, expected_backup)` pair we inspected.
    pub(super) fn clear_emergency_pinned_backup(
        &self,
        core_session_id: u64,
        expected_backup: &str,
    ) {
        if let Ok(mut slot) = self.emergency_pinned_backup.lock() {
            if slot
                .as_ref()
                .is_some_and(|(session, backup, _)| {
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
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn update_relay_health(&self, snapshot: &PreAccelGuardSnapshot) {
        self.update_relay_health_with_unknown(snapshot, &HashSet::new());
    }

    pub(crate) fn update_relay_health_with_unknown(
        &self,
        snapshot: &PreAccelGuardSnapshot,
        unknown_relays: &HashSet<String>,
    ) {
        let now = Instant::now();
        let samples = snapshot
            .samples
            .iter()
            .map(|sample| RelaySample {
                name: sample.proxy_name.clone(),
                delay_ms: sample.live_delay_ms,
                throughput_degraded: sample.throughput_degraded,
                e2e_blackhole: sample.e2e_blackhole,
                probe_unknown: sample.live_delay_ms.is_none()
                    && !sample.e2e_blackhole
                    && unknown_relays.contains(&sample.proxy_name),
            })
            .collect();
        let pinned_single_relay = snapshot.select_target != "DIRECT"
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
                degraded_direct: snapshot.select_target == "DIRECT",
                samples,
            });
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
                !(s.name == trimmed && (s.e2e_blackhole || s.delay_ms.is_none()))
            });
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
        let mut soft_degraded_relay_names = HashSet::new();
        if samples_fresh {
            for s in &snap.samples {
                if s.e2e_blackhole || (s.delay_ms.is_none() && !s.probe_unknown) {
                    hard_unhealthy_relay_names.insert(s.name.clone());
                } else if s.throughput_degraded {
                    soft_degraded_relay_names.insert(s.name.clone());
                }
            }
        }
        Some(LivePreAccelRelayGuidance {
            degraded_direct: snap.degraded_direct,
            pinned_single_relay: snap.pinned_single_relay,
            active_relay_name: snap.active_relay.clone(),
            hard_unhealthy_relay_names,
            soft_degraded_relay_names,
        })
    }

    pub(super) fn record(
        &self,
        dir: &Path,
        version: TopologyVersion,
        summary: &ChainAttributionSummary,
        action: &str,
        recovered: Option<bool>,
    ) {
        let Ok(details) = serde_json::to_value(summary) else {
            return;
        };
        let Ok(revision) = serde_json::to_value(version) else {
            return;
        };
        self.append_record(
            dir,
            ChainAttributionRecord {
                sampled_at: Utc::now().to_rfc3339(),
                version: revision,
                summary: details,
                action: action.to_owned(),
                recovered,
            },
        );
    }

    fn append_record(&self, dir: &Path, record: ChainAttributionRecord) {
        let path = dir.join("chain-attributions.json");
        let Ok(mut records) = self.records.lock() else {
            return;
        };
        let items = records.get_or_insert_with(|| read_records(&path));
        items.push_front(record);
        items.truncate(MAX_RECORDS);
        Self::write_records(&path, items);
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
                && matches!(
                    item.action.as_str(),
                    "check_cloud" | "verify_backup" | "verified_exit_fault"
                )
        }) else {
            return;
        };
        record.action = action.to_owned();
        Self::write_records(&dir.join("chain-attributions.json"), items);
    }

    fn write_records(path: &Path, items: &VecDeque<ChainAttributionRecord>) {
        if let Ok(payload) = serde_json::to_vec(items) {
            if AppPaths::atomic_write(path, &payload).is_err() {
                tracing::warn!("chain decision retained in memory; snapshot write failed");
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
                    stale_suspected_at: Some(Instant::now()),
                    stale_revision: 5,
                    includes_shared_cloud_concern: true,
                    shared_revision: 1,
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
            stale_suspected_at: Some(Instant::now() - Duration::from_secs(95)),
            stale_revision: 7,
            includes_shared_cloud_concern: true,
            shared_revision: 2,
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
}
