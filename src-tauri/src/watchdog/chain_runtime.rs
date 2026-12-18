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
}

#[derive(Debug, Clone)]
pub(super) struct CrossCloudTarget {
    pub cloud_id: String,
    pub node_id: String,
    pub stale_suspected_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct Incidents {
    observed: HashMap<String, (String, Instant)>,
    single_exit_suspects: HashMap<(u64, String, String), Instant>,
    cleared_stale_reviews: HashMap<(u64, String, String), Instant>,
    epoch: Option<(u64, u64)>,
    request: Option<(TopologyVersion, Instant, CrossCloudTarget)>,
    reviewing: Option<(TopologyVersion, Instant, String, Option<String>)>,
    last_forced: Option<Instant>,
}

impl Incidents {
    fn pending(&self, version: TopologyVersion, cloud: &str, now: Instant) -> bool {
        let current = |expected, at, name: &str| {
            expected == version
                && name == cloud
                && now.saturating_duration_since(at) <= INCIDENT_WINDOW
        };
        self.request
            .as_ref()
            .is_some_and(|(expected, at, request)| current(*expected, *at, &request.cloud_id))
            || self
                .reviewing
                .as_ref()
                .is_some_and(|(expected, at, name, _)| current(*expected, *at, name))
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
        if !(shared || confirmed || repeated_single_exit) || self.pending(version, cloud, now) {
            return false;
        }
        if self.request.as_ref().is_some_and(|(pending, at, _)| {
            *pending == version && now.saturating_duration_since(*at) <= INCIDENT_WINDOW
        }) {
            return false;
        }
        self.request = Some((
            version,
            now,
            CrossCloudTarget {
                cloud_id: cloud.to_owned(),
                node_id: node.to_owned(),
                stale_suspected_at,
            },
        ));
        self.last_forced
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(3))
    }

    fn consume(&mut self, version: TopologyVersion, now: Instant) -> Option<CrossCloudTarget> {
        let (expected, at, target) = self.request.take()?;
        if expected != version || now.saturating_duration_since(at) > INCIDENT_WINDOW {
            return None;
        }
        self.last_forced = Some(now);
        let stale_node = target
            .stale_suspected_at
            .map(|_| target.node_id.clone());
        self.reviewing = Some((version, at, target.cloud_id.clone(), stale_node));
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
        self.incidents.lock().ok()?.consume(version, Instant::now())
    }

    pub(super) fn cloud_review_pending(&self, version: TopologyVersion, cloud: &str) -> bool {
        self.incidents
            .lock()
            .is_ok_and(|incidents| incidents.pending(version, cloud, Instant::now()))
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
        mark_stale_cleared: bool,
    ) {
        let now = Instant::now();
        if let Ok(mut incidents) = self.incidents.lock() {
            if incidents
                .reviewing
                .as_ref()
                .is_some_and(|(expected, _, _, _)| *expected == version)
            {
                if let Some((expected, _, cloud_id, Some(stale_node))) = incidents.reviewing.take()
                {
                    if mark_stale_cleared {
                        incidents
                            .cleared_stale_reviews
                            .retain(|(sel_gen, _, _), at| {
                                *sel_gen == expected.route_selection_gen
                                    && now.saturating_duration_since(*at) <= INCIDENT_WINDOW
                            });
                        incidents.cleared_stale_reviews.insert(
                            (expected.route_selection_gen, cloud_id, stale_node),
                            now,
                        );
                    }
                }
            }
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

    pub(crate) fn update_relay_health(&self, snapshot: &PreAccelGuardSnapshot) {
        let now = Instant::now();
        let samples = snapshot
            .samples
            .iter()
            .map(|sample| RelaySample {
                name: sample.proxy_name.clone(),
                delay_ms: sample.live_delay_ms,
                throughput_degraded: sample.throughput_degraded,
                e2e_blackhole: sample.e2e_blackhole,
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
                } else {
                    samples.push(RelaySample {
                        name: trimmed.to_string(),
                        delay_ms: None,
                        throughput_degraded: false,
                        e2e_blackhole: true,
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
                        if existing.delay_ms.is_none() {
                            existing.delay_ms = Some(1);
                        }
                    } else if !newly_blackholed.is_empty() {
                        samples.push(RelaySample {
                            name: trimmed.to_string(),
                            delay_ms: Some(1),
                            throughput_degraded: false,
                            e2e_blackhole: false,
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
                if s.delay_ms.is_none() || s.e2e_blackhole {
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
}
