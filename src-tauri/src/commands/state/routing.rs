use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use catcloud_core::config;
use catcloud_core::core_adapter::config_compiler::{
    CompileInput, CompiledCoreConfig, CompiledRoutingTopology, MAX_YAML_BYTES,
    apply_yaml_merge_patch, compile_mihomo_config_with_tun_excludes_and_affinities,
};
use catcloud_core::core_adapter::hot_reload::{
    DiskReloadOptions, DiskReloadSnapshot, enforce_tun_disabled_on_compiled,
};
use catcloud_core::core_adapter::port_guard::AllocatedPorts;
use catcloud_core::core_adapter::{CoreAdapter, CoreRuntimeStatus, ReloadLevel, ReloadOutcome};
use catcloud_core::models::{AppConfig, HostRelayAffinity};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use super::routing_relay_paths::CompiledRelayPaths;
use super::{AppState, TopologyVersion};

pub(in crate::commands) struct AppliedRouting {
    pub(super) topology: Arc<CompiledRoutingTopology>,
    pub(super) relay_paths: CompiledRelayPaths,
    file_hash: String,
}

impl AppliedRouting {
    pub(in crate::commands) fn from_compiled(
        compiled: &mut CompiledCoreConfig,
        file_hash: String,
    ) -> Self {
        Self {
            relay_paths: CompiledRelayPaths::from_compiled(compiled),
            topology: Arc::new(std::mem::take(&mut compiled.topology)),
            file_hash,
        }
    }
}

pub(in crate::commands) enum RoutingUpdate {
    Unchanged,
    RouteSelection,
    Reload(Option<AppliedRouting>),
    NewSession(Option<AppliedRouting>),
    RestartPrevious,
    Stopped,
    Unconfirmed,
}

#[derive(Default)]
pub(super) struct RoutingPublication {
    pub(super) version: TopologyVersion,
    pub(super) current: Option<Arc<AppliedRouting>>,
    pub(super) previous: Option<(Arc<AppliedRouting>, Instant)>,
    pub(super) session_started: Option<DateTime<Utc>>,
    pub(super) transitioning: bool,
    pub(super) planned_closes: bool,
    unavailable: Arc<CompiledRoutingTopology>,
}

impl RoutingPublication {
    fn snapshot(&self) -> (TopologyVersion, Arc<CompiledRoutingTopology>) {
        if self.transitioning {
            return (TopologyVersion::default(), Arc::clone(&self.unavailable));
        }
        let topology = self
            .current
            .as_ref()
            .map_or(&self.unavailable, |current| &current.topology);
        (self.version, Arc::clone(topology))
    }

    fn is_current(&self, version: TopologyVersion) -> bool {
        !self.transitioning && self.current.is_some() && self.version == version
    }

    fn bump_route_selection(&mut self) {
        self.version.route_selection_gen = self.version.route_selection_gen.wrapping_add(1);
    }

    fn bump_topology(&mut self) {
        self.version.topology_gen = self.version.topology_gen.wrapping_add(1);
    }

    fn finish(&mut self, update: RoutingUpdate) -> bool {
        self.transitioning = false;
        let new_session = match update {
            RoutingUpdate::Unchanged => false,
            RoutingUpdate::RouteSelection => {
                self.bump_route_selection();
                false
            }
            RoutingUpdate::Reload(next) => {
                self.previous = if next.is_some() {
                    self.current.take().map(|current| (current, Instant::now()))
                } else {
                    None
                };
                self.current = next.map(Arc::new);
                self.bump_topology();
                self.bump_route_selection();
                false
            }
            RoutingUpdate::NewSession(next) => {
                self.current = next.map(Arc::new);
                self.previous = None;
                self.session_started = Some(Utc::now());
                self.bump_topology();
                true
            }
            RoutingUpdate::RestartPrevious => {
                self.previous = None;
                self.session_started = Some(Utc::now());
                self.bump_topology();
                true
            }
            RoutingUpdate::Stopped => {
                self.current = None;
                self.previous = None;
                if self.session_started.take().is_some() {
                    self.bump_topology();
                    true
                } else {
                    false
                }
            }
            RoutingUpdate::Unconfirmed => {
                self.current = None;
                self.previous = None;
                self.bump_topology();
                false
            }
        };
        if new_session {
            self.version.core_session_id = self.version.core_session_id.wrapping_add(1);
        }
        new_session
    }
}

pub(in crate::commands) struct RoutingTransition<'a> {
    state: &'a AppState,
    finished: bool,
}

impl RoutingTransition<'_> {
    pub(in crate::commands) fn suppress_planned_closes(&self) {
        self.state
            .routing
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .planned_closes = true;
        self.state.suppress_planned_closes();
    }

    pub(in crate::commands) fn finish(mut self, update: RoutingUpdate) {
        self.state.finish_routing_transition(update);
        self.finished = true;
    }
}

impl Drop for RoutingTransition<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.state
                .finish_routing_transition(RoutingUpdate::Unconfirmed);
        }
    }
}

impl AppState {
    pub(crate) fn routing_snapshot(&self) -> (TopologyVersion, Arc<CompiledRoutingTopology>) {
        self.routing
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .snapshot()
    }

    pub(crate) fn has_applied_routing(&self) -> bool {
        self.routing
            .read()
            .is_ok_and(|routing| !routing.transitioning && routing.current.is_some())
    }

    pub(crate) fn is_routing_version(&self, version: TopologyVersion) -> bool {
        let running = self
            .cached_runtime
            .read()
            .is_ok_and(|runtime| runtime.running);
        running
            && self
                .routing
                .read()
                .is_ok_and(|routing| routing.is_current(version))
    }

    /// Return the latest non-zero `core_session_id` known to routing even while a live
    /// `RoutingTransition` is temporarily masking `routing_snapshot().0` to `0`, so control-plane
    /// callers never hand `0` into session-scoped debt/plan slots during unrelated concurrent reloads.
    pub(crate) fn last_known_core_session_id(&self) -> u64 {
        self.routing
            .read()
            .map(|routing| routing.version.core_session_id)
            .unwrap_or(0)
    }

    pub(crate) fn bump_route_selection(&self) {
        self.routing
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .bump_route_selection();
    }

    /// Atomically verify BOTH `cached_runtime.running` AND `routing.is_current(version)` (including
    /// `!routing.transitioning && routing.current.is_some() && routing.version == version`) inside
    /// a single `routing.read()` critical section, returning the monotonic `routing_transition_seq`
    /// snapshot (`Some(seq)`) iff valid or `None` if core stopped / already transitioning / mismatched.
    pub(crate) fn routing_transition_seq_if_current(
        &self,
        version: TopologyVersion,
    ) -> Option<u64> {
        let running = self
            .cached_runtime
            .read()
            .is_ok_and(|runtime| runtime.running);
        if !running {
            return None;
        }
        let routing = self.routing.read().ok()?;
        if !routing.is_current(version) {
            return None;
        }
        Some(
            self.routing_transition_seq
                .load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    /// Atomically verify BOTH `cached_runtime.running` AND `routing.is_current(version)` (non-
    /// transitioning, live topology present, exact version match) AND that zero
    /// `begin_routing_transition()` entries occurred since `expected_transition_seq` (catching
    /// even a complete `begin_routing_transition() -> RoutingUpdate::Unchanged` cycle between
    /// point checks without any lock-free gap).
    pub(crate) fn is_routing_version_with_transition_seq(
        &self,
        version: TopologyVersion,
        expected_transition_seq: u64,
    ) -> bool {
        let running = self
            .cached_runtime
            .read()
            .is_ok_and(|runtime| runtime.running);
        running
            && self
                .routing
                .read()
                .is_ok_and(|routing| {
                    routing.is_current(version)
                        && self
                            .routing_transition_seq
                            .load(std::sync::atomic::Ordering::SeqCst)
                            == expected_transition_seq
                })
    }

    pub(in crate::commands) fn begin_routing_transition(&self) -> RoutingTransition<'_> {
        let mut routing = self
            .routing
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        routing.transitioning = true;
        self.routing_transition_seq
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        drop(routing);
        RoutingTransition {
            state: self,
            finished: false,
        }
    }

    fn finish_routing_transition(&self, update: RoutingUpdate) {
        let suppress_tail = {
            let mut routing = self
                .routing
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if routing.finish(update) {
                self.bump_core_session_generation();
                self.advance_preaccel_smooth_return_grace_session_floor(
                    routing.version.core_session_id,
                );
                self.chain_runtime
                    .advance_core_session_floor(routing.version.core_session_id);
            }
            std::mem::take(&mut routing.planned_closes)
        };
        if suppress_tail {
            self.suppress_planned_closes();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_routing_transitioning(&self, active: bool) {
        let mut routing = self
            .routing
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        routing.transitioning = active;
        if active {
            self.routing_transition_seq
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    pub(crate) fn publish_test_routing_version(&self) -> TopologyVersion {
        if let Ok(mut rt) = self.cached_runtime.write() {
            rt.running = true;
        }
        let mut routing = self
            .routing
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        routing.finish(RoutingUpdate::NewSession(Some(AppliedRouting {
            topology: Arc::new(CompiledRoutingTopology::default()),
            relay_paths: CompiledRelayPaths::default(),
            file_hash: String::new(),
        })));
        let ver = routing.snapshot().0;
        self.advance_preaccel_smooth_return_grace_session_floor(ver.core_session_id);
        self.chain_runtime
            .advance_core_session_floor(ver.core_session_id);
        ver
    }
}

struct ReloadCapture {
    snapshot: DiskReloadSnapshot,
    host_affinities: HashMap<String, HostRelayAffinity>,
    config: AppConfig,
}

impl ReloadCapture {
    fn read(state: &AppState, options: &DiskReloadOptions) -> Option<Self> {
        let mut config = config::load_or_default(&state.paths).ok()?;
        if !options.allow_tun {
            config.tun.enabled = false;
        }
        let (snapshot, host_affinities) = {
            let db = state.storage.lock().ok()?;
            let host_affinities = db.list_host_relay_affinities().ok()?;
            let snapshot = if let Some(snapshot) = &options.snapshot_override {
                snapshot.clone()
            } else {
                DiskReloadSnapshot {
                    nodes: db.list_nodes().ok()?,
                    groups: db.list_multi_groups().ok()?,
                    relays: db.list_preaccel_relays(false).ok()?,
                }
            };
            (snapshot, host_affinities)
        };
        Some(Self {
            snapshot,
            host_affinities,
            config,
        })
    }

    fn recover_applied(
        &self,
        state: &AppState,
        options: &DiskReloadOptions,
        status: &CoreRuntimeStatus,
        secret: &str,
        expected_hash: &str,
    ) -> Option<AppliedRouting> {
        let ports = AllocatedPorts {
            bind_host: status.bind_host.clone(),
            mixed_port: status.mixed_port,
            controller_port: status.controller_port,
            dns_port: status.dns_listen_port,
            shifted: Vec::new(),
        };
        let input = CompileInput {
            config: &self.config,
            nodes: &self.snapshot.nodes,
            groups: &self.snapshot.groups,
            relays: &self.snapshot.relays,
            controller_secret: secret,
            allocated_ports: &ports,
            extra_prepend_rules: &options.extra_prepend_rules,
            extra_fake_ip_filters: &options.extra_fake_ip_filters,
            group_filtered_members: &options.group_filtered_members,
        };
        let mut compiled = compile_mihomo_config_with_tun_excludes_and_affinities(
            &input,
            Some(&state.paths.runtime_dir),
            &options.extra_tun_route_exclude_cidrs,
            Some(&self.host_affinities),
        )
        .ok()?;
        if !options.allow_tun {
            enforce_tun_disabled_on_compiled(&mut compiled).ok()?;
        }
        let bytes = read_runtime_yaml(&state.hot_reload.runtime_yaml_path())?;
        if !compiled.validation.ok || !matches_applied_routing(&compiled, &bytes, expected_hash) {
            return None;
        }
        state.set_last_effective_tun_mtu(Some(compiled.stats.effective_tun_mtu));
        state.set_node_proxy_name_map(std::mem::take(&mut compiled.node_id_to_proxy_name));
        state.set_compiled_group_ids(Some(
            compiled
                .group_mappings
                .iter()
                .map(|group| group.group_id.clone())
                .collect(),
        ));
        Some(AppliedRouting::from_compiled(
            &mut compiled,
            expected_hash.to_owned(),
        ))
    }
}

fn read_runtime_yaml(path: &Path) -> Option<Vec<u8>> {
    let limit = MAX_YAML_BYTES as u64;
    if std::fs::metadata(path).ok()?.len() > limit {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

pub(in crate::commands) fn runtime_yaml_hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(in crate::commands) fn matches_applied_routing(
    compiled: &CompiledCoreConfig,
    applied_yaml: &[u8],
    expected_hash: &str,
) -> bool {
    if runtime_yaml_hash(applied_yaml) != expected_hash {
        return false;
    }
    if compiled.sha256 == expected_hash {
        return true;
    }
    let Some(yaml) = std::str::from_utf8(applied_yaml)
        .ok()
        .map(|s| s.strip_prefix('\u{feff}').unwrap_or(s))
    else {
        return false;
    };
    let Ok(applied) = apply_yaml_merge_patch(&Default::default(), yaml) else {
        return false;
    };
    [
        "proxies",
        "proxy-groups",
        "proxy-providers",
        "rules",
        "rule-providers",
        "sub-rules",
        "listeners",
    ]
    .iter()
    .all(|key| applied.get(*key) == compiled.value.get(*key))
}

fn process_changed(before: &CoreRuntimeStatus, after: &CoreRuntimeStatus) -> bool {
    !before.running || before.pid != after.pid || before.started_at != after.started_at
}

fn has_live_reload_receipt(
    level: ReloadLevel,
    before: &CoreRuntimeStatus,
    after: &CoreRuntimeStatus,
) -> bool {
    level == ReloadLevel::L3CoreRestart
        || after.last_reload_level == Some(level)
            && (after.last_reload_at != before.last_reload_at
                || before.last_reload_level != Some(level))
}

fn reload_update(
    outcome: &ReloadOutcome,
    before: &CoreRuntimeStatus,
    after: &CoreRuntimeStatus,
    published_candidate: Option<AppliedRouting>,
    previous_yaml_restored: bool,
) -> RoutingUpdate {
    if !after.running {
        RoutingUpdate::Stopped
    } else if outcome.applied {
        match outcome.level {
            ReloadLevel::L3CoreRestart => RoutingUpdate::NewSession(published_candidate),
            _ if process_changed(before, after) => RoutingUpdate::NewSession(None),
            _ if !has_live_reload_receipt(outcome.level, before, after) => {
                RoutingUpdate::Unconfirmed
            }
            ReloadLevel::L2HotReload => RoutingUpdate::Reload(published_candidate),
            ReloadLevel::L1Rest => RoutingUpdate::RouteSelection,
        }
    } else if process_changed(before, after) {
        if outcome.rejected && outcome.level == ReloadLevel::L3CoreRestart && previous_yaml_restored
        {
            RoutingUpdate::RestartPrevious
        } else {
            RoutingUpdate::NewSession(None)
        }
    } else if outcome.rejected
        && outcome
            .error
            .as_deref()
            .is_some_and(|error| error.starts_with("L2 hot reload failed "))
    {
        RoutingUpdate::Unconfirmed
    } else {
        RoutingUpdate::Unchanged
    }
}

pub(in crate::commands) async fn apply_routing_disk_reload(
    state: &AppState,
    options: DiskReloadOptions,
    before: &CoreRuntimeStatus,
) -> (ReloadOutcome, CoreRuntimeStatus) {
    let captured = ReloadCapture::read(state, &options);
    let mut apply_options = options.clone();
    if let Some(captured) = &captured {
        apply_options.snapshot_override = Some(captured.snapshot.clone());
        apply_options.host_affinities_override = Some(captured.host_affinities.clone());
    }
    let transition = state.begin_routing_transition();
    transition.suppress_planned_closes();
    let outcome = state.hot_reload.apply_disk_reload(apply_options).await;
    let after = state.adapter.status().await;
    let candidate = if outcome.applied
        && after.running
        && (outcome.level == ReloadLevel::L3CoreRestart || !process_changed(before, &after))
        && outcome.level != ReloadLevel::L1Rest
        && has_live_reload_receipt(outcome.level, before, &after)
    {
        let secret = state.adapter.controller_secret().await;
        captured.as_ref().and_then(|capture| {
            capture.recover_applied(
                state,
                &options,
                &after,
                &secret,
                outcome.config_hash.as_deref()?,
            )
        })
    } else {
        None
    };
    let previous_yaml_restored = if outcome.rejected
        && outcome.level == ReloadLevel::L3CoreRestart
        && after.running
        && process_changed(before, &after)
    {
        let current = state
            .routing
            .read()
            .ok()
            .and_then(|routing| routing.current.clone());
        current.is_some_and(|current| {
            read_runtime_yaml(&state.hot_reload.runtime_yaml_path())
                .is_some_and(|bytes| runtime_yaml_hash(&bytes) == current.file_hash)
        })
    } else {
        false
    };
    state.update_cached_runtime(after.clone());
    transition.finish(reload_update(
        &outcome,
        before,
        &after,
        candidate,
        previous_yaml_restored,
    ));
    (outcome, after)
}

#[cfg(test)]
impl AppState {
    pub(crate) fn publish_test_topology(&self, topology: CompiledRoutingTopology) {
        self.cached_runtime.write().unwrap().running = true;
        self.cached_runtime.write().unwrap().controller_port = 0;
        self.finish_routing_transition(RoutingUpdate::NewSession(Some(AppliedRouting {
            topology: Arc::new(topology),
            relay_paths: CompiledRelayPaths::default(),
            file_hash: "fixture".into(),
        })));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied(name: &str) -> AppliedRouting {
        AppliedRouting {
            topology: Arc::new(CompiledRoutingTopology {
                node_names: [("node".to_owned(), name.to_owned())].into_iter().collect(),
                ..CompiledRoutingTopology::default()
            }),
            relay_paths: CompiledRelayPaths::default(),
            file_hash: name.to_owned(),
        }
    }

    fn live(pid: u32, revision: &str, level: ReloadLevel) -> CoreRuntimeStatus {
        CoreRuntimeStatus {
            running: true,
            pid: Some(pid),
            started_at: Some(format!("start-{pid}")),
            last_reload_at: Some(revision.to_owned()),
            last_reload_level: Some(level),
            ..CoreRuntimeStatus::default()
        }
    }

    fn outcome(level: ReloadLevel, applied: bool) -> ReloadOutcome {
        ReloadOutcome {
            applied,
            level,
            skipped_unchanged: false,
            rejected: !applied,
            config_hash: None,
            replayed_groups: 0,
            shifted_ports: Vec::new(),
            warnings: Vec::new(),
            error: None,
            applied_at: String::new(),
        }
    }

    #[test]
    fn routing_version_rejects_selection_and_topology_aba() {
        let mut publication = RoutingPublication::default();
        publication.finish(RoutingUpdate::NewSession(Some(applied("route-a"))));
        let (original, original_topology) = publication.snapshot();

        publication.bump_route_selection();
        publication.bump_route_selection();
        let (switched_back, switched_topology) = publication.snapshot();
        assert_eq!(original.core_session_id, switched_back.core_session_id);
        assert_eq!(original.topology_gen, switched_back.topology_gen);
        assert_eq!(
            original.route_selection_gen + 2,
            switched_back.route_selection_gen
        );
        assert!(Arc::ptr_eq(&original_topology, &switched_topology));
        assert!(!publication.is_current(original));

        publication.finish(RoutingUpdate::Reload(Some(applied("route-b"))));
        publication.finish(RoutingUpdate::Reload(Some(applied("route-a"))));
        let (reloaded_back, reloaded_topology) = publication.snapshot();
        assert_eq!(original_topology.node_names, reloaded_topology.node_names);
        assert_eq!(original.topology_gen + 2, reloaded_back.topology_gen);
        assert!(!publication.is_current(switched_back));
        assert!(publication.is_current(reloaded_back));
    }

    #[test]
    fn routing_reload_requires_live_receipt_and_preserves_preflight_rejection() {
        let mut publication = RoutingPublication::default();
        publication.finish(RoutingUpdate::NewSession(Some(applied("old"))));
        let (original, original_topology) = publication.snapshot();
        let before = live(10, "old", ReloadLevel::L3CoreRestart);
        let l2_applied = outcome(ReloadLevel::L2HotReload, true);
        let l2_rejected = outcome(ReloadLevel::L2HotReload, false);

        publication.transitioning = true;
        assert_eq!(publication.snapshot().0, TopologyVersion::default());
        assert!(!publication.is_current(original));
        publication.finish(reload_update(&l2_rejected, &before, &before, None, false));
        assert!(publication.is_current(original));
        assert!(Arc::ptr_eq(&original_topology, &publication.snapshot().1));
        assert!(matches!(
            reload_update(
                &l2_applied,
                &before,
                &before,
                Some(applied("not-live")),
                false
            ),
            RoutingUpdate::Unconfirmed
        ));

        let after = live(10, "new", ReloadLevel::L2HotReload);
        publication.finish(reload_update(
            &l2_applied,
            &before,
            &after,
            Some(applied("new")),
            false,
        ));
        let (version, topology) = publication.snapshot();
        assert_eq!(version.core_session_id, original.core_session_id);
        assert_eq!(
            topology.node_names.get("node").map(String::as_str),
            Some("new")
        );
        assert!(Arc::ptr_eq(
            &publication.previous.as_ref().unwrap().0.topology,
            &original_topology,
        ));
        assert!(!publication.is_current(original));

        let mut unconfirmed = l2_rejected;
        unconfirmed.error =
            Some("L2 hot reload failed (active core untouched): timeout".to_owned());
        publication.finish(reload_update(&unconfirmed, &after, &after, None, false));
        assert!(publication.snapshot().1.node_names.is_empty());
        assert!(!publication.is_current(version));
    }

    #[test]
    fn routing_l3_rollback_reuses_only_verified_old_topology_in_new_session() {
        let mut publication = RoutingPublication::default();
        publication.finish(RoutingUpdate::NewSession(Some(applied("old"))));
        let (original, original_topology) = publication.snapshot();
        let before = live(10, "old", ReloadLevel::L2HotReload);
        let restarted = live(11, "restored", ReloadLevel::L3CoreRestart);
        let rejection = outcome(ReloadLevel::L3CoreRestart, false);

        assert!(matches!(
            reload_update(&rejection, &before, &restarted, None, false),
            RoutingUpdate::NewSession(None)
        ));
        publication.finish(reload_update(&rejection, &before, &restarted, None, true));
        let (restored, restored_topology) = publication.snapshot();
        assert_eq!(restored.core_session_id, original.core_session_id + 1);
        assert!(Arc::ptr_eq(&restored_topology, &original_topology));
        assert!(!publication.is_current(original));
        assert!(publication.previous.is_none());

        publication.finish(reload_update(
            &rejection,
            &restarted,
            &CoreRuntimeStatus::default(),
            None,
            false,
        ));
        let (stopped, stopped_topology) = publication.snapshot();
        assert_eq!(stopped.core_session_id, restored.core_session_id + 1);
        assert!(stopped_topology.node_names.is_empty());
        assert!(!publication.is_current(stopped));
    }

    #[test]
    fn routing_receipt_accepts_tun_only_rewrite_but_not_a_different_dialer() {
        let yaml = "proxies: [{name: exit, dialer-proxy: first}]\ntun: {enable: false}\n";
        let compiled = CompiledCoreConfig {
            yaml: yaml.to_owned(),
            value: apply_yaml_merge_patch(&Default::default(), yaml).unwrap(),
            group_mappings: Vec::new(),
            active_selections: Default::default(),
            node_id_to_proxy_name: Default::default(),
            stats: Default::default(),
            validation: Default::default(),
            sha256: runtime_yaml_hash(yaml.as_bytes()),
            topology: CompiledRoutingTopology::default(),
        };
        let tun_rewritten = yaml.replace("enable: false", "enable: true");
        let receipt = runtime_yaml_hash(tun_rewritten.as_bytes());
        assert!(matches_applied_routing(
            &compiled,
            tun_rewritten.as_bytes(),
            &receipt
        ));
        assert!(!matches_applied_routing(
            &compiled,
            yaml.as_bytes(),
            &receipt
        ));
        let dialer_changed = yaml.replace("dialer-proxy: first", "dialer-proxy: second");
        assert!(!matches_applied_routing(
            &compiled,
            dialer_changed.as_bytes(),
            &runtime_yaml_hash(dialer_changed.as_bytes()),
        ));
        // UTF-8 BOM + secret/TUN route-exclude drift must still match applied routing so
        // zero-downtime handoff adoption never drops live `CompiledRoutingTopology`.
        let bom_tun_drift = format!(
            "\u{feff}secret: rotated-handoff-secret\nproxies: [{{name: exit, dialer-proxy: first}}]\ntun:\n  enable: true\n  route-exclude-address:\n    - 203.0.113.0/24\n"
        );
        let bom_receipt = runtime_yaml_hash(bom_tun_drift.as_bytes());
        assert!(matches_applied_routing(
            &compiled,
            bom_tun_drift.as_bytes(),
            &bom_receipt,
        ));
    }

    #[test]
    fn routing_receipt_detects_top_level_listeners_drift() {
        let yaml = concat!(
            "proxies: [{name: bo-exit, type: trojan}]\n",
            "proxy-groups: [{name: grp-bolivia, type: select, proxies: [bo-exit]}]\n",
            "listeners:\n",
            "  - name: bolivia-in\n",
            "    type: mixed\n",
            "    listen: 127.0.0.1\n",
            "    port: 27999\n",
            "    proxy: grp-bolivia\n",
            "tun: {enable: false}\n",
        );
        let compiled = CompiledCoreConfig {
            yaml: yaml.to_owned(),
            value: apply_yaml_merge_patch(&Default::default(), yaml).unwrap(),
            group_mappings: Vec::new(),
            active_selections: Default::default(),
            node_id_to_proxy_name: Default::default(),
            stats: Default::default(),
            validation: Default::default(),
            sha256: runtime_yaml_hash(yaml.as_bytes()),
            topology: CompiledRoutingTopology::default(),
        };

        // Identical listeners with only TUN toggle drift still matches.
        let tun_only = yaml.replace("enable: false", "enable: true");
        assert!(matches_applied_routing(
            &compiled,
            tun_only.as_bytes(),
            &runtime_yaml_hash(tun_only.as_bytes()),
        ));

        // Changing listener port or target proxy MUST be detected as routing drift.
        let port_changed = yaml.replace("port: 27999", "port: 28000");
        assert!(!matches_applied_routing(
            &compiled,
            port_changed.as_bytes(),
            &runtime_yaml_hash(port_changed.as_bytes()),
        ));

        let proxy_changed = yaml.replace("proxy: grp-bolivia", "proxy: grp-other");
        assert!(!matches_applied_routing(
            &compiled,
            proxy_changed.as_bytes(),
            &runtime_yaml_hash(proxy_changed.as_bytes()),
        ));
    }
}
