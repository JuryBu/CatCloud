mod controller;
mod evidence;
mod matrix;
mod routes;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;
use catcloud_core::models::SubscriptionUnavailableReason;
use catcloud_core::preaccel::{PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use tokio::time::{Instant, timeout_at};

use crate::commands::{AppState, TopologyVersion};

use self::controller::Controller;
use super::chain_probe::compare_paths;
use super::policy::DualProbeHealth;

const TOTAL_BUDGET: Duration = Duration::from_millis(6500);
const SNAPSHOT_BUDGET: Duration = Duration::from_millis(450);
const FAST_PROBE_BUDGET: Duration = Duration::from_millis(1100);
const READBACK_RESERVE: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ChainAttributionOutcome {
    LocalNetwork,
    DomesticCloud,
    FrontHop,
    FrontToLanding,
    Landing,
    Inconclusive,
    TransientSelfHealed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ChainAttributionAction {
    KeepCurrent,
    WaitForLocalNetwork,
    VerifyAndSwitchGlobalCloud,
    RefreshAffinityCloud,
    SwitchFront,
    TryBusinessBackupWithoutBlame,
    UseVerifiedBusinessBackup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AttributionOriginKind {
    PrimaryFailover,
    PrimaryReadonly,
    IndependentFailover,
    IndependentReadonly,
    SingleMode,
    PureFront,
    ManualDiagnosis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ChainCloudScope {
    Global,
    Affinity,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SegmentStatus {
    #[default]
    NotProbed,
    UnverifiedRoute,
    Incomplete,
    Healthy,
    Failed,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub(crate) struct ProbeSample {
    pub status: SegmentStatus,
    pub delay_ms: Option<u64>,
    #[serde(skip)]
    network_unreachable: bool,
}

impl ProbeSample {
    fn healthy(delay_ms: Option<u64>) -> Self {
        Self {
            status: SegmentStatus::Healthy,
            delay_ms,
            network_unreachable: false,
        }
    }

    fn failed() -> Self {
        Self {
            status: SegmentStatus::Failed,
            ..Self::default()
        }
    }

    fn is_healthy(self) -> bool {
        self.status == SegmentStatus::Healthy
    }

    fn is_failed(self) -> bool {
        self.status == SegmentStatus::Failed
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChainAttributionSummary {
    pub outcome: ChainAttributionOutcome,
    pub blame_allowed: bool,
    pub node_id: String,
    pub relay_group_id: Option<String>,
    pub from_relay_id: Option<String>,
    pub to_relay_id: Option<String>,
    pub cloud_id: Option<String>,
    pub cloud_scope: Option<ChainCloudScope>,
    pub affinity_group_name: Option<String>,
    pub cloud_selection_rechecked: bool,
    pub alternate_cloud_id: Option<String>,
    pub business_group_id: Option<String>,
    pub business_backup_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_kind: Option<AttributionOriginKind>,
    /// True when the caller supplied an explicit `origin_group_id` whose live selector did not
    /// confirm `node_id` as its active selection (never silently rebound to another group).
    #[serde(default)]
    pub origin_route_unconfirmed: bool,
    pub evidence_note: String,
    pub suggested_action: ChainAttributionAction,
    pub local_network: ProbeSample,
    pub domestic_cloud: ProbeSample,
    pub front_path: ProbeSample,
    pub control_path: ProbeSample,
    pub alternate_path: ProbeSample,
    pub business_backup_path: ProbeSample,
    pub landing_segment: ProbeSample,
    /// True strictly when an alternate domestic cloud trial succeeded end-to-end in isolated
    /// probing (never populated from `front_trials`, preventing 3-hop false-positive cloud blame).
    #[serde(skip)]
    pub(crate) alternate_cloud_healthy: bool,
    /// True only when alternate cloud success is backed by strong domestic-cloud fault proof:
    /// either the active domestic cloud single-hop probe is not healthy, the same-entry business
    /// reference was not healthy, or >= 2 distinct alternate domestic clouds succeeded end-to-end.
    /// Prevents a single incidental alternate-cloud hit from forcing immediate cross-cloud queue
    /// escalation while healthy same-entry peers prove the active cloud is fine.
    #[serde(skip)]
    pub(crate) strong_alternate_cloud_proof: bool,
    /// Upstream proxy-group `(group_name, live_now)` selections verified stable across `assess`
    /// readback, reused by the watchdog before applying same-upstream positive-control penalties
    /// to prevent Mihomo `fallback` auto-switch TOCTOU during candidate probing.
    #[serde(skip)]
    pub(crate) observed_upstream_selections: Vec<(String, String)>,
    /// True strictly when `routes::build` returned a structural non-decomposable topology reason
    /// (non-select LB chain group, nested multi-hop chain, or LB domestic cloud), NEVER true on
    /// timeouts, controller snapshot failures, DB lock misses, or mid-probe route drift.
    #[serde(skip)]
    pub(crate) uncomposable_topology: bool,
    /// True strictly when readback discarded the comparison solely because Mihomo's internal
    /// `PREACCEL_FALLBACK_GROUP` drifted (`before.now != after.now`) while `PREACCEL_SELECT_GROUP`
    /// remained pointed at `PREACCEL_FALLBACK_GROUP`, every other observed group stayed identical,
    /// and routing/config generations stayed completely stable (excluding UI manual switches and
    /// guard-owned switches/restores). Used only to coalesce a lightweight suspect-E2E check
    /// while still holding and never blaming the overseas exit.
    #[serde(skip)]
    pub(crate) fallback_internal_drifted: bool,
    /// True when the owning business group structurally has at least one distinct enabled backup
    /// candidate in its live selector (independent of whether any backup already probed green).
    #[serde(skip)]
    pub(crate) has_business_backup_candidates: bool,
    /// True when this summary must NEVER contribute to shared global cloud incident tracking
    /// (e.g., exhausted/expired subscription early exit, timeout/readback identity-only snapshot
    /// without valid measurements, or unconfirmed origin group route).
    #[serde(skip)]
    pub(crate) cloud_signal_ineligible: bool,
}

impl ChainAttributionSummary {
    pub(crate) fn has_any_valid_measurement(&self) -> bool {
        self.alternate_cloud_healthy
            || self.local_network.status != SegmentStatus::NotProbed
            || self.domestic_cloud.status != SegmentStatus::NotProbed
            || self.front_path.status != SegmentStatus::NotProbed
            || self.control_path.status != SegmentStatus::NotProbed
            || self.alternate_path.status != SegmentStatus::NotProbed
            || self.business_backup_path.status != SegmentStatus::NotProbed
    }

    fn with_origin(
        mut self,
        origin_group_id: Option<&str>,
        origin_kind: Option<AttributionOriginKind>,
    ) -> Self {
        self.origin_group_id = origin_group_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        self.origin_kind = origin_kind;
        self
    }

    fn inconclusive(node_id: &str, note: &str) -> Self {
        Self {
            outcome: ChainAttributionOutcome::Inconclusive,
            blame_allowed: false,
            node_id: node_id.to_owned(),
            relay_group_id: None,
            from_relay_id: None,
            to_relay_id: None,
            cloud_id: None,
            cloud_scope: None,
            affinity_group_name: None,
            cloud_selection_rechecked: false,
            alternate_cloud_id: None,
            business_group_id: None,
            business_backup_id: None,
            origin_group_id: None,
            origin_kind: None,
            origin_route_unconfirmed: false,
            evidence_note: note.to_owned(),
            suggested_action: ChainAttributionAction::KeepCurrent,
            local_network: ProbeSample::default(),
            domestic_cloud: ProbeSample::default(),
            front_path: ProbeSample::default(),
            control_path: ProbeSample::default(),
            alternate_path: ProbeSample::default(),
            business_backup_path: ProbeSample::default(),
            landing_segment: ProbeSample::default(),
            alternate_cloud_healthy: false,
            strong_alternate_cloud_proof: false,
            observed_upstream_selections: Vec::new(),
            uncomposable_topology: false,
            fallback_internal_drifted: false,
            has_business_backup_candidates: false,
            cloud_signal_ineligible: false,
        }
    }
}

/// Detect when readback group drift occurred EXCLUSIVELY inside Mihomo's internal
/// `PREACCEL_FALLBACK_GROUP` (`before.now != after.now`, same `kind`), while:
/// - the route belongs to the global domestic pre-acceleration domain (`is_global_cloud`),
/// - outer `PREACCEL_SELECT_GROUP` remained stably selected on `PREACCEL_FALLBACK_GROUP`, and
/// - every other observed proxy group remained 100% identical.
/// Callers must additionally require `stable(st, expected, cfg_gen)` so UI manual locks,
/// `SmoothRestored`, `SwitchToBackup`, and config reloads are structurally excluded.
fn detect_internal_fallback_drift_only(
    before: &controller::ControllerSnapshot,
    after: &controller::ControllerSnapshot,
    observed_groups: &HashSet<String>,
    is_global_cloud: bool,
) -> bool {
    if !is_global_cloud || !observed_groups.contains(PREACCEL_FALLBACK_GROUP) {
        return false;
    }
    let outer_stable_on_fallback = before
        .proxies
        .get(PREACCEL_SELECT_GROUP)
        .and_then(|v| v.selected())
        == Some(PREACCEL_FALLBACK_GROUP)
        && after
            .proxies
            .get(PREACCEL_SELECT_GROUP)
            .and_then(|v| v.selected())
            == Some(PREACCEL_FALLBACK_GROUP);
    if !outer_stable_on_fallback {
        return false;
    }
    let (Some(before_fb), Some(after_fb)) = (
        before.proxies.get(PREACCEL_FALLBACK_GROUP),
        after.proxies.get(PREACCEL_FALLBACK_GROUP),
    ) else {
        return false;
    };
    if before_fb.kind != after_fb.kind
        || before_fb.all != after_fb.all
        || before_fb.now == after_fb.now
    {
        return false;
    }
    observed_groups.iter().all(|group| {
        group == PREACCEL_FALLBACK_GROUP
            || before
                .proxies
                .get(group)
                .is_some_and(|b| after.proxies.get(group).is_some_and(|a| b == a))
    })
}

fn is_uncomposable_topology_note(note: &str) -> bool {
    matches!(
        note,
        "负载均衡前置没有唯一实际跳点"
            | "多级前置或首跳绑定不明，不能做等价路径对照"
            | "国内云处于负载均衡，不能把单个流量样本绑定到某朵云"
    )
}

pub(super) async fn verify_observed_group_selections(
    st: &AppState,
    expected: &[(String, String)],
) -> bool {
    if expected.is_empty() {
        return true;
    }
    let deadline = Instant::now() + SNAPSHOT_BUDGET;
    let Ok(Some(controller)) = timeout_at(deadline, Controller::from_state(st)).await else {
        return false;
    };
    let Some(snapshot) = controller.snapshot(deadline).await else {
        return false;
    };
    expected.iter().all(|(group, expected_now)| {
        snapshot
            .proxies
            .get(group)
            .and_then(|view| view.selected())
            == Some(expected_now.as_str())
    })
}

pub(crate) async fn diagnose_chain_three_tier(
    st: &AppState,
    node_id: &str,
) -> Result<ChainAttributionSummary, String> {
    let node_id = node_id.trim();
    let (version, topology) = st.routing_snapshot();
    if node_id.is_empty() || !topology.bindings.contains_key(node_id) {
        return Err("节点不在已生效的编译拓扑中".into());
    }
    Ok(assess_with_origin(
        st,
        node_id,
        version,
        None,
        false,
        None,
        Some(AttributionOriginKind::ManualDiagnosis),
        None,
    )
    .await)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn assess_live(
    st: &AppState,
    node_id: &str,
    version: TopologyVersion,
    health: DualProbeHealth,
    urgent: bool,
) -> ChainAttributionSummary {
    assess_with_origin(st, node_id, version, Some(health), urgent, None, None, None).await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn assess_live_with_origin(
    st: &AppState,
    node_id: &str,
    version: TopologyVersion,
    health: DualProbeHealth,
    urgent: bool,
    origin_group_id: Option<&str>,
    origin_kind: Option<AttributionOriginKind>,
    dependent_business_group_id: Option<&str>,
) -> ChainAttributionSummary {
    assess_with_origin(
        st,
        node_id,
        version,
        Some(health),
        urgent,
        origin_group_id,
        origin_kind,
        dependent_business_group_id,
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn assess(
    st: &AppState,
    node_id: &str,
    expected: TopologyVersion,
    health: Option<DualProbeHealth>,
    urgent: bool,
) -> ChainAttributionSummary {
    assess_with_origin(st, node_id, expected, health, urgent, None, None, None).await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn assess_with_origin(
    st: &AppState,
    node_id: &str,
    expected: TopologyVersion,
    health: Option<DualProbeHealth>,
    urgent: bool,
    origin_group_id: Option<&str>,
    origin_kind: Option<AttributionOriginKind>,
    dependent_business_group_id: Option<&str>,
) -> ChainAttributionSummary {
    let deadline = Instant::now() + TOTAL_BUDGET;
    let config_generation = st.config_generation();
    let mut first_snapshot = None;
    let result = timeout_at(
        deadline,
        collect(
            st,
            node_id,
            expected,
            health,
            urgent,
            origin_group_id,
            origin_kind,
            dependent_business_group_id,
            deadline,
            &mut first_snapshot,
        ),
    )
    .await;
    result.unwrap_or_else(|_| {
        if stable(st, expected, config_generation) {
            if let Some(mut earlier) = first_snapshot {
                earlier.evidence_note =
                    "归因超过 6.5 秒，仅保留首次快照中的路径身份（无有效测量，不贡献共享云判定）"
                        .into();
                earlier.cloud_signal_ineligible = true;
                return earlier;
            }
        }
        let mut timeout_summary =
            ChainAttributionSummary::inconclusive(node_id, "归因超过 6.5 秒，未取得完整证据")
                .with_origin(origin_group_id, origin_kind);
        timeout_summary.cloud_signal_ineligible = true;
        timeout_summary
    })
}

fn stable(st: &AppState, expected: TopologyVersion, config_generation: u64) -> bool {
    st.is_routing_version(expected)
        && st.config_generation() == config_generation
        && !st.switching_active.load(Ordering::SeqCst)
        && !st.shutting_down.load(Ordering::SeqCst)
        && !st.probe_running.load(Ordering::SeqCst)
}

/// Pure finalization subscription re-check shared by `collect` and unit tests (F9):
/// verifies not only `routes.current` and `backup_id`/witnesses, but also the actual `next_front`
/// candidate selected by `evidence::classify`. Whenever subscription availability cannot be
/// confirmed (`fresh_unavail == None`) or the selected `next_front` belongs to an unavailable
/// subscription, clears `decision.next_front` and cancels `SwitchFront` while preserving valid
/// front-hop diagnostic evidence. Returns `true` when `routes.current` itself became unavailable
/// (marking the sample ineligible for shared-cloud escalation).
fn reconcile_subscription_availability_at_finalize(
    routes: &routes::Routes,
    decision: &mut evidence::Decision<'_>,
    backup_id: &mut Option<String>,
    fresh_unavail: Option<&HashMap<String, SubscriptionUnavailableReason>>,
) -> bool {
    match fresh_unavail {
        None => {
            *backup_id = None;
            if decision.next_front.is_some() {
                decision.next_front = None;
                if decision.action == ChainAttributionAction::SwitchFront {
                    decision.action = ChainAttributionAction::KeepCurrent;
                    decision.note = "归因收尾时订阅资料暂不可读，取消前置切换建议";
                }
            }
            if decision.outcome == ChainAttributionOutcome::Landing {
                decision.outcome = ChainAttributionOutcome::Inconclusive;
                decision.action = ChainAttributionAction::KeepCurrent;
                decision.note = "归因收尾时订阅资料暂不可读，放弃本次落地归责";
            }
            false
        }
        Some(unavail) => {
            if unavail.is_empty() {
                return false;
            }
            let current_became_unavail = unavail.contains_key(&routes.current.landing.sub_id)
                || routes
                    .current
                    .front
                    .as_ref()
                    .is_some_and(|f| unavail.contains_key(&f.sub_id));
            if let Some(ref bid) = *backup_id
                && routes
                    .references
                    .iter()
                    .find(|r| &r.landing.id == bid)
                    .is_some_and(|r| {
                        unavail.contains_key(&r.landing.sub_id)
                            || r.front
                                .as_ref()
                                .is_some_and(|f| unavail.contains_key(&f.sub_id))
                    })
            {
                *backup_id = None;
            }
            if let Some(nf_id) = decision.next_front {
                let next_front_eligible = routes.fronts.iter().any(|r| {
                    r.front.as_ref().is_some_and(|f| {
                        f.id == nf_id && !unavail.contains_key(&f.sub_id)
                    })
                });
                if !next_front_eligible {
                    decision.next_front = None;
                    if decision.action == ChainAttributionAction::SwitchFront {
                        decision.action = if backup_id.is_some() {
                            ChainAttributionAction::TryBusinessBackupWithoutBlame
                        } else {
                            ChainAttributionAction::KeepCurrent
                        };
                        decision.note = "取证期间候选前置所属订阅已变为不可用，取消前置切换建议";
                    }
                }
            }
            let used_witness_unavail = routes.references.iter().any(|r| {
                unavail.contains_key(&r.landing.sub_id)
                    || r.front
                        .as_ref()
                        .is_some_and(|f| unavail.contains_key(&f.sub_id))
            });
            if current_became_unavail {
                *backup_id = None;
                decision.next_front = None;
                decision.outcome = ChainAttributionOutcome::Inconclusive;
                decision.action = ChainAttributionAction::KeepCurrent;
                decision.note = "取证期间当前路径所属订阅已变为不可用，放弃本次归责与切换建议";
                return true;
            }
            if decision.outcome == ChainAttributionOutcome::Landing
                && (backup_id.is_none() || used_witness_unavail)
            {
                decision.next_front = None;
                decision.outcome = ChainAttributionOutcome::Inconclusive;
                decision.action = ChainAttributionAction::KeepCurrent;
                decision.note = "取证期间相关订阅已变为不可用，放弃本次落地归责";
            }
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn collect(
    st: &AppState,
    node_id: &str,
    expected: TopologyVersion,
    health: Option<DualProbeHealth>,
    urgent: bool,
    origin_group_id: Option<&str>,
    origin_kind: Option<AttributionOriginKind>,
    dependent_business_group_id: Option<&str>,
    deadline: Instant,
    first_snapshot: &mut Option<ChainAttributionSummary>,
) -> ChainAttributionSummary {
    let inconclusive = |note: &str| {
        ChainAttributionSummary::inconclusive(node_id, note)
            .with_origin(origin_group_id, origin_kind)
    };
    let cfg_gen = st.config_generation();
    let (version, topology) = st.routing_snapshot();
    if version != expected || !stable(st, expected, cfg_gen) {
        let mut r = inconclusive("路由代次已变化，或当前不宜取证");
        r.cloud_signal_ineligible = true;
        return r;
    }
    let binding = topology.bindings.get(node_id);
    if matches!(
        binding,
        None | Some(CompiledDialerBinding::Unresolved { .. })
    ) {
        let mut r = inconclusive("编译绑定未解析");
        r.cloud_signal_ineligible = true;
        return r;
    }
    if health.is_some() && matches!(binding, Some(CompiledDialerBinding::Direct)) {
        let mut r = inconclusive("无上游的普通直连由原看门狗逻辑处理");
        r.cloud_signal_ineligible = true;
        return r;
    }
    if !urgent {
        if let Some(DualProbeHealth::FullHealthy(delay_ms)) = health {
            let mut result = inconclusive("后台现行路径双源正常，无需继续归因");
            result.outcome = ChainAttributionOutcome::TransientSelfHealed;
            result.control_path = ProbeSample::healthy(Some(delay_ms));
            return result;
        }
    }
    let cfg = st.snapshot_config();
    let first_read = (Instant::now() + SNAPSHOT_BUDGET).min(deadline);
    let Ok(Some(controller)) = timeout_at(first_read, Controller::from_state(st)).await else {
        let mut r = inconclusive("核心控制器快照不可用");
        r.cloud_signal_ineligible = true;
        return r;
    };
    let Some(snapshot) = controller.snapshot(first_read).await else {
        let mut r = inconclusive("未读到控制器的有效代理与组选择快照");
        r.cloud_signal_ineligible = true;
        return r;
    };
    let origin_spec = match (origin_kind, origin_group_id.map(str::trim).filter(|s| !s.is_empty())) {
        (Some(AttributionOriginKind::PureFront), _) => routes::OriginGroupSpec::PureFrontDependent {
            dependent_business_group_id,
        },
        (_, Some(gid)) => routes::OriginGroupSpec::BusinessGroup(gid),
        _ => routes::OriginGroupSpec::Unspecified,
    };
    let mut routes = match routes::build(st, &cfg, &topology, &snapshot, node_id, origin_spec) {
        Ok(routes) => routes,
        Err(note) => {
            let mut result = inconclusive(note);
            result.cloud_signal_ineligible = true;
            if is_uncomposable_topology_note(note) && health.is_some() {
                result.uncomposable_topology = true;
                let fast_cutoff = (Instant::now() + FAST_PROBE_BUDGET).min(deadline);
                let fast = controller
                    .fast_checks(matrix::local_only_fast_check(), fast_cutoff)
                    .await;
                if let Some(local) = fast.get("local") {
                    result.local_network = local.clone();
                }
            }
            return result;
        }
    };
    if !stable(st, expected, cfg_gen) {
        let mut r = inconclusive("取证前路由代次已变化");
        r.cloud_signal_ineligible = true;
        return r;
    }
    let mut result = inconclusive("现行路径未取得完整对照");
    result.relay_group_id = routes.current.front_group.clone();
    result.from_relay_id = routes.current.front.as_ref().map(|front| front.id.clone());
    result.business_group_id = routes.business_group.clone();
    result.origin_route_unconfirmed = routes.origin_route_unconfirmed;
    result.has_business_backup_candidates = routes.has_business_backup_candidates;
    if let Some(entry) = &routes.current.entry {
        result.cloud_scope = Some(if entry.affinity {
            ChainCloudScope::Affinity
        } else {
            ChainCloudScope::Global
        });
        result.affinity_group_name = entry.affinity.then(|| entry.group_name.clone());
        result.cloud_id = entry.current.as_ref().map(|cloud| cloud.relay.id.clone());
    }
    if routes
        .unavailable_subs
        .contains_key(&routes.current.landing.sub_id)
        || routes
            .current
            .front
            .as_ref()
            .is_some_and(|f| routes.unavailable_subs.contains_key(&f.sub_id))
    {
        result.evidence_note =
            "当前路径所属订阅已到期或流量耗尽，不作为故障对照或落地归责样本".into();
        result.cloud_signal_ineligible = true;
        return result;
    }
    if routes.origin_route_unconfirmed {
        result.cloud_signal_ineligible = true;
    }
    if result.cloud_id.is_some() {
        *first_snapshot = Some(result.clone());
    }
    matrix::filter_candidates(st, &mut routes);
    let fast = if health.is_some() {
        let fast_cutoff = (Instant::now() + FAST_PROBE_BUDGET).min(deadline);
        controller
            .fast_checks(matrix::fast_checks(&routes, &topology), fast_cutoff)
            .await
    } else {
        Default::default()
    };
    let mut matrix = matrix::Matrix::new(&mut routes, &fast);
    let cutoff = deadline - READBACK_RESERVE;
    let isolated = if stable(st, expected, cfg_gen) && Instant::now() < cutoff {
        timeout_at(
            cutoff,
            compare_paths(st, std::mem::take(&mut matrix.paths), cutoff),
        )
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };
    if !stable(st, expected, cfg_gen) {
        let mut r = inconclusive("取证期间路由代次已变化，丢弃对照结果");
        r.cloud_signal_ineligible = true;
        return r;
    }
    if !matrix.observed_groups.is_empty() {
        let Some(readback) = controller.snapshot(deadline).await else {
            if stable(st, expected, cfg_gen) {
                result.evidence_note =
                    "未能在截止前复核组选择，仅保留首次快照中的路径身份（无完整复核，不贡献共享云判定）"
                        .into();
                result.cloud_signal_ineligible = true;
                return result;
            }
            let mut r = inconclusive("复核时路由代次已变化，丢弃首次快照");
            r.cloud_signal_ineligible = true;
            return r;
        };
        let gen_stable = stable(st, expected, cfg_gen);
        if !snapshot.matches_groups(&readback, &matrix.observed_groups) || !gen_stable {
            let changes = snapshot.describe_group_changes(&readback, &matrix.observed_groups);
            let note = if changes.is_empty() {
                "取证复核期间路由代次或探测状态已变化，丢弃对照结果".to_string()
            } else {
                format!(
                    "实际前置、云或业务组选择已变化（{}），丢弃对照结果",
                    changes.join("；")
                )
            };
            let mut drifted = inconclusive(&note);
            drifted.cloud_signal_ineligible = true;
            let is_global_cloud = routes
                .current
                .entry
                .as_ref()
                .is_some_and(|entry| !entry.affinity);
            if gen_stable
                && detect_internal_fallback_drift_only(
                    &snapshot,
                    &readback,
                    &matrix.observed_groups,
                    is_global_cloud,
                )
            {
                drifted.cloud_scope = Some(ChainCloudScope::Global);
                drifted.cloud_id = result.cloud_id.clone();
                drifted.fallback_internal_drifted = true;
            }
            return drifted;
        }
        let mut upstream_selections: Vec<(String, String)> = routes
            .current
            .observed_groups
            .iter()
            .filter_map(|group_name| {
                readback
                    .proxies
                    .get(group_name)
                    .and_then(|view| view.selected())
                    .map(|sel| (group_name.clone(), sel.to_owned()))
            })
            .collect();
        upstream_selections.sort();
        result.observed_upstream_selections = upstream_selections;
        result.cloud_selection_rechecked = result.cloud_id.is_some();
    }
    let (observed, mut backup_id) = matrix.evidence(isolated, &fast, &routes.current);
    let mut decision = evidence::classify(
        &observed,
        routes.current.front.is_some(),
        routes.current.cloud().is_some(),
        routes
            .current
            .entry
            .as_ref()
            .is_some_and(|entry| entry.affinity),
    );
    // Re-check subscription availability non-blockingly before committing Landing blame or
    // recommending a backup/front whose subscription became exhausted/expired mid-probe.
    if decision.outcome == ChainAttributionOutcome::Landing
        || backup_id.is_some()
        || decision.next_front.is_some()
    {
        let fresh_unavail = st
            .storage
            .try_lock()
            .ok()
            .and_then(|db| db.list_subscriptions().ok())
            .map(|subs| {
                catcloud_core::models::collect_unavailable_subscription_ids(
                    &subs,
                    chrono::Utc::now(),
                )
            });
        let current_became_unavail = reconcile_subscription_availability_at_finalize(
            &routes,
            &mut decision,
            &mut backup_id,
            fresh_unavail.as_ref(),
        );
        if current_became_unavail {
            result.cloud_signal_ineligible = true;
        }
    }
    let blame_allowed = decision.outcome == ChainAttributionOutcome::Landing
        && matches!(health, Some(DualProbeHealth::TotalFailure));
    let alternate_cloud_healthy = observed
        .cloud_trials
        .iter()
        .any(|trial| trial.full_path.is_healthy());
    let healthy_alt_cloud_count = observed
        .cloud_trials
        .iter()
        .filter(|trial| trial.full_path.is_healthy())
        .count();
    let strong_alternate_cloud_proof = alternate_cloud_healthy
        && (!observed.cloud.is_healthy()
            || !observed.reference_on_current_entry
            || healthy_alt_cloud_count >= 2);
    let alternate_path = if let Some(id) = decision.cloud {
        observed
            .cloud_trials
            .iter()
            .find(|trial| trial.id == id)
            .map(|trial| trial.full_path)
    } else if let Some(id) = decision.next_front {
        observed
            .front_trials
            .iter()
            .find(|trial| trial.id == id)
            .map(|trial| trial.full_path)
    } else if decision.outcome == ChainAttributionOutcome::FrontToLanding {
        observed
            .front_trials
            .iter()
            .find(|trial| trial.full_path.is_healthy())
            .map(|trial| trial.full_path)
    } else {
        // Diagnostic-only display fallback for UI visibility; routing escalation reads
        // `alternate_cloud_healthy` exclusively so 3-hop front trials never blame the cloud.
        observed
            .cloud_trials
            .iter()
            .find(|trial| trial.full_path.is_healthy())
            .or_else(|| {
                observed
                    .cloud_trials
                    .iter()
                    .find(|trial| trial.full_path.status != SegmentStatus::NotProbed)
            })
            .map(|trial| trial.full_path)
            .or_else(|| {
                observed
                    .front_trials
                    .iter()
                    .find(|trial| trial.full_path.is_healthy())
                    .or_else(|| {
                        observed
                            .front_trials
                            .iter()
                            .find(|trial| trial.full_path.status != SegmentStatus::NotProbed)
                    })
                    .map(|trial| trial.full_path)
            })
    }
    .unwrap_or_default();
    let suggested_action = if decision.outcome == ChainAttributionOutcome::Landing && !blame_allowed
    {
        ChainAttributionAction::TryBusinessBackupWithoutBlame
    } else {
        decision.action
    };
    result.outcome = decision.outcome;
    result.blame_allowed = blame_allowed;
    result.to_relay_id = if suggested_action == ChainAttributionAction::SwitchFront {
        decision.next_front.map(str::to_owned)
    } else {
        None
    };
    result.alternate_cloud_id = decision.cloud.map(str::to_owned);
    result.business_backup_id = backup_id;
    result.evidence_note = if routes.origin_route_unconfirmed {
        format!("来源组已记录但实时选路未确认；{}", decision.note)
    } else {
        decision.note.to_owned()
    };
    result.suggested_action = suggested_action;
    result.local_network = observed.local;
    result.domestic_cloud = observed.cloud;
    result.front_path = observed.front;
    result.control_path = observed.control;
    result.alternate_path = alternate_path;
    result.business_backup_path = observed.reference;
    result.alternate_cloud_healthy = alternate_cloud_healthy;
    result.strong_alternate_cloud_proof = strong_alternate_cloud_proof;
    result
}

pub(crate) fn active_chain_topology(st: &AppState, node_id: &str) -> Option<Value> {
    use CompiledDialerBinding as Binding;
    let (version, topology) = st.routing_snapshot();
    let mut front_id = None;
    let mut group_id = None;
    let mut select_group = None;
    let mut configured_front_id = None;
    let mut selection_source = "not_applicable";
    let mut shared_landing_count = None;
    let mut other_landing_count = None;
    let mut candidates = Vec::new();
    let mut members: &[String] = &[];
    let landing = topology.bindings.get(node_id)?;
    let entry = match landing {
        Binding::ChainNode { node_id, .. } => {
            front_id = Some(node_id.as_str());
            selection_source = "compiled_fixed";
            topology.bindings.get(node_id)
        }
        Binding::ChainGroup {
            group_id: compiled_group,
            is_select_group,
            ..
        } => {
            group_id = Some(compiled_group.as_str());
            select_group = Some(*is_select_group);
            members = topology
                .group_members
                .get(compiled_group)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let dependents = topology.bindings.iter().filter(|(id, binding)| {
                topology.node_names.contains_key(*id)
                    && matches!(binding, Binding::ChainGroup { group_id, .. } if group_id == compiled_group)
            });
            let count = dependents.count();
            shared_landing_count = Some(count);
            other_landing_count = Some(count.saturating_sub(1));
            if *is_select_group {
                candidates = members
                    .iter()
                    .filter_map(|id| {
                        let binding = topology.bindings.get(id)?;
                        if id == node_id
                            || !topology.node_names.contains_key(id)
                            || !matches!(
                                binding,
                                Binding::Direct
                                    | Binding::GlobalPreAccel
                                    | Binding::AffinityPreAccel(_)
                            )
                        {
                            return None;
                        }
                        Some(json!({"node_id": id, "entry_kind": entry_kind(Some(binding))}))
                    })
                    .collect();
                configured_front_id = st
                    .storage
                    .try_lock()
                    .ok()
                    .and_then(|db| db.get_multi_group(compiled_group).ok().flatten())
                    .and_then(|group| group.active_node_id)
                    .filter(|id| members.contains(id));
                selection_source = if configured_front_id.is_some() {
                    "saved_db_selection"
                } else {
                    "unknown"
                };
            } else {
                selection_source = "load_balance_no_unique_front";
            }
            None
        }
        other => Some(other),
    };
    let result = json!({
        "version": version,
        "node_id": node_id,
        "front_id": front_id,
        "configured_front_id": configured_front_id,
        "selection_source": selection_source,
        "selection_verified_live": false,
        "topology_source": "compiled_routing_snapshot",
        "relay_group_id": group_id,
        "is_select_group": select_group,
        "front_member_ids": members,
        "front_candidates": candidates,
        "shared_landing_count": shared_landing_count,
        "other_landing_count": other_landing_count,
        "entry_kind": entry_kind(entry),
        "cloud_id": null,
        "unresolved": matches!(landing, Binding::Unresolved { .. }),
    });
    st.is_routing_version(version).then_some(result)
}

fn entry_kind(binding: Option<&CompiledDialerBinding>) -> &'static str {
    use CompiledDialerBinding as Binding;
    match binding {
        Some(Binding::Direct) => "direct",
        Some(Binding::GlobalPreAccel) => "global_preaccel",
        Some(Binding::AffinityPreAccel(_)) => "affinity_preaccel",
        Some(Binding::ChainNode { .. } | Binding::ChainGroup { .. }) => "multi_level",
        Some(Binding::Unresolved { .. }) | None => "unknown",
    }
}
