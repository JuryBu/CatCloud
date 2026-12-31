use std::collections::{HashMap, HashSet};

use crate::watchdog::chain_probe::PathObservation;

use super::{
    ChainAttributionAction as Action, ChainAttributionOutcome as Outcome, ProbeSample,
    SegmentStatus,
};

#[derive(Default)]
pub(super) struct Evidence {
    pub control: ProbeSample,
    pub local: ProbeSample,
    pub cloud: ProbeSample,
    pub front: ProbeSample,
    pub reference: ProbeSample,
    pub reference_on_current_entry: bool,
    pub cloud_trials_exhaustive: bool,
    pub cloud_trials: Vec<CloudTrial>,
    pub front_trials: Vec<FrontTrial>,
}

pub(super) struct CloudTrial {
    pub id: String,
    pub full_path: ProbeSample,
    pub witness: ProbeSample,
}

pub(super) struct FrontTrial {
    pub id: String,
    pub full_path: ProbeSample,
    pub first_hop: ProbeSample,
    pub same_entry: bool,
    pub shared_landings_verified: bool,
}

pub(super) struct Decision<'a> {
    pub outcome: Outcome,
    pub action: Action,
    pub cloud: Option<&'a str>,
    pub next_front: Option<&'a str>,
    pub note: &'static str,
}

impl<'a> Decision<'a> {
    fn new(outcome: Outcome, action: Action, note: &'static str) -> Self {
        Self {
            outcome,
            action,
            cloud: None,
            next_front: None,
            note,
        }
    }
}

pub(super) fn classify(
    evidence: &Evidence,
    has_front: bool,
    active_cloud: bool,
    affinity: bool,
) -> Decision<'_> {
    if evidence.control.is_healthy() {
        return Decision::new(
            Outcome::TransientSelfHealed,
            Action::KeepCurrent,
            "现行完整路径隔离复测双源恢复",
        );
    }
    if !evidence.control.is_failed() {
        return Decision::new(
            Outcome::Inconclusive,
            Action::KeepCurrent,
            "现行路径未在保真隔离中确认双源全失败",
        );
    }
    if active_cloud {
        if let Some(alternate) = evidence
            .cloud_trials
            .iter()
            .find(|trial| trial.full_path.is_healthy())
        {
            if !affinity && evidence.cloud.is_healthy() && evidence.reference_on_current_entry {
                let mut result = Decision::new(
                    Outcome::Inconclusive,
                    recovery_action(None, evidence),
                    "现行国内云单跳与同入口参照均健康，备选云偶通不足以直接归责国内云",
                );
                result.cloud = Some(&alternate.id);
                return result;
            }
            let action = if affinity {
                Action::RefreshAffinityCloud
            } else {
                Action::VerifyAndSwitchGlobalCloud
            };
            let mut result = Decision::new(
                Outcome::DomesticCloud,
                action,
                "只替换国内云后，同一前置与落地的完整路径双源可达",
            );
            result.cloud = Some(&alternate.id);
            return result;
        }
    }
    let mut healthy_front_paths = evidence
        .front_trials
        .iter()
        .filter(|trial| trial.first_hop.is_healthy() && trial.full_path.is_healthy())
        .peekable();
    let alternate_path_healthy = healthy_front_paths.peek().is_some();
    let verified_switch = healthy_front_paths
        .find(|trial| trial.shared_landings_verified)
        .map(|trial| trial.id.as_str());
    let can_isolate_front = evidence.reference_on_current_entry
        || evidence
            .front_trials
            .iter()
            .any(|trial| trial.same_entry && trial.first_hop.is_healthy());
    if has_front && evidence.front.is_failed() && can_isolate_front {
        let mut result = Decision::new(
            Outcome::FrontHop,
            recovery_action(verified_switch, evidence),
            "现行前置路径双源失败，同入口的独立参照可达",
        );
        result.next_front = verified_switch;
        return result;
    }
    if has_front && evidence.front.is_healthy() && alternate_path_healthy {
        let mut result = Decision::new(
            Outcome::FrontToLanding,
            recovery_action(verified_switch, evidence),
            "现行前置可达，替换前置后同一落地双源可达",
        );
        if verified_switch.is_none() {
            result.note = "前置到落地路径异常，尚未确认新前置能通往全部共享落地";
        }
        result.next_front = verified_switch;
        return result;
    }
    let proven_landing_fault = if has_front {
        evidence.front.is_healthy()
            && !evidence.front_trials.is_empty()
            && evidence
                .front_trials
                .iter()
                .all(|trial| trial.first_hop.is_healthy() && trial.full_path.is_failed())
            && (!active_cloud || evidence.cloud_trials_exhaustive)
            && evidence
                .cloud_trials
                .iter()
                .all(|trial| trial.full_path.is_failed())
    } else {
        active_cloud
            && evidence.reference_on_current_entry
            && evidence.cloud_trials_exhaustive
            && !evidence.cloud_trials.is_empty()
            && evidence
                .cloud_trials
                .iter()
                .all(|trial| trial.witness.is_healthy() && trial.full_path.is_failed())
    };
    if proven_landing_fault && evidence.reference.is_healthy() {
        return Decision::new(
            Outcome::Landing,
            Action::UseVerifiedBusinessBackup,
            "独立上游均可达，但同一落地双源失败；业务组内另有双源可达的有效成员",
        );
    }
    if evidence.local.network_unreachable
        && !evidence.reference.is_healthy()
        && !evidence.cloud.is_healthy()
        && !evidence.front.is_healthy()
        && !evidence
            .cloud_trials
            .iter()
            .any(|trial| trial.witness.is_healthy())
        && !evidence
            .front_trials
            .iter()
            .any(|trial| trial.first_hop.is_healthy() || trial.full_path.is_healthy())
    {
        return Decision::new(
            Outcome::LocalNetwork,
            Action::WaitForLocalNetwork,
            "两条独立国内直连探测均报告本机网络不可达，完整路径也失败",
        );
    }
    Decision::new(
        Outcome::Inconclusive,
        recovery_action(None, evidence),
        "现行路径确认失败，无法排除上游或参照路径异常，不记录落地失稳",
    )
}

fn recovery_action(next_front: Option<&str>, evidence: &Evidence) -> Action {
    if next_front.is_some() {
        Action::SwitchFront
    } else if evidence.reference.is_healthy() {
        Action::TryBusinessBackupWithoutBlame
    } else {
        Action::KeepCurrent
    }
}

pub(super) fn observations(values: Vec<PathObservation>) -> HashMap<String, ProbeSample> {
    let mut result = HashMap::new();
    let mut duplicate = HashSet::new();
    for value in values {
        let sample = match (value.verified_route, value.both_ok) {
            (true, Some(true)) => ProbeSample::healthy(value.delay_ms),
            (true, Some(false)) => ProbeSample::failed(),
            (true, None) => ProbeSample {
                status: SegmentStatus::Incomplete,
                ..ProbeSample::default()
            },
            (false, Some(_)) => ProbeSample {
                status: SegmentStatus::UnverifiedRoute,
                ..ProbeSample::default()
            },
            (false, None) => ProbeSample::default(),
        };
        if result.insert(value.key.clone(), sample).is_some() {
            duplicate.insert(value.key);
        }
    }
    result.retain(|key, _| !duplicate.contains(key));
    result
}
