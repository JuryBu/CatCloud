//! Per-node evaluation context builder, dynamic filter engine, and multi-group candidate evaluator.

use crate::error::CatResult;
use crate::models::{
    ChainDialerTarget, DEFAULT_COST_EFFECTIVE_FORMULA, DynamicFilterSpec,
    LOCAL_CHAIN_CLONES_SUB_ID, MultiGroup, MultiGroupMode, ProbeKind, ProbeSnapshot, ProxyNode,
    SubscriptionRecord, TriggerRule, infer_builtin_probe_kind, node_instability_tier,
};
use crate::preaccel::normalize_relay_host_key;
use crate::strategy::formula::{DEFAULT_MISSING_PING_MS, EvalContext, FormulaExpr};
use crate::strategy::health_pool::{NodeHealthPool, RuntimeDualHealth, RuntimeNodeHealth};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

/// Build a formula [`EvalContext`] from a node record and its optional latest probe snapshot.
pub fn build_eval_context(node: &ProxyNode, snapshot: Option<&ProbeSnapshot>) -> EvalContext {
    build_eval_context_for_probe(node, snapshot, None)
}

/// Build a formula [`EvalContext`] while prioritizing a group's `primary_probe_id` when present.
pub fn build_eval_context_for_probe(
    node: &ProxyNode,
    snapshot: Option<&ProbeSnapshot>,
    primary_probe_id: Option<&str>,
) -> EvalContext {
    let multiplier = if node.multiplier.is_finite() && node.multiplier >= 0.0 {
        node.multiplier
    } else {
        1.0
    };

    let Some(snap) = snapshot.filter(|s| s.has_real_probe_data()) else {
        return EvalContext {
            up_mbps: 0.0,
            down_mbps: 0.0,
            ping_ms: DEFAULT_MISSING_PING_MS,
            jitter_ms: 0.0,
            loss_pct: 100.0,
            multiplier,
            keepalive_ok: false,
            google_clean: false,
            ip_clean: false,
            unlocked: false,
            is_443_native: node.is_443_native,
            ok: false,
            per_probe_up_mbps: HashMap::new(),
            per_probe_down_mbps: HashMap::new(),
            per_probe_ping_ms: HashMap::new(),
            per_probe_ok: HashMap::new(),
            unlocked_sites: HashMap::new(),
        };
    };

    let primary_id = primary_probe_id
        .map(str::trim)
        .filter(|id| !id.is_empty());

    let ok = primary_id
        .and_then(|pid| snap.per_probe_ok.get(pid).copied())
        .unwrap_or(snap.ok);

    let builtin_upload_failed = snap.per_probe_ok.get("builtin_upload") == Some(&false);
    let builtin_download_failed = snap.per_probe_ok.get("builtin_download") == Some(&false);

    // Never let a latest-failed throughput probe (`per_probe_ok[pid] == false`) feed a
    // UI-backfilled historical high rate into scoring or ranking formulas.
    let per_probe_up_mbps: HashMap<String, f64> = snap
        .per_probe_up_mbps
        .iter()
        .filter(|(pid, v)| v.is_finite() && snap.per_probe_ok.get(pid.as_str()) != Some(&false))
        .map(|(k, &v)| (k.clone(), v))
        .collect();
    let per_probe_down_mbps: HashMap<String, f64> = snap
        .per_probe_down_mbps
        .iter()
        .filter(|(pid, v)| v.is_finite() && snap.per_probe_ok.get(pid.as_str()) != Some(&false))
        .map(|(k, &v)| (k.clone(), v))
        .collect();

    let primary_upload_explicitly_failed = primary_id.is_some_and(|pid| {
        snap.per_probe_ok.get(pid) == Some(&false)
            && (snap.per_probe_up_mbps.contains_key(pid)
                || matches!(infer_builtin_probe_kind(pid), Some(ProbeKind::Upload))
                || pid.to_ascii_lowercase().contains("upload"))
    });
    let primary_download_explicitly_failed = primary_id.is_some_and(|pid| {
        snap.per_probe_ok.get(pid) == Some(&false)
            && (snap.per_probe_down_mbps.contains_key(pid)
                || matches!(infer_builtin_probe_kind(pid), Some(ProbeKind::Download))
                || pid.to_ascii_lowercase().contains("download"))
    });
    let all_recorded_uploads_failed =
        !snap.per_probe_up_mbps.is_empty() && per_probe_up_mbps.is_empty();
    let all_recorded_downloads_failed =
        !snap.per_probe_down_mbps.is_empty() && per_probe_down_mbps.is_empty();

    let up_mbps = if primary_upload_explicitly_failed {
        0.0
    } else {
        primary_id
            .and_then(|pid| per_probe_up_mbps.get(pid).copied())
            .or_else(|| {
                (!builtin_upload_failed && !all_recorded_uploads_failed)
                    .then_some(snap.up_mbps)
                    .flatten()
                    .filter(|v| v.is_finite())
            })
            .or_else(|| {
                per_probe_up_mbps
                    .values()
                    .copied()
                    .fold(None, |acc: Option<f64>, v| Some(acc.map_or(v, |a| a.max(v))))
            })
            .unwrap_or(0.0)
    };

    let down_mbps = if primary_download_explicitly_failed {
        0.0
    } else {
        primary_id
            .and_then(|pid| per_probe_down_mbps.get(pid).copied())
            .or_else(|| {
                (!builtin_download_failed && !all_recorded_downloads_failed)
                    .then_some(snap.down_mbps)
                    .flatten()
                    .filter(|v| v.is_finite())
            })
            .or_else(|| {
                per_probe_down_mbps
                    .values()
                    .copied()
                    .fold(None, |acc: Option<f64>, v| Some(acc.map_or(v, |a| a.max(v))))
            })
            .unwrap_or(0.0)
    };

    let primary_explicitly_failed =
        primary_id.and_then(|pid| snap.per_probe_ok.get(pid).copied()) == Some(false);

    let primary_is_latency = primary_id.is_some_and(|pid| {
        if let Some(kind) = infer_builtin_probe_kind(pid) {
            return kind == ProbeKind::Latency;
        }
        // For custom probe IDs without a registry lookup here, reject probes that clearly produce
        // throughput/unlock results and require an explicit latency/ping whitelist token so
        // non-latency probes like `netflix_check` are never mistaken for latency.
        if snap.per_probe_up_mbps.contains_key(pid)
            || snap.per_probe_down_mbps.contains_key(pid)
            || snap.unlocked_sites.contains_key(pid)
        {
            return false;
        }
        let lower = pid.to_ascii_lowercase();
        let has_latency_token = lower == "builtin_latency"
            || lower.contains("latency")
            || lower.contains("ping");
        let has_non_latency_token = lower.contains("upload")
            || lower.contains("download")
            || lower.contains("unlock")
            || lower.contains("keepalive")
            || lower.contains("google_cn");
        has_latency_token && !has_non_latency_token
    });

    let ping_ms = if primary_explicitly_failed {
        DEFAULT_MISSING_PING_MS
    } else {
        primary_id
            .filter(|_| primary_is_latency)
            .and_then(|pid| snap.per_probe_ping_ms.get(pid).copied())
            .filter(|v| v.is_finite() && *v > 0.0)
            .or_else(|| snap.latency_ms.filter(|v| v.is_finite() && *v > 0.0))
            .unwrap_or(DEFAULT_MISSING_PING_MS)
    };

    let jitter_ms = snap.jitter_ms.filter(|v| v.is_finite()).unwrap_or(0.0);
    let loss_pct = snap
        .loss_pct
        .filter(|v| v.is_finite())
        .unwrap_or(if ok { 0.0 } else { 100.0 });

    let keepalive_ok = snap.keepalive_60s_ok.unwrap_or(false);
    let google_clean = snap.google_clean.unwrap_or(false);
    let ip_clean = snap.ip_clean.unwrap_or(false);
    let effective_unlocked_sites = snap.effective_unlocked_sites();
    let unlocked =
        !effective_unlocked_sites.is_empty() && effective_unlocked_sites.values().all(|&v| v);

    EvalContext {
        up_mbps,
        down_mbps,
        ping_ms,
        jitter_ms,
        loss_pct,
        multiplier,
        keepalive_ok,
        google_clean,
        ip_clean,
        unlocked,
        is_443_native: node.is_443_native,
        ok,
        per_probe_up_mbps,
        per_probe_down_mbps,
        per_probe_ping_ms: snap.per_probe_ping_ms.clone(),
        per_probe_ok: snap.per_probe_ok.clone(),
        unlocked_sites: effective_unlocked_sites,
    }
}

/// Evaluate whether a node matches all constraints in a [`DynamicFilterSpec`].
pub fn evaluate_dynamic_filter(
    node: &ProxyNode,
    snap: Option<&ProbeSnapshot>,
    filter: &DynamicFilterSpec,
) -> CatResult<bool> {
    evaluate_dynamic_filter_for_probe(node, snap, filter, None)
}

/// Evaluate whether a node matches all constraints in a [`DynamicFilterSpec`] while honoring
/// an optional group `primary_probe_id` (matching [`evaluate_group_candidates`]).
pub fn evaluate_dynamic_filter_for_probe(
    node: &ProxyNode,
    snap: Option<&ProbeSnapshot>,
    filter: &DynamicFilterSpec,
    primary_probe_id: Option<&str>,
) -> CatResult<bool> {
    let parsed_expr = match filter.expr.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(FormulaExpr::parse(raw)?),
        _ => None,
    };
    let ctx = build_eval_context_for_probe(node, snap, primary_probe_id);
    evaluate_dynamic_filter_preparsed(node, snap, filter, parsed_expr.as_ref(), &ctx)
}

fn evaluate_dynamic_filter_preparsed(
    node: &ProxyNode,
    snap: Option<&ProbeSnapshot>,
    filter: &DynamicFilterSpec,
    parsed_expr: Option<&FormulaExpr>,
    ctx: &EvalContext,
) -> CatResult<bool> {
    if !node.enabled {
        return Ok(false);
    }

    if !filter.sub_ids.is_empty() {
        let matched = filter
            .sub_ids
            .iter()
            .any(|sid| sid.trim() == node.sub_id.as_str());
        if !matched {
            return Ok(false);
        }
    }

    if !filter.region_codes.is_empty() {
        let matched = filter
            .region_codes
            .iter()
            .any(|rc| rc.trim().eq_ignore_ascii_case(node.region_code.trim()));
        if !matched {
            return Ok(false);
        }
    }

    if let Some(max_mult) = filter.max_multiplier {
        if max_mult.is_finite() && (!node.multiplier.is_finite() || node.multiplier > max_mult + 1e-9) {
            return Ok(false);
        }
    }

    if !filter.protocols.is_empty() {
        let matched = filter
            .protocols
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(node.protocol.trim()));
        if !matched {
            return Ok(false);
        }
    }

    if filter.require_google_clean {
        let clean = snap.and_then(|s| s.google_clean).unwrap_or(false);
        if !clean {
            return Ok(false);
        }
    }

    if let Some(req_443) = filter.require_443_native {
        if node.is_443_native != req_443 {
            return Ok(false);
        }
    }

    if let Some(expr) = parsed_expr {
        if !expr.eval_bool(ctx)? {
            return Ok(false);
        }
    }

    Ok(true)
}

/// Evaluation outcome for one candidate node within a multi-group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvaluatedCandidate {
    pub node_id: String,
    pub node_name: String,
    pub region_code: String,
    pub multiplier: f64,
    pub ok: bool,
    pub passed_hard_gates: bool,
    pub failed_hard_gates: Vec<String>,
    /// True when the candidate is `ok == true` and does not trip any `trigger_rules`.
    pub meets_thresholds: bool,
    /// Indices into `group.trigger_rules` that evaluated to `true` for this node.
    pub triggered_rule_indices: Vec<usize>,
    pub score: f64,
    /// True when this node uses an effective explicit chain dialer (`chain_dialer`), used to
    /// place chained landings behind healthy direct/single-hop peers as last-resort fallbacks.
    #[serde(default)]
    pub is_chained: bool,
    /// True when this chained node rides on a healthy multi-front relay pool (`>= 2` provably
    /// usable front members), allowing it to rank on par with single-hop primary nodes.
    #[serde(default)]
    pub is_pooled_chain: bool,
    /// True when this node is designated in `group.fallback_member_node_ids`.
    #[serde(default)]
    pub is_fallback_member: bool,
    /// RFC 3339 timestamp of the latest probe snapshot backing this candidate evaluation, if any.
    #[serde(default)]
    pub tested_at: Option<String>,
}

impl EvaluatedCandidate {
    /// Return `true` iff this candidate should remain subject to single-front chain demotion.
    pub fn is_single_front_demoted(&self) -> bool {
        self.is_chained && !self.is_pooled_chain
    }
}

/// Evaluation record of a single [`TriggerRule`] against the currently active node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TriggerRuleHit {
    pub rule_index: usize,
    pub expr: String,
    pub triggered: bool,
    pub consecutive_failures_required: u32,
    pub bypass_cooldown_on_disconnect: bool,
}

/// Detailed health & threshold assessment for the currently active node of a group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActiveNodeAssessment {
    pub node_id: String,
    pub in_candidate_pool: bool,
    pub passed_hard_gates: bool,
    pub failed_hard_gates: Vec<String>,
    pub score: Option<f64>,
    pub is_disconnected: bool,
    pub triggered_rules: Vec<TriggerRuleHit>,
    pub any_rule_triggered: bool,
    /// Minimum `consecutive_failures` across triggered rules (clamped to `>= 1`).
    pub required_consecutive_failures: u32,
    /// True when disconnected and disconnect cooldown bypass is enabled.
    pub bypass_cooldown: bool,
}

/// Complete candidate ranking and active-node diagnostic report for a [`MultiGroup`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GroupEvaluationReport {
    pub group_id: String,
    pub mode: MultiGroupMode,
    /// Number of nodes entering this group after membership and dynamic filter selection.
    pub pool_size: usize,
    /// Candidates passing all hard gates, sorted by score descending (NaN last, tie-break by `node_id` asc).
    pub gate_passed: Vec<EvaluatedCandidate>,
    /// Subset of `gate_passed` that are `ok` and pass all threshold trigger rules, sorted identically.
    pub healthy_candidates: Vec<EvaluatedCandidate>,
    /// Pool candidates rejected by one or more hard gates (for diagnostics / UI).
    pub gate_rejected: Vec<EvaluatedCandidate>,
    /// Assessment of `group.active_node_id`, when configured.
    pub active_assessment: Option<ActiveNodeAssessment>,
    /// True when no candidate passed all hard gates.
    pub all_failed_hard_gates: bool,
    /// True when no candidate is both gate-passing and above all trigger thresholds.
    pub all_below_threshold: bool,
}

struct CompiledTrigger<'a> {
    index: usize,
    rule: &'a TriggerRule,
    expr: FormulaExpr,
}

/// Evaluate a [`MultiGroup`] against the current node inventory and latest probe snapshots.
///
/// Steps performed:
/// 1. Pre-parse dynamic filter expression, all `hard_gates`, `formula_expr`, and `trigger_rules`.
/// 2. Assemble the group candidate pool according to `group.mode` (`StickyBest`, `ConditionalPool`,
///    `LoadBalanceConsistentHash`, `LoadBalanceRoundRobin`, `Manual`).
/// 3. Enforce every hard gate expression (all must evaluate to `true`).
/// 4. Score passing candidates using `group.formula_expr` and sort descending with NaN pushed to the
///    bottom and deterministic `node_id` tie-breaking.
/// 5. Evaluate `trigger_rules` for every gate-passing candidate and produce a full assessment for
///    `group.active_node_id` (even if the active node has fallen out of the pool or failed gates).
pub fn evaluate_group_candidates(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snapshots: &HashMap<String, ProbeSnapshot>,
) -> CatResult<GroupEvaluationReport> {
    evaluate_group_candidates_with_runtime(group, nodes, snapshots, None, Instant::now())
}

/// Evaluate a [`MultiGroup`] while fusing live runtime health signals from [`NodeHealthPool`]:
/// - Injects fresh EWMA smoothed latency into `EvalContext.ping_ms`;
/// - Subtracts `penalty_score` for degraded or probation nodes so recovering nodes do not
///   immediately steal the #1 slot;
/// - Ranks actively cooling / unrecovered failed nodes behind healthy candidates while keeping
///   them at the tail of `gate_passed` as last-resort fallbacks (never permanently banned).
pub fn evaluate_group_candidates_with_runtime(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snapshots: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
) -> CatResult<GroupEvaluationReport> {
    evaluate_group_candidates_with_runtime_and_subs(
        group,
        nodes,
        snapshots,
        health_pool,
        now,
        None,
        None,
        Utc::now(),
    )
}

/// Evaluate a [`MultiGroup`] while fusing live runtime health signals from [`NodeHealthPool`]
/// and optional subscription traffic scarcity soft-demotion for high-multiplier (`> 1.0x`) nodes:
/// - Injects fresh EWMA smoothed latency into `EvalContext.ping_ms`;
/// - Subtracts `penalty_score` for degraded or probation nodes so recovering nodes do not
///   immediately steal the #1 slot;
/// - Applies a continuous, zero-cliff scarcity soft penalty to high-multiplier nodes whose
///   subscription (or traced clone source / explicit chain front node subscription) has low
///   remaining traffic quota, without altering `passed_hard_gates` or `meets_thresholds`;
/// - Ranks actively cooling / unrecovered failed nodes behind healthy candidates while keeping
///   them at the tail of `gate_passed` as last-resort fallbacks (never permanently banned).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_group_candidates_with_runtime_and_subs(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snapshots: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    now_utc: DateTime<Utc>,
) -> CatResult<GroupEvaluationReport> {
    evaluate_group_candidates_with_runtime_and_subs_and_groups(
        group,
        nodes,
        snapshots,
        health_pool,
        now,
        subs,
        all_nodes,
        None,
        now_utc,
    )
}

/// Evaluate a [`MultiGroup`] with full runtime health, subscription scarcity, multi-front
/// chain-pool resilience (`all_groups`), and in-group fallback seat stratification.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_group_candidates_with_runtime_and_subs_and_groups(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snapshots: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    now_utc: DateTime<Utc>,
) -> CatResult<GroupEvaluationReport> {
    let formula_str = if group.formula_expr.trim().is_empty() {
        DEFAULT_COST_EFFECTIVE_FORMULA
    } else {
        group.formula_expr.as_str()
    };
    let score_formula = FormulaExpr::parse(formula_str)?;

    let filter_expr = match group
        .dynamic_filter
        .as_ref()
        .and_then(|f| f.expr.as_deref())
        .map(str::trim)
    {
        Some(raw) if !raw.is_empty() => Some(FormulaExpr::parse(raw)?),
        _ => None,
    };

    let mut hard_gates = Vec::with_capacity(group.hard_gates.len());
    for raw in &group.hard_gates {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            hard_gates.push((trimmed.to_string(), FormulaExpr::parse(trimmed)?));
        }
    }

    // Compile only trigger rules with a non-empty formula expression. Entries with an empty or
    // whitespace-only `expr` deliberately skip AST compilation (without raising a syntax error)
    // while remaining in `group.trigger_rules` so `assess_active_node` still honors their
    // `consecutive_failures` and `bypass_cooldown_on_disconnect` settings independently.
    let mut compiled_triggers = Vec::with_capacity(group.trigger_rules.len());
    for (idx, rule) in group.trigger_rules.iter().enumerate() {
        let trimmed = rule.expr.trim();
        if !trimmed.is_empty() {
            compiled_triggers.push(CompiledTrigger {
                index: idx,
                rule,
                expr: FormulaExpr::parse(trimmed)?,
            });
        }
    }

    let member_set: HashSet<&str> = group
        .member_node_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    let primary_probe = group.primary_probe_id.as_deref();
    let full_nodes_slice = all_nodes.unwrap_or(nodes);
    let quota_ctx =
        subs.map(|list| SubscriptionScarcityLookup::new(list, full_nodes_slice, now_utc));
    let chain_resilience = all_groups.map(|groups| {
        crate::models::ChainFrontResilienceIndex::build(full_nodes_slice, groups, subs, now_utc)
    });

    let mut pool_node_ids = HashSet::new();
    let mut gate_passed = Vec::new();
    let mut healthy_candidates = Vec::new();
    let mut gate_rejected = Vec::new();

    for node in nodes {
        if !node.enabled {
            continue;
        }
        let snap = snapshots.get(&node.id);
        let runtime_health = health_pool.and_then(|pool| pool.get(&node.id));
        let mut ctx = build_eval_context_for_probe(node, snap, primary_probe);
        if let Some(rt) = runtime_health {
            apply_runtime_health_to_context(&mut ctx, snap, rt, now);
        }

        let in_pool = match group.mode {
            MultiGroupMode::ConditionalPool => {
                let in_base = member_set.is_empty() || member_set.contains(node.id.as_str());
                if !in_base {
                    false
                } else if let Some(ref filter) = group.dynamic_filter {
                    evaluate_dynamic_filter_preparsed(node, snap, filter, filter_expr.as_ref(), &ctx)?
                } else {
                    true
                }
            }
            MultiGroupMode::StickyBest
            | MultiGroupMode::LoadBalanceConsistentHash
            | MultiGroupMode::LoadBalanceRoundRobin => {
                if !member_set.is_empty() {
                    if !member_set.contains(node.id.as_str()) {
                        false
                    } else if let Some(ref filter) = group.dynamic_filter {
                        evaluate_dynamic_filter_preparsed(
                            node,
                            snap,
                            filter,
                            filter_expr.as_ref(),
                            &ctx,
                        )?
                    } else {
                        true
                    }
                } else if let Some(ref filter) = group.dynamic_filter {
                    evaluate_dynamic_filter_preparsed(node, snap, filter, filter_expr.as_ref(), &ctx)?
                } else {
                    false
                }
            }
            MultiGroupMode::Manual => member_set.contains(node.id.as_str()),
        };

        if !in_pool {
            continue;
        }

        pool_node_ids.insert(node.id.as_str());

        let failed_gates = evaluate_hard_gates(&hard_gates, &ctx, snap)?;
        let passed_hard_gates = failed_gates.is_empty();
        let raw_score = score_formula.eval_f64(&ctx)?;
        let quota_penalty = quota_ctx
            .as_ref()
            .map_or(0.0, |q| q.node_penalty(node, raw_score, ctx.multiplier));
        let score = apply_runtime_penalty(raw_score, runtime_health, snap, now) - quota_penalty;

        let mut triggered_indices = Vec::new();
        for trig in &compiled_triggers {
            if trig.expr.eval_bool(&ctx)? {
                triggered_indices.push(trig.index);
            }
        }

        let meets_thresholds = passed_hard_gates && ctx.ok && triggered_indices.is_empty();

        let tested_at = snap
            .map(|s| s.tested_at.trim())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let is_chained = node.has_effective_chain_dialer();
        let is_pooled_chain = is_chained
            && chain_resilience
                .as_ref()
                .is_some_and(|idx| idx.is_multi_front_pooled(node));
        let is_fallback_member = group.is_fallback_member(&node.id);

        let candidate = EvaluatedCandidate {
            node_id: node.id.clone(),
            node_name: node.name.clone(),
            region_code: node.region_code.clone(),
            multiplier: ctx.multiplier,
            ok: ctx.ok,
            passed_hard_gates,
            failed_hard_gates: failed_gates,
            meets_thresholds,
            triggered_rule_indices: triggered_indices,
            score,
            is_chained,
            is_pooled_chain,
            is_fallback_member,
            tested_at,
        };

        if passed_hard_gates {
            if meets_thresholds {
                healthy_candidates.push(candidate.clone());
            }
            gate_passed.push(candidate);
        } else {
            gate_rejected.push(candidate);
        }
    }

    let effective_fallback_split = group.has_effective_fallback_split(&pool_node_ids);

    gate_passed.sort_by(|a, b| {
        compare_candidates_with_runtime_desc_with_fallback(
            a,
            b,
            snapshots,
            health_pool,
            now,
            effective_fallback_split,
        )
    });
    healthy_candidates.sort_by(|a, b| {
        compare_candidates_with_runtime_desc_with_fallback(
            a,
            b,
            snapshots,
            health_pool,
            now,
            effective_fallback_split,
        )
    });
    gate_rejected.sort_by(|a, b| {
        a.failed_hard_gates
            .len()
            .cmp(&b.failed_hard_gates.len())
            .then_with(|| {
                compare_candidates_with_runtime_desc_with_fallback(
                    a,
                    b,
                    snapshots,
                    health_pool,
                    now,
                    effective_fallback_split,
                )
            })
    });

    let active_assessment = match group.active_node_id.as_deref().map(str::trim) {
        Some(active_id) if !active_id.is_empty() => Some(assess_active_node(
            active_id,
            nodes,
            snapshots,
            health_pool,
            now,
            primary_probe,
            pool_node_ids.contains(active_id),
            &hard_gates,
            &score_formula,
            &group.trigger_rules,
            &compiled_triggers,
            quota_ctx.as_ref(),
        )?),
        _ => None,
    };

    let all_failed_hard_gates = gate_passed.is_empty();
    let all_below_threshold = healthy_candidates.is_empty();

    Ok(GroupEvaluationReport {
        group_id: group.id.clone(),
        mode: group.mode.clone(),
        pool_size: pool_node_ids.len(),
        gate_passed,
        healthy_candidates,
        gate_rejected,
        active_assessment,
        all_failed_hard_gates,
        all_below_threshold,
    })
}

fn apply_runtime_health_to_context(
    ctx: &mut EvalContext,
    snap: Option<&ProbeSnapshot>,
    rt: &RuntimeNodeHealth,
    now: Instant,
) {
    if let Some(ewma) = rt.ewma_latency_ms.filter(|v| v.is_finite() && *v > 0.0) {
        ctx.ping_ms = ewma;
    }

    if rt.is_in_cooldown(now)
        || rt.backoff_stage > 0
        || rt.last_health == Some(RuntimeDualHealth::Failed)
    {
        ctx.ok = false;
    } else if rt.last_health == Some(RuntimeDualHealth::FullHealthy) {
        ctx.ok = true;
    } else if rt.last_health == Some(RuntimeDualHealth::Degraded) && snap.is_none() {
        ctx.ok = true;
    }
}

/// Mild historical score deduction applied when a node suffered a session storm within the
/// last 24 hours (including older 6h..24h storms that have graduated back to `Tier 0`).
pub const INSTABILITY_STORM_SCORE_PENALTY: f64 = 80.0;

/// Mild historical score deduction applied when a node suffered a single `total_outage`
/// within the last 24 hours without any session storm.
pub const INSTABILITY_OUTAGE_SCORE_PENALTY: f64 = 40.0;

/// Compute the gentle 24-hour historical instability score deduction for `snap`.
pub fn instability_score_penalty(snap: Option<&ProbeSnapshot>) -> f64 {
    let Some(s) = snap else {
        return 0.0;
    };
    if s.recent_storm_count > 0 {
        INSTABILITY_STORM_SCORE_PENALTY
    } else if s.recent_instability_count > 0 {
        INSTABILITY_OUTAGE_SCORE_PENALTY
    } else {
        0.0
    }
}

const LOW_QUOTA_RATIO_THRESHOLD: f64 = 0.10;
const LOW_QUOTA_ABS_BYTES: f64 = 15.0 * 1024.0 * 1024.0 * 1024.0;
const LOW_QUOTA_ABS_RATIO_CEILING: f64 = 0.35;

struct SubscriptionScarcityLookup<'a> {
    scarcity_by_sub_id: HashMap<&'a str, f64>,
    node_by_id: HashMap<&'a str, &'a ProxyNode>,
    source_scarcity_by_endpoint: HashMap<(String, String, u16), f64>,
}

impl<'a> SubscriptionScarcityLookup<'a> {
    fn new(subs: &'a [SubscriptionRecord], source_nodes: &'a [ProxyNode], now_utc: DateTime<Utc>) -> Self {
        let mut scarcity_by_sub_id = HashMap::with_capacity(subs.len());
        for sub in subs {
            scarcity_by_sub_id.insert(sub.id.as_str(), subscription_quota_scarcity(sub, now_utc));
        }
        let mut node_by_id = HashMap::with_capacity(source_nodes.len());
        let mut source_scarcity_by_endpoint: HashMap<(String, String, u16), f64> = HashMap::new();
        for n in source_nodes {
            node_by_id.insert(n.id.as_str(), n);
            if n.sub_id == LOCAL_CHAIN_CLONES_SUB_ID {
                continue;
            }
            let scarcity = scarcity_by_sub_id.get(n.sub_id.as_str()).copied().unwrap_or(0.0);
            if scarcity <= 0.0 {
                continue;
            }
            let host_key = normalize_relay_host_key(&n.server);
            if host_key.is_empty() {
                continue;
            }
            let key = (n.protocol.trim().to_ascii_lowercase(), host_key, n.port);
            source_scarcity_by_endpoint
                .entry(key)
                .and_modify(|cur| *cur = cur.max(scarcity))
                .or_insert(scarcity);
        }
        Self {
            scarcity_by_sub_id,
            node_by_id,
            source_scarcity_by_endpoint,
        }
    }

    fn own_scarcity(&self, node: &ProxyNode) -> f64 {
        if node.sub_id != LOCAL_CHAIN_CLONES_SUB_ID {
            return self
                .scarcity_by_sub_id
                .get(node.sub_id.as_str())
                .copied()
                .unwrap_or(0.0);
        }
        let host_key = normalize_relay_host_key(&node.server);
        if host_key.is_empty() {
            return 0.0;
        }
        let key = (node.protocol.trim().to_ascii_lowercase(), host_key, node.port);
        self.source_scarcity_by_endpoint
            .get(&key)
            .copied()
            .unwrap_or(0.0)
    }

    fn node_penalty(&self, node: &ProxyNode, raw_score: f64, node_multiplier: f64) -> f64 {
        if !raw_score.is_finite() {
            return 0.0;
        }
        let own_penalty = compute_scarcity_multiplier_penalty(
            raw_score,
            self.own_scarcity(node),
            node_multiplier,
        );
        let front_penalty = match &node.chain_dialer {
            Some(ChainDialerTarget::Node { node_id }) => {
                let front_id = node_id.trim();
                if front_id.is_empty() || front_id == node.id {
                    0.0
                } else if let Some(front_node) = self.node_by_id.get(front_id).copied() {
                    let front_mult = if front_node.multiplier.is_finite() && front_node.multiplier >= 0.0 {
                        front_node.multiplier
                    } else {
                        1.0
                    };
                    compute_scarcity_multiplier_penalty(
                        raw_score,
                        self.own_scarcity(front_node),
                        front_mult,
                    )
                } else {
                    0.0
                }
            }
            _ => 0.0,
        };
        own_penalty.max(front_penalty)
    }
}

fn subscription_quota_scarcity(sub: &SubscriptionRecord, now_utc: DateTime<Utc>) -> f64 {
    if sub.traffic_total_bytes == 0 {
        return 0.0;
    }
    if sub.is_quota_exhausted() || sub.is_expired_at(now_utc) {
        return 1.0;
    }
    let total = sub.traffic_total_bytes as f64;
    let rem = sub.remaining_bytes() as f64;
    // Unified effective threshold: `max(10% * total, min(15 GiB, 35% * total))`.
    // Guarantees strictly continuous zero-step ramp (`scarcity == 0.0` at `rem == eff_threshold`)
    // across all plan sizes (large 500 GiB plans, mid 100 GiB plans, and small 10–30 GiB plans).
    let eff_threshold = (total * LOW_QUOTA_RATIO_THRESHOLD)
        .max(LOW_QUOTA_ABS_BYTES.min(total * LOW_QUOTA_ABS_RATIO_CEILING));
    if eff_threshold <= 0.0 || rem >= eff_threshold {
        return 0.0;
    }
    ((eff_threshold - rem) / eff_threshold).clamp(0.0, 1.0)
}

fn compute_scarcity_multiplier_penalty(raw_score: f64, scarcity: f64, multiplier: f64) -> f64 {
    if !raw_score.is_finite()
        || !scarcity.is_finite()
        || scarcity <= 0.0
        || !multiplier.is_finite()
        || multiplier <= 1.0 + 1e-6
    {
        return 0.0;
    }
    let s = scarcity.clamp(0.0, 1.0);
    let mult_excess = (multiplier - 1.0).clamp(0.0, 4.0);
    (60.0 * s) * mult_excess
        + raw_score.max(0.0) * (0.30 * s) * (mult_excess / (1.0 + 0.5 * mult_excess))
}

fn apply_runtime_penalty(
    raw_score: f64,
    runtime_health: Option<&RuntimeNodeHealth>,
    snap: Option<&ProbeSnapshot>,
    now: Instant,
) -> f64 {
    if !raw_score.is_finite() {
        return raw_score;
    }
    let rt_penalty = match runtime_health {
        Some(rt) => {
            let eff = rt.effective_penalty_score(now);
            if eff.is_finite() && eff > 0.0 {
                eff
            } else {
                0.0
            }
        }
        None => 0.0,
    };
    let hist_penalty = instability_score_penalty(snap);
    raw_score - rt_penalty - hist_penalty
}

/// Evaluate a single node's score under a group's scoring formula (using the group's `primary_probe_id`).
pub(crate) fn score_node_with_group_formula(
    group: &MultiGroup,
    node: &ProxyNode,
    snapshot: Option<&ProbeSnapshot>,
) -> CatResult<(f64, bool)> {
    let formula_str = if group.formula_expr.trim().is_empty() {
        DEFAULT_COST_EFFECTIVE_FORMULA
    } else {
        group.formula_expr.as_str()
    };
    let formula = FormulaExpr::parse(formula_str)?;
    let ctx = build_eval_context_for_probe(node, snapshot, group.primary_probe_id.as_deref());
    let score = formula.eval_f64(&ctx)?;
    Ok((score, formula.uses_multiplier()))
}

pub(crate) fn evaluate_hard_gates(
    hard_gates: &[(String, FormulaExpr)],
    ctx: &EvalContext,
    snapshot: Option<&ProbeSnapshot>,
) -> CatResult<Vec<String>> {
    let keepalive_untested = snapshot.and_then(|s| s.keepalive_60s_ok).is_none();
    let ip_clean_untested = snapshot.and_then(|s| s.ip_clean).is_none();
    let mut failed = Vec::new();
    for (raw, expr) in hard_gates {
        let need_keepalive_override = keepalive_untested && expr.uses_keepalive_ok();
        let need_ip_clean_override = ip_clean_untested && expr.uses_ip_clean();
        let passed = if need_keepalive_override || need_ip_clean_override {
            let mut gate_ctx = ctx.clone();
            if need_keepalive_override {
                // Node has never been tested for 60s keep-alive (`keepalive_60s_ok == None`):
                // treat `keepalive_ok` as pass within hard gates so untested nodes are not falsely
                // eliminated while still enforcing all other predicates in compound expressions.
                gate_ctx.keepalive_ok = true;
            }
            if need_ip_clean_override {
                // Node has never been tested for IP purity (`ip_clean == None`):
                // treat `ip_clean` as pass within hard gates so untested nodes are not falsely
                // eliminated; explicit `Some(false)` is strictly enforced.
                gate_ctx.ip_clean = true;
            }
            expr.eval_bool(&gate_ctx)?
        } else {
            expr.eval_bool(ctx)?
        };
        if !passed {
            failed.push(raw.clone());
        }
    }
    Ok(failed)
}

#[allow(clippy::too_many_arguments)]
fn assess_active_node(
    active_id: &str,
    nodes: &[ProxyNode],
    snapshots: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    primary_probe: Option<&str>,
    in_candidate_pool: bool,
    hard_gates: &[(String, FormulaExpr)],
    score_formula: &FormulaExpr,
    all_rules: &[TriggerRule],
    compiled_triggers: &[CompiledTrigger<'_>],
    quota_ctx: Option<&SubscriptionScarcityLookup<'_>>,
) -> CatResult<ActiveNodeAssessment> {
    let Some(node) = nodes.iter().find(|n| n.id == active_id) else {
        let allow_bypass = all_rules.is_empty()
            || all_rules.iter().any(|r| r.bypass_cooldown_on_disconnect);
        let required_consecutive_failures = all_rules
            .iter()
            .map(|r| r.consecutive_failures.max(1))
            .min()
            .unwrap_or(1);
        return Ok(ActiveNodeAssessment {
            node_id: active_id.to_string(),
            in_candidate_pool: false,
            passed_hard_gates: false,
            failed_hard_gates: vec!["active node missing from inventory".to_string()],
            score: None,
            is_disconnected: true,
            triggered_rules: Vec::new(),
            any_rule_triggered: false,
            required_consecutive_failures,
            bypass_cooldown: allow_bypass,
        });
    };

    let snap = snapshots.get(&node.id);
    let runtime_health = health_pool.and_then(|pool| pool.get(&node.id));
    let mut ctx = build_eval_context_for_probe(node, snap, primary_probe);
    if let Some(rt) = runtime_health {
        apply_runtime_health_to_context(&mut ctx, snap, rt, now);
    }
    let failed_hard_gates = evaluate_hard_gates(hard_gates, &ctx, snap)?;
    let passed_hard_gates = failed_hard_gates.is_empty();
    let raw_score = score_formula.eval_f64(&ctx)?;
    let quota_penalty = quota_ctx
        .as_ref()
        .map_or(0.0, |q| q.node_penalty(node, raw_score, ctx.multiplier));
    let score = apply_runtime_penalty(raw_score, runtime_health, snap, now) - quota_penalty;
    let is_disconnected = !ctx.ok;

    let mut triggered_rules = Vec::with_capacity(compiled_triggers.len());
    let mut any_rule_triggered = false;
    let mut min_required: Option<u32> = None;

    for trig in compiled_triggers {
        let triggered = trig.expr.eval_bool(&ctx)?;
        let req = trig.rule.consecutive_failures.max(1);
        if triggered {
            any_rule_triggered = true;
            min_required = Some(match min_required {
                Some(cur) => cur.min(req),
                None => req,
            });
        }
        triggered_rules.push(TriggerRuleHit {
            rule_index: trig.index,
            expr: trig.rule.expr.clone(),
            triggered,
            consecutive_failures_required: req,
            bypass_cooldown_on_disconnect: trig.rule.bypass_cooldown_on_disconnect,
        });
    }

    let required_consecutive_failures = min_required.unwrap_or_else(|| {
        all_rules
            .iter()
            .map(|r| r.consecutive_failures.max(1))
            .min()
            .unwrap_or(1)
    });

    let bypass_cooldown = is_disconnected
        && (all_rules.is_empty() || all_rules.iter().any(|r| r.bypass_cooldown_on_disconnect));

    Ok(ActiveNodeAssessment {
        node_id: node.id.clone(),
        in_candidate_pool,
        passed_hard_gates,
        failed_hard_gates,
        score: Some(score),
        is_disconnected,
        triggered_rules,
        any_rule_triggered,
        required_consecutive_failures,
        bypass_cooldown,
    })
}

fn has_probe_data(snap: Option<&ProbeSnapshot>) -> bool {
    snap.is_some_and(ProbeSnapshot::has_real_probe_data)
}

fn runtime_ranking_tier(rt: Option<&RuntimeNodeHealth>, now: Instant) -> u8 {
    let Some(h) = rt else {
        return 0;
    };
    if h.is_in_cooldown(now) {
        3
    } else if h.is_in_l1_stall_cooldown(now) {
        2
    } else if h.backoff_stage > 0 || h.last_health == Some(RuntimeDualHealth::Failed) {
        1
    } else {
        0
    }
}

#[allow(dead_code)]
fn compare_candidates_with_runtime_desc(
    a: &EvaluatedCandidate,
    b: &EvaluatedCandidate,
    snapshots: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
) -> Ordering {
    compare_candidates_with_runtime_desc_with_fallback(a, b, snapshots, health_pool, now, false)
}

/// Return `true` when `snap` carries an explicit hard Google/AI/IP-risk denial
/// (matching desktop `is_softly_google_or_gemini_restricted` / `google_purity_tier == 2`):
/// unprobed (`None`) fields and soft intermittent history (`recent_google_dirty_count > 0`
/// without current denial, or Gemini web `/sorry/index` CAPTCHA-only) return `false`.
fn is_hard_google_or_ai_risk(snap: Option<&ProbeSnapshot>) -> bool {
    snap.is_some_and(|s| {
        s.google_clean == Some(false)
            || s.is_gemini_hard_restricted()
            || s.unlocked_sites.get("claude") == Some(&false)
            || s.unlocked_sites.get("chatgpt") == Some(&false)
            || s.ip_risk_level.as_deref() == Some("proxy_risk")
    })
}

fn compare_candidates_with_runtime_desc_with_fallback(
    a: &EvaluatedCandidate,
    b: &EvaluatedCandidate,
    snapshots: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    effective_fallback_split: bool,
) -> Ordering {
    let a_rt = health_pool.and_then(|pool| pool.get(&a.node_id));
    let b_rt = health_pool.and_then(|pool| pool.get(&b.node_id));

    let a_tier = runtime_ranking_tier(a_rt, now);
    let b_tier = runtime_ranking_tier(b_rt, now);

    if effective_fallback_split {
        // Unified outer eligibility matching desktop `fallback_and_purity_passes`:
        // 1. reachable & non-cooling (`tier < 2 && ok`) before unreachable/cooling;
        // 2. non-hard-risk (`purity_tier < 2`) before explicit Google-dirty / AI-denied /
        //    `proxy_risk` (`purity_tier == 2`), so a hard-dirty primary yields to a healthy
        //    fallback seat while soft-tier-1 primaries (intermittent history or web CAPTCHA)
        //    still stay ahead of fallback seats;
        // 3. primary seats strictly before fallback seats.
        let a_unusable = a_tier >= 2 || !a.ok;
        let b_unusable = b_tier >= 2 || !b.ok;
        if a_unusable != b_unusable {
            return a_unusable.cmp(&b_unusable);
        }
        let a_hard_risk = is_hard_google_or_ai_risk(snapshots.get(&a.node_id));
        let b_hard_risk = is_hard_google_or_ai_risk(snapshots.get(&b.node_id));
        if a_hard_risk != b_hard_risk {
            return a_hard_risk.cmp(&b_hard_risk);
        }
        if a.is_fallback_member != b.is_fallback_member {
            return a.is_fallback_member.cmp(&b.is_fallback_member);
        }
    }

    if a_tier != b_tier {
        return a_tier.cmp(&b_tier);
    }

    // When both candidates are in an active cooldown tier (hard/storm cooldown = 3, L1 stall
    // cooldown = 2), prefer whichever expires sooner before falling back to score ordering.
    if a_tier == 3 {
        let a_rem = a_rt.map(|h| h.cooldown_remaining_sec(now)).unwrap_or(0);
        let b_rem = b_rt.map(|h| h.cooldown_remaining_sec(now)).unwrap_or(0);
        let rem_ord = a_rem.cmp(&b_rem);
        if rem_ord != Ordering::Equal {
            return rem_ord;
        }
    } else if a_tier == 2 {
        let a_rem = a_rt
            .map(|h| h.l1_stall_cooldown_remaining_sec(now))
            .unwrap_or(0);
        let b_rem = b_rt
            .map(|h| h.l1_stall_cooldown_remaining_sec(now))
            .unwrap_or(0);
        let rem_ord = a_rem.cmp(&b_rem);
        if rem_ord != Ordering::Equal {
            return rem_ord;
        }
    }

    let a_instab = node_instability_tier(snapshots.get(&a.node_id))
        .max(a_rt.map_or(0, |h| h.runtime_instability_tier(now)));
    let b_instab = node_instability_tier(snapshots.get(&b.node_id))
        .max(b_rt.map_or(0, |h| h.runtime_instability_tier(now)));
    if a_instab != b_instab {
        return a_instab.cmp(&b_instab);
    }

    let a_probed = has_probe_data(snapshots.get(&a.node_id))
        || a_rt.is_some_and(|h| h.last_probed_at.is_some());
    let b_probed = has_probe_data(snapshots.get(&b.node_id))
        || b_rt.is_some_and(|h| h.last_probed_at.is_some());

    b.meets_thresholds
        .cmp(&a.meets_thresholds)
        .then_with(|| b.ok.cmp(&a.ok))
        .then_with(|| b_probed.cmp(&a_probed))
        .then_with(|| compare_candidates_desc(a, b))
}

/// Descending candidate comparator:
/// 1. `meets_thresholds == true` before `false`
/// 2. healthy (`ok == true`) before failed/untested (`ok == false`)
/// 3. non-demoted (direct or proven multi-front pooled chain) before single-front demoted chains
/// 4. finite higher scores before lower scores (non-finite/NaN last)
/// 5. deterministic `node_id` ascending tie-break.
pub(crate) fn compare_candidates_desc(a: &EvaluatedCandidate, b: &EvaluatedCandidate) -> Ordering {
    b.meets_thresholds
        .cmp(&a.meets_thresholds)
        .then_with(|| b.ok.cmp(&a.ok))
        .then_with(|| a.is_single_front_demoted().cmp(&b.is_single_front_demoted()))
        .then_with(|| match (a.score.is_finite(), b.score.is_finite()) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => Ordering::Equal,
            (true, true) => b.score.total_cmp(&a.score),
        })
        .then_with(|| a.node_id.cmp(&b.node_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{FallbackPolicy, MultiGroup, MultiGroupMode, ProbeSnapshot, ProxyNode, TriggerRule};

    fn test_node(id: &str, name: &str, region: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: "sub-test".to_string(),
            name: name.to_string(),
            protocol: "trojan".to_string(),
            server: "198.51.100.10".to_string(),
            port: 443,
            region_code: region.to_string(),
            multiplier: 1.0,
            is_443_native: true,
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn keepalive_hard_gate_allows_untested_none_and_rejects_explicit_false() {
        let nodes = vec![
            test_node("tw-untested-clean", "TW-Untested-Clean", "TW"),
            test_node("tw-tested-ok", "TW-Tested-Ok", "TW"),
            test_node("tw-tested-fail", "TW-Tested-Fail", "TW"),
            test_node("tw-untested-dirty", "TW-Untested-Dirty", "TW"),
        ];

        let mut snaps = HashMap::new();
        snaps.insert(
            "tw-untested-clean".to_string(),
            ProbeSnapshot {
                node_id: "tw-untested-clean".to_string(),
                tested_at: "2026-11-23T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(25.0),
                down_mbps: Some(150.0),
                google_clean: Some(true),
                keepalive_60s_ok: None,
                ..Default::default()
            },
        );
        snaps.insert(
            "tw-tested-ok".to_string(),
            ProbeSnapshot {
                node_id: "tw-tested-ok".to_string(),
                tested_at: "2026-11-23T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(50.0),
                up_mbps: Some(15.0),
                down_mbps: Some(120.0),
                google_clean: Some(true),
                keepalive_60s_ok: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "tw-tested-fail".to_string(),
            ProbeSnapshot {
                node_id: "tw-tested-fail".to_string(),
                tested_at: "2026-11-23T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(25.0),
                up_mbps: Some(50.0),
                down_mbps: Some(200.0),
                google_clean: Some(true),
                keepalive_60s_ok: Some(false),
                ..Default::default()
            },
        );
        snaps.insert(
            "tw-untested-dirty".to_string(),
            ProbeSnapshot {
                node_id: "tw-untested-dirty".to_string(),
                tested_at: "2026-11-23T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(30.0),
                up_mbps: Some(40.0),
                down_mbps: Some(180.0),
                google_clean: Some(false),
                keepalive_60s_ok: None,
                ..Default::default()
            },
        );

        let group = MultiGroup {
            id: "grp-tw".to_string(),
            name: "测试多选组".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "tw-untested-clean".to_string(),
                "tw-tested-ok".to_string(),
                "tw-tested-fail".to_string(),
                "tw-untested-dirty".to_string(),
            ],
            hard_gates: vec![
                "keepalive_ok == 1".to_string(),
                "google_clean == 1 && keepalive_ok == 1".to_string(),
            ],
            active_node_id: Some("tw-untested-clean".to_string()),
            ..Default::default()
        };

        let report = evaluate_group_candidates(&group, &nodes, &snaps).unwrap();
        assert!(!report.all_failed_hard_gates);
        let passed_ids: Vec<&str> = report.gate_passed.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(passed_ids, vec!["tw-untested-clean", "tw-tested-ok"]);
        assert_eq!(report.healthy_candidates.len(), 2);
        assert_eq!(report.healthy_candidates[0].node_id, "tw-untested-clean");

        // Explicit keepalive_60s_ok == Some(false) and compound google_clean == false must be rejected.
        let rejected_fail = report
            .gate_rejected
            .iter()
            .find(|c| c.node_id == "tw-tested-fail")
            .expect("explicit Some(false) must be rejected");
        assert!(rejected_fail
            .failed_hard_gates
            .iter()
            .any(|g| g == "keepalive_ok == 1"));

        let rejected_dirty = report
            .gate_rejected
            .iter()
            .find(|c| c.node_id == "tw-untested-dirty")
            .expect("google_clean == false must still fail compound keepalive gate");
        assert!(rejected_dirty
            .failed_hard_gates
            .iter()
            .any(|g| g == "google_clean == 1 && keepalive_ok == 1"));

        // Active node assessment must match candidate evaluation semantics.
        let active = report.active_assessment.as_ref().expect("active assessment");
        assert!(active.passed_hard_gates);

        let group_active_fail = MultiGroup {
            active_node_id: Some("tw-tested-fail".to_string()),
            ..group
        };
        let report_active_fail =
            evaluate_group_candidates(&group_active_fail, &nodes, &snaps).unwrap();
        assert!(
            !report_active_fail
                .active_assessment
                .as_ref()
                .expect("active assessment")
                .passed_hard_gates
        );
    }

    #[test]
    fn fallback_and_rejected_rankings_prioritize_healthy_then_probed_then_score() {
        let nodes = vec![
            // Lexicographically smallest ID to prove ordering is driven by probe presence, not tie-break.
            test_node("a-unprobed", "Unprobed", "JP"),
            test_node("n-failed-probed", "Failed-Probed", "JP"),
            test_node("n-ok-low", "Ok-Low", "JP"),
            test_node("n-ok-high", "Ok-High", "JP"),
        ];

        let mut snaps = HashMap::new();
        // Healthy with lower (negative) score from latency penalty alone.
        snaps.insert(
            "n-ok-low".to_string(),
            ProbeSnapshot {
                node_id: "n-ok-low".to_string(),
                tested_at: "2026-11-23T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(200.0),
                up_mbps: Some(0.0),
                down_mbps: Some(0.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        // Healthy with high score.
        snaps.insert(
            "n-ok-high".to_string(),
            ProbeSnapshot {
                node_id: "n-ok-high".to_string(),
                tested_at: "2026-11-23T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(12.0),
                down_mbps: Some(100.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        // Probed but failed (`ok == false`); even with `latency_ms = Some(0.0)` yielding a
        // higher raw numeric score (0.0) than `n-ok-low` (-16.0), it MUST rank behind healthy nodes,
        // and MUST rank ahead of `a-unprobed` despite lexicographically larger ID.
        snaps.insert(
            "n-failed-probed".to_string(),
            ProbeSnapshot {
                node_id: "n-failed-probed".to_string(),
                tested_at: "2026-11-23T00:00:00Z".to_string(),
                ok: false,
                latency_ms: Some(0.0),
                up_mbps: Some(0.0),
                down_mbps: Some(0.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        // `a-unprobed` intentionally omitted from `snaps`.

        // 1. Trigger fallback (`healthy_candidates` empty): `gate_passed` must still rank
        //    healthy high -> healthy low -> probed failed -> unprobed.
        let fallback_group = MultiGroup {
            id: "grp-fallback".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "a-unprobed".to_string(),
                "n-failed-probed".to_string(),
                "n-ok-low".to_string(),
                "n-ok-high".to_string(),
            ],
            trigger_rules: vec![TriggerRule {
                expr: "up_mbps < 100.0".to_string(),
                consecutive_failures: 1,
                bypass_cooldown_on_disconnect: true,
            }],
            fallback_policy: FallbackPolicy::DegradeBestWarn,
            ..Default::default()
        };

        let rep = evaluate_group_candidates(&fallback_group, &nodes, &snaps).unwrap();
        assert!(rep.healthy_candidates.is_empty());
        assert!(rep.all_below_threshold);
        let passed_order: Vec<&str> = rep.gate_passed.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(
            passed_order,
            vec!["n-ok-high", "n-ok-low", "n-failed-probed", "a-unprobed"]
        );

        // 2. When all candidates fail hard gates, `gate_rejected` follows the exact same ranking.
        let strict_group = MultiGroup {
            hard_gates: vec!["site_unlocked(\"nonexistent\") == 1".to_string()],
            ..fallback_group
        };
        let strict_rep = evaluate_group_candidates(&strict_group, &nodes, &snaps).unwrap();
        assert!(strict_rep.all_failed_hard_gates);
        let rejected_order: Vec<&str> = strict_rep
            .gate_rejected
            .iter()
            .map(|c| c.node_id.as_str())
            .collect();
        assert_eq!(
            rejected_order,
            vec!["n-ok-high", "n-ok-low", "n-failed-probed", "a-unprobed"]
        );
    }

    #[test]
    fn legacy_probe_up_trigger_rule_uses_generic_snapshot_fallback() {
        let nodes = vec![test_node("n-tw", "TW-Gold", "TW")];
        let mut snaps = HashMap::new();
        let mut snap = ProbeSnapshot {
            node_id: "n-tw".to_string(),
            tested_at: "2026-11-23T00:00:00Z".to_string(),
            ok: true,
            latency_ms: Some(45.0),
            up_mbps: Some(16.0),
            down_mbps: Some(150.0),
            google_clean: Some(true),
            ..Default::default()
        };
        snap.per_probe_up_mbps.insert("builtin_upload".to_string(), 16.0);
        snaps.insert("n-tw".to_string(), snap);

        let group = MultiGroup {
            id: "grp-legacy".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-tw".to_string()],
            trigger_rules: vec![TriggerRule {
                expr: r#"probe_up("antigravity") < 2.0"#.to_string(),
                consecutive_failures: 2,
                bypass_cooldown_on_disconnect: true,
            }],
            ..Default::default()
        };

        let rep = evaluate_group_candidates(&group, &nodes, &snaps).unwrap();
        assert_eq!(rep.healthy_candidates.len(), 1);
        assert!(rep.healthy_candidates[0].meets_thresholds);
        assert!(rep.healthy_candidates[0].triggered_rule_indices.is_empty());
    }

    #[test]
    fn runtime_health_pool_fuses_ewma_cooldown_probation_and_all_failed_fallback() {
        use std::time::Duration;

        let nodes = vec![
            test_node("n-fast", "JP-Fast", "JP"),
            test_node("n-steady", "SG-Steady", "SG"),
            test_node("n-backup", "TW-Backup", "TW"),
        ];

        // `n-fast` has higher static throughput so it leads when healthy.
        let mut snaps = HashMap::new();
        snaps.insert(
            "n-fast".to_string(),
            ProbeSnapshot {
                node_id: "n-fast".to_string(),
                tested_at: "2026-11-24T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(2.0),
                down_mbps: Some(100.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-steady".to_string(),
            ProbeSnapshot {
                node_id: "n-steady".to_string(),
                tested_at: "2026-11-24T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(60.0),
                up_mbps: Some(1.6),
                down_mbps: Some(100.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-backup".to_string(),
            ProbeSnapshot {
                node_id: "n-backup".to_string(),
                tested_at: "2026-11-24T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(80.0),
                up_mbps: Some(1.2),
                down_mbps: Some(80.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );

        let group = MultiGroup {
            id: "grp-rt".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-fast".to_string(),
                "n-steady".to_string(),
                "n-backup".to_string(),
            ],
            // Simple linear formula where penalty & EWMA ping visibly govern ranking.
            formula_expr: "up_mbps * 100 - ping_ms * 0.5".to_string(),
            ..Default::default()
        };

        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();

        // 1. Baseline: `n-fast` (200 - 20 = 180) > `n-steady` (160 - 30 = 130) > `n-backup` (120 - 40 = 80).
        let rep0 = evaluate_group_candidates_with_runtime(&group, &nodes, &snaps, Some(&pool), t0)
            .unwrap();
        assert_eq!(rep0.healthy_candidates[0].node_id, "n-fast");

        // 2. Live EWMA latency spike on `n-fast` + single Degraded does NOT permanently ban it,
        //    but drops its score below `n-steady` without entering cooldown.
        pool.record_probe_result("n-fast", RuntimeDualHealth::FullHealthy, Some(200.0), t0);
        pool.record_probe_result(
            "n-fast",
            RuntimeDualHealth::Degraded,
            Some(220.0),
            t0 + Duration::from_secs(10),
        );
        pool.record_probe_result(
            "n-steady",
            RuntimeDualHealth::FullHealthy,
            Some(40.0),
            t0 + Duration::from_secs(10),
        );
        let t1 = t0 + Duration::from_secs(15);
        assert!(!pool.is_in_cooldown("n-fast", t1));
        let rep1 = evaluate_group_candidates_with_runtime(&group, &nodes, &snaps, Some(&pool), t1)
            .unwrap();
        assert_eq!(rep1.healthy_candidates[0].node_id, "n-steady");
        // `n-fast` still present and not permanently banned
        assert!(rep1.gate_passed.iter().any(|c| c.node_id == "n-fast"));

        // 3. Confirmed Failed on `n-fast`: enters 60s cooldown and drops behind all healthy nodes,
        //    but remains at tail of `gate_passed`.
        let t2 = t1 + Duration::from_secs(10);
        pool.record_probe_result("n-fast", RuntimeDualHealth::Failed, None, t2);
        assert!(pool.is_in_cooldown("n-fast", t2 + Duration::from_secs(1)));
        let rep2 = evaluate_group_candidates_with_runtime(
            &group,
            &nodes,
            &snaps,
            Some(&pool),
            t2 + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(rep2.healthy_candidates[0].node_id, "n-steady");
        assert!(!rep2.healthy_candidates.iter().any(|c| c.node_id == "n-fast"));
        assert_eq!(
            rep2.gate_passed.last().map(|c| c.node_id.as_str()),
            Some("n-fast")
        );

        // 4. Cooldown expires (65s): 1st FullHealthy is NOT enough to reclaim top rank.
        let t3 = t2 + Duration::from_secs(65);
        pool.record_probe_result("n-fast", RuntimeDualHealth::FullHealthy, Some(30.0), t3);
        let rep3 = evaluate_group_candidates_with_runtime(&group, &nodes, &snaps, Some(&pool), t3)
            .unwrap();
        assert_eq!(rep3.healthy_candidates[0].node_id, "n-steady");
        assert!(!rep3.healthy_candidates.iter().any(|c| c.node_id == "n-fast"));

        // 5. 2nd consecutive FullHealthy lifts cooldown into half-penalty probation (penalty = 80.0):
        //    `n-fast` re-enters healthy_candidates, yet stays behind `n-steady` so it does not flap!
        let t4 = t3 + Duration::from_secs(65);
        pool.record_probe_result("n-fast", RuntimeDualHealth::FullHealthy, Some(30.0), t4);
        assert_eq!(pool.get("n-fast").unwrap().probation_remaining, 1);
        let rep4 = evaluate_group_candidates_with_runtime(&group, &nodes, &snaps, Some(&pool), t4)
            .unwrap();
        assert!(rep4.healthy_candidates.iter().any(|c| c.node_id == "n-fast"));
        assert_eq!(rep4.healthy_candidates[0].node_id, "n-steady");

        // 6. 3rd FullHealthy clears probation -> `n-fast` recovers full weight and retakes #1.
        let t5 = t4 + Duration::from_secs(65);
        pool.record_probe_result("n-fast", RuntimeDualHealth::FullHealthy, Some(30.0), t5);
        pool.record_probe_result("n-fast", RuntimeDualHealth::FullHealthy, Some(30.0), t5 + Duration::from_secs(20));
        let rep5 = evaluate_group_candidates_with_runtime(
            &group,
            &nodes,
            &snaps,
            Some(&pool),
            t5 + Duration::from_secs(25),
        )
        .unwrap();
        assert_eq!(rep5.healthy_candidates[0].node_id, "n-fast");

        // 7. All nodes fail into cooldown simultaneously -> `gate_passed` MUST still return all 3
        //    as last-resort fallbacks, ordering the soonest-expiring cooldown first!
        let t6_pre = t5 + Duration::from_secs(40);
        pool.record_probe_result("n-fast", RuntimeDualHealth::Failed, None, t6_pre); // stage 1 -> 60s
        let t6 = t6_pre + Duration::from_secs(65);
        pool.record_probe_result("n-fast", RuntimeDualHealth::Failed, None, t6); // cooldown expired -> stage 2 -> 180s
        pool.record_probe_result("n-steady", RuntimeDualHealth::Failed, None, t6); // stage 1 -> 60s
        pool.record_probe_result("n-backup", RuntimeDualHealth::Failed, None, t6 + Duration::from_secs(5)); // stage 1 -> 60s (expires later than n-steady)

        let rep_all_down = evaluate_group_candidates_with_runtime(
            &group,
            &nodes,
            &snaps,
            Some(&pool),
            t6 + Duration::from_secs(10),
        )
        .unwrap();
        assert!(rep_all_down.healthy_candidates.is_empty());
        assert_eq!(rep_all_down.gate_passed.len(), 3);
        assert_eq!(rep_all_down.gate_passed[0].node_id, "n-steady");
        assert_eq!(rep_all_down.gate_passed[2].node_id, "n-fast");
    }

    #[test]
    fn evaluated_candidate_populates_tested_at_from_probe_snapshot() {
        let nodes = vec![
            test_node("n-probed", "JP Probed", "JP"),
            test_node("n-unprobed", "TW Unprobed", "TW"),
        ];
        let mut snaps = HashMap::new();
        let snap = ProbeSnapshot {
            node_id: "n-probed".to_string(),
            ok: true,
            latency_ms: Some(55.0),
            up_mbps: Some(20.0),
            down_mbps: Some(100.0),
            tested_at: "2026-11-27T01:40:00Z".to_string(),
            ..Default::default()
        };
        snaps.insert("n-probed".to_string(), snap);

        let group = MultiGroup {
            id: "g-tested-at".to_string(),
            name: "TestedAtGroup".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-probed".to_string(), "n-unprobed".to_string()],
            hard_gates: Vec::new(),
            formula_expr: "100".to_string(),
            trigger_rules: Vec::new(),
            ..Default::default()
        };

        let report = evaluate_group_candidates(&group, &nodes, &snaps).unwrap();
        let probed = report
            .gate_passed
            .iter()
            .find(|c| c.node_id == "n-probed")
            .expect("probed candidate");
        assert_eq!(probed.tested_at.as_deref(), Some("2026-11-27T01:40:00Z"));

        let unprobed = report
            .gate_passed
            .iter()
            .find(|c| c.node_id == "n-unprobed")
            .expect("unprobed candidate");
        assert_eq!(unprobed.tested_at, None);
    }

    #[test]
    fn build_eval_context_penalizes_missing_or_non_positive_latency_and_ignores_non_latency_primary() {
        let node = test_node("n-eval", "JP-Eval", "JP");

        // 1. Snapshot with ok=true but missing latency_ms MUST get DEFAULT_MISSING_PING_MS (never 0ms!).
        let no_lat_snap = ProbeSnapshot {
            node_id: "n-eval".to_string(),
            ok: true,
            latency_ms: None,
            ..Default::default()
        };
        let ctx_missing = build_eval_context_for_probe(&node, Some(&no_lat_snap), None);
        assert_eq!(ctx_missing.ping_ms, DEFAULT_MISSING_PING_MS);

        // 2. Non-positive latency_ms (0.0 or -5.0) MUST also fall back to DEFAULT_MISSING_PING_MS.
        let zero_lat_snap = ProbeSnapshot {
            node_id: "n-eval".to_string(),
            ok: true,
            latency_ms: Some(0.0),
            ..Default::default()
        };
        let ctx_zero = build_eval_context_for_probe(&node, Some(&zero_lat_snap), None);
        assert_eq!(ctx_zero.ping_ms, DEFAULT_MISSING_PING_MS);

        // 3. Non-latency primary_probe_id (builtin_upload or builtin_unlock_windsurf) MUST NOT leak
        //    its transfer/page duration from per_probe_ping_ms into ctx.ping_ms.
        let mut mixed_snap = ProbeSnapshot {
            node_id: "n-eval".to_string(),
            ok: true,
            latency_ms: Some(44.5),
            up_mbps: Some(32.0),
            ..Default::default()
        };
        mixed_snap
            .per_probe_ping_ms
            .insert("builtin_latency".to_string(), 44.5);
        mixed_snap
            .per_probe_ping_ms
            .insert("builtin_upload".to_string(), 3200.0);
        mixed_snap
            .per_probe_up_mbps
            .insert("builtin_upload".to_string(), 32.0);
        mixed_snap
            .per_probe_ping_ms
            .insert("builtin_unlock_windsurf".to_string(), 1423.0);
        mixed_snap
            .per_probe_ping_ms
            .insert("custom_ping".to_string(), 29.0);

        let ctx_up = build_eval_context_for_probe(&node, Some(&mixed_snap), Some("builtin_upload"));
        assert_eq!(ctx_up.ping_ms, 44.5);
        assert_eq!(ctx_up.up_mbps, 32.0);

        let ctx_ws = build_eval_context_for_probe(
            &node,
            Some(&mixed_snap),
            Some("builtin_unlock_windsurf"),
        );
        assert_eq!(ctx_ws.ping_ms, 44.5);

        // 4. Legitimate Latency primary_probe_id (builtin_latency or custom_ping) IS honored.
        let ctx_custom =
            build_eval_context_for_probe(&node, Some(&mixed_snap), Some("custom_ping"));
        assert_eq!(ctx_custom.ping_ms, 29.0);

        // 5. Unknown custom non-latency ID (e.g. `netflix_check` without "unlock" substring) MUST
        //    NOT be treated as Latency; it keeps top-level `snap.latency_ms` instead of page duration.
        mixed_snap
            .per_probe_ok
            .insert("netflix_check".to_string(), true);
        mixed_snap
            .per_probe_ping_ms
            .insert("netflix_check".to_string(), 1850.0);
        let ctx_netflix =
            build_eval_context_for_probe(&node, Some(&mixed_snap), Some("netflix_check"));
        assert!(ctx_netflix.ok);
        assert_eq!(ctx_netflix.ping_ms, 44.5);

        // 6. Explicit primary_probe_id that FAILED (`per_probe_ok == Some(false)`) MUST yield
        //    `DEFAULT_MISSING_PING_MS` (9999.0), NEVER falling back to `snap.latency_ms`!
        mixed_snap
            .per_probe_ok
            .insert("custom_latency_hk".to_string(), false);
        let ctx_primary_failed =
            build_eval_context_for_probe(&node, Some(&mixed_snap), Some("custom_latency_hk"));
        assert!(!ctx_primary_failed.ok);
        assert_eq!(ctx_primary_failed.ping_ms, DEFAULT_MISSING_PING_MS);
    }

    #[test]
    fn ip_clean_hard_gate_allows_untested_none_rejects_false_and_combines_with_keepalive() {
        let nodes = vec![
            test_node("tw-clean", "TW-Residential", "TW"),
            test_node("tw-untested", "TW-Untested", "TW"),
            test_node("tw-dc", "TW-Datacenter", "TW"),
            test_node("tw-dirty-google", "TW-GoogleDirty", "TW"),
            test_node("tw-ka-fail", "TW-KeepaliveFail", "TW"),
        ];

        let mut snaps = HashMap::new();
        snaps.insert(
            "tw-clean".to_string(),
            ProbeSnapshot {
                node_id: "tw-clean".to_string(),
                tested_at: "2026-11-28T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(45.0),
                up_mbps: Some(20.0),
                down_mbps: Some(100.0),
                google_clean: Some(true),
                keepalive_60s_ok: Some(true),
                ip_clean: Some(true),
                ip_risk_level: Some("clean".to_string()),
                ..Default::default()
            },
        );
        // Both keepalive_60s_ok and ip_clean are None -> compound gate MUST allow both independently!
        snaps.insert(
            "tw-untested".to_string(),
            ProbeSnapshot {
                node_id: "tw-untested".to_string(),
                tested_at: "2026-11-28T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(20.0),
                down_mbps: Some(100.0),
                google_clean: Some(true),
                keepalive_60s_ok: None,
                ip_clean: None,
                ..Default::default()
            },
        );
        // Explicitly measured `ip_clean == Some(false)` -> MUST be rejected.
        snaps.insert(
            "tw-dc".to_string(),
            ProbeSnapshot {
                node_id: "tw-dc".to_string(),
                tested_at: "2026-11-28T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(20.0),
                up_mbps: Some(60.0),
                down_mbps: Some(300.0),
                google_clean: Some(true),
                keepalive_60s_ok: Some(true),
                ip_clean: Some(false),
                ip_risk_level: Some("datacenter".to_string()),
                ..Default::default()
            },
        );
        // Untested keepalive/ip_clean, but google_clean == false -> compound gate MUST reject!
        snaps.insert(
            "tw-dirty-google".to_string(),
            ProbeSnapshot {
                node_id: "tw-dirty-google".to_string(),
                tested_at: "2026-11-28T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(25.0),
                google_clean: Some(false),
                keepalive_60s_ok: None,
                ip_clean: None,
                ..Default::default()
            },
        );
        // Untested ip_clean, but explicit keepalive_60s_ok == Some(false) -> MUST reject!
        snaps.insert(
            "tw-ka-fail".to_string(),
            ProbeSnapshot {
                node_id: "tw-ka-fail".to_string(),
                tested_at: "2026-11-28T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(25.0),
                google_clean: Some(true),
                keepalive_60s_ok: Some(false),
                ip_clean: None,
                ..Default::default()
            },
        );

        let group = MultiGroup {
            id: "grp-ip-clean".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "tw-clean".to_string(),
                "tw-untested".to_string(),
                "tw-dc".to_string(),
                "tw-dirty-google".to_string(),
                "tw-ka-fail".to_string(),
            ],
            hard_gates: vec!["google_clean == 1 && keepalive_ok == 1 && ip_clean == 1".to_string()],
            formula_expr: "up_mbps * 10 - ping_ms + ip_clean * 120".to_string(),
            ..Default::default()
        };

        let rep = evaluate_group_candidates(&group, &nodes, &snaps).unwrap();
        let passed_ids: Vec<&str> = rep.gate_passed.iter().map(|c| c.node_id.as_str()).collect();
        // `tw-clean` gets +120 ip_clean bonus and ranks #1 ahead of `tw-untested`.
        assert_eq!(passed_ids, vec!["tw-clean", "tw-untested"]);

        let rejected_ids: HashSet<&str> = rep
            .gate_rejected
            .iter()
            .map(|c| c.node_id.as_str())
            .collect();
        assert!(rejected_ids.contains("tw-dc"));
        assert!(rejected_ids.contains("tw-dirty-google"));
        assert!(rejected_ids.contains("tw-ka-fail"));
    }

    #[test]
    fn gate_rejected_orders_fewer_failed_gates_ahead_of_higher_raw_score() {
        let nodes = vec![
            test_node("tw-akari-fast", "TW-Akari-Fast", "TW"),
            test_node("tw-dc-slower", "TW-DC-Slower", "TW"),
        ];

        let mut akari_sites = HashMap::new();
        akari_sites.insert("windsurf".to_string(), false);
        let mut dc_sites = HashMap::new();
        dc_sites.insert("windsurf".to_string(), true);

        let mut snaps = HashMap::new();
        // Akari has much higher throughput / lower ping (higher raw score) BUT fails BOTH gates.
        snaps.insert(
            "tw-akari-fast".to_string(),
            ProbeSnapshot {
                node_id: "tw-akari-fast".to_string(),
                tested_at: "2026-11-28T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(18.0),
                up_mbps: Some(80.0),
                down_mbps: Some(300.0),
                ip_clean: Some(false),
                ip_risk_level: Some("proxy_risk".to_string()),
                unlocked_sites: akari_sites,
                ..Default::default()
            },
        );
        // Datacenter node has lower raw score BUT passes windsurf and only fails `ip_clean == 1`.
        snaps.insert(
            "tw-dc-slower".to_string(),
            ProbeSnapshot {
                node_id: "tw-dc-slower".to_string(),
                tested_at: "2026-11-28T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(65.0),
                up_mbps: Some(12.0),
                down_mbps: Some(80.0),
                ip_clean: Some(false),
                ip_risk_level: Some("datacenter".to_string()),
                unlocked_sites: dc_sites,
                ..Default::default()
            },
        );

        let group = MultiGroup {
            id: "grp-wsf-strict".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["tw-akari-fast".to_string(), "tw-dc-slower".to_string()],
            hard_gates: vec![
                r#"site_unlocked("windsurf") == 1"#.to_string(),
                "ip_clean == 1".to_string(),
            ],
            formula_expr: "up_mbps * 10 - ping_ms".to_string(),
            ..Default::default()
        };

        let rep = evaluate_group_candidates(&group, &nodes, &snaps).unwrap();
        assert!(rep.all_failed_hard_gates);
        assert_eq!(rep.gate_rejected.len(), 2);
        assert_eq!(rep.gate_rejected[0].node_id, "tw-dc-slower");
        assert_eq!(rep.gate_rejected[0].failed_hard_gates.len(), 1);
        assert_eq!(rep.gate_rejected[1].node_id, "tw-akari-fast");
        assert_eq!(rep.gate_rejected[1].failed_hard_gates.len(), 2);

        // `has_probe_data` must recognize IP purity metadata even when latency/speed are absent.
        let ip_only = ProbeSnapshot {
            node_id: "n-ip-only".to_string(),
            ip_risk_level: Some("clean".to_string()),
            ..Default::default()
        };
        assert!(has_probe_data(Some(&ip_only)));
    }

    #[test]
    fn failed_latest_bandwidth_probe_does_not_score_with_backfilled_historical_rate() {
        let nodes = vec![
            test_node("tw-stale-fail", "TW-Stale-Upload-Failed", "TW"),
            test_node("tw-live-ok", "TW-Live-Measured", "TW"),
        ];

        // `tw-stale-fail` failed its latest `builtin_upload` & `builtin_download` probes (`ok=false`),
        // while storage backfilled its historical `12.13 Mbps` / `80.0 Mbps` for UI display.
        let mut stale_snap = ProbeSnapshot {
            node_id: "tw-stale-fail".to_string(),
            tested_at: "2026-12-06T14:50:59Z".to_string(),
            ok: true,
            latency_ms: Some(66.0),
            up_mbps: Some(12.13),
            down_mbps: Some(80.0),
            google_clean: Some(true),
            ..Default::default()
        };
        stale_snap
            .per_probe_ok
            .insert("builtin_upload".to_string(), false);
        stale_snap
            .per_probe_up_mbps
            .insert("builtin_upload".to_string(), 12.13);
        stale_snap
            .per_probe_ok
            .insert("builtin_download".to_string(), false);
        stale_snap
            .per_probe_down_mbps
            .insert("builtin_download".to_string(), 80.0);

        let mut live_snap = ProbeSnapshot {
            node_id: "tw-live-ok".to_string(),
            tested_at: "2026-12-06T14:51:10Z".to_string(),
            ok: true,
            latency_ms: Some(150.0),
            up_mbps: Some(9.07),
            down_mbps: Some(9.07),
            google_clean: Some(true),
            ..Default::default()
        };
        live_snap
            .per_probe_ok
            .insert("builtin_upload".to_string(), true);
        live_snap
            .per_probe_up_mbps
            .insert("builtin_upload".to_string(), 9.07);
        live_snap
            .per_probe_ok
            .insert("builtin_download".to_string(), true);
        live_snap
            .per_probe_down_mbps
            .insert("builtin_download".to_string(), 9.07);

        let ctx_stale = build_eval_context(&nodes[0], Some(&stale_snap));
        assert_eq!(ctx_stale.up_mbps, 0.0, "failed upload must not score with backfilled 12.13 Mbps");
        assert_eq!(ctx_stale.down_mbps, 0.0, "failed download must not score with backfilled 80 Mbps");
        assert!(!ctx_stale.per_probe_up_mbps.contains_key("builtin_upload"));
        assert!(!ctx_stale.per_probe_down_mbps.contains_key("builtin_download"));

        let mut snaps = HashMap::new();
        snaps.insert("tw-stale-fail".to_string(), stale_snap);
        snaps.insert("tw-live-ok".to_string(), live_snap);

        let group = MultiGroup {
            id: "grp-tw-score".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["tw-stale-fail".to_string(), "tw-live-ok".to_string()],
            hard_gates: vec!["google_clean == 1".to_string()],
            formula_expr: "up_mbps * 35 + down_mbps * 0.25 - ping_ms * 0.08".to_string(),
            ..Default::default()
        };
        let rep = evaluate_group_candidates(&group, &nodes, &snaps).unwrap();
        assert_eq!(
            rep.gate_passed[0].node_id, "tw-live-ok",
            "live measured 9.07 Mbps node must outrank node whose latest upload failed"
        );

        // Custom upload probe failed (no builtin_upload recorded) -> must also NOT leak backfilled snap.up_mbps!
        let mut custom_fail = ProbeSnapshot {
            node_id: "tw-stale-fail".to_string(),
            ok: true,
            up_mbps: Some(45.0),
            ..Default::default()
        };
        custom_fail.per_probe_ok.insert("custom_up".to_string(), false);
        custom_fail
            .per_probe_up_mbps
            .insert("custom_up".to_string(), 45.0);
        assert_eq!(
            build_eval_context_for_probe(&nodes[0], Some(&custom_fail), None).up_mbps,
            0.0,
            "failed custom upload probe must not leak backfilled snap.up_mbps"
        );

        // Failed primary upload probe must NOT fall back to a different unrelated probe's rate.
        let mut mixed_primary_fail = ProbeSnapshot {
            node_id: "tw-stale-fail".to_string(),
            ok: true,
            up_mbps: Some(30.0),
            ..Default::default()
        };
        mixed_primary_fail
            .per_probe_ok
            .insert("builtin_upload".to_string(), false);
        mixed_primary_fail
            .per_probe_up_mbps
            .insert("builtin_upload".to_string(), 25.0);
        mixed_primary_fail
            .per_probe_ok
            .insert("other_up".to_string(), true);
        mixed_primary_fail
            .per_probe_up_mbps
            .insert("other_up".to_string(), 30.0);
        assert_eq!(
            build_eval_context_for_probe(&nodes[0], Some(&mixed_primary_fail), Some("builtin_upload"))
                .up_mbps,
            0.0,
            "failed primary upload probe must yield 0.0 instead of falling back to unrelated probe"
        );
    }

    #[test]
    fn l1_stall_cooldown_demotes_high_score_blackhole_below_normal_backup_and_drops_penalty_on_expiry()
    {
        use crate::strategy::health_pool::{L1_STALL_COOLDOWN_SECS, L1_STALL_PENALTY_BASE};
        use std::time::Duration;

        // `n-blackhole` has 20 Mbps upload (raw ~722); even minus 180 it scores ~542, which
        // would still beat `n-normal` (12 Mbps, raw ~436) unless `runtime_ranking_tier` demotes
        // active `l1_stall_cooldown` below healthy tier-0 backups.
        let nodes = vec![
            test_node("n-blackhole", "TW-Blackhole-20M", "TW"),
            test_node("n-normal", "TW-Normal-12M", "TW"),
        ];
        let mut snaps = HashMap::new();
        snaps.insert(
            "n-blackhole".to_string(),
            ProbeSnapshot {
                node_id: "n-blackhole".to_string(),
                tested_at: "2026-12-09T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(20.0),
                down_mbps: Some(100.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-normal".to_string(),
            ProbeSnapshot {
                node_id: "n-normal".to_string(),
                tested_at: "2026-12-09T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(50.0),
                up_mbps: Some(12.0),
                down_mbps: Some(80.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );

        let group = MultiGroup {
            id: "grp-l1-tier".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-blackhole".to_string(), "n-normal".to_string()],
            active_node_id: Some("n-blackhole".to_string()),
            formula_expr: "up_mbps * 35 + down_mbps * 0.25 - ping_ms * 0.08".to_string(),
            ..Default::default()
        };

        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();
        pool.record_l1_stall_cooldown("n-blackhole", t0);

        // Baseline without runtime health for exact score comparison.
        let rep_no_rt = evaluate_group_candidates(&group, &nodes, &snaps).unwrap();
        let raw_blackhole_score = rep_no_rt
            .healthy_candidates
            .iter()
            .find(|c| c.node_id == "n-blackhole")
            .unwrap()
            .score;

        // 1. Inside 15-minute L1 stall cooldown: `n-blackhole` gets -180 penalty AND is demoted
        //    to cooldown tier below `n-normal` despite higher raw score (~542 > ~436).
        let t_active = t0 + Duration::from_secs(120);
        let rep_active =
            evaluate_group_candidates_with_runtime(&group, &nodes, &snaps, Some(&pool), t_active)
                .unwrap();
        assert_eq!(
            rep_active.healthy_candidates[0].node_id, "n-normal",
            "active l1_stall_cooldown must rank below normal tier-0 backup even with higher raw score"
        );
        assert_eq!(rep_active.healthy_candidates[1].node_id, "n-blackhole");
        assert!(
            (rep_active.healthy_candidates[1].score - (raw_blackhole_score - L1_STALL_PENALTY_BASE))
                .abs()
                < 1e-6,
            "active l1_stall_cooldown must deduct L1_STALL_PENALTY_BASE"
        );

        // 2. Once 900s expires (even before any recovery probe runs), `apply_runtime_penalty`
        //    MUST read `effective_penalty_score(now)` (0.0) instead of raw `penalty_score` (180.0),
        //    and `n-blackhole` returns to tier 0 at full score (both candidate & active_assessment).
        let t_expired = t0 + Duration::from_secs(L1_STALL_COOLDOWN_SECS + 5);
        assert!(
            pool.get("n-blackhole").unwrap().penalty_score >= L1_STALL_PENALTY_BASE,
            "raw penalty_score is still 180 before recovery probes run"
        );
        let rep_expired =
            evaluate_group_candidates_with_runtime(&group, &nodes, &snaps, Some(&pool), t_expired)
                .unwrap();
        assert_eq!(rep_expired.healthy_candidates[0].node_id, "n-blackhole");
        assert!(
            (rep_expired.healthy_candidates[0].score - raw_blackhole_score).abs() < 1e-6,
            "expired pure l1_stall_cooldown must not keep deducting 180.0 in candidate score"
        );
        let active_score = rep_expired
            .active_assessment
            .as_ref()
            .and_then(|a| a.score)
            .expect("active assessment score");
        assert!(
            (active_score - raw_blackhole_score).abs() < 1e-6,
            "expired pure l1_stall_cooldown must not keep deducting 180.0 in active_assessment"
        );
    }

    #[test]
    fn empty_expr_trigger_rule_independently_controls_bypass_cooldown_and_consecutive_failures() {
        let nodes = vec![
            test_node("n-active", "JP-Active", "JP"),
            test_node("n-backup", "SG-Backup", "SG"),
        ];
        let mut snaps = HashMap::new();
        // Active node is disconnected (`ok == false`).
        snaps.insert(
            "n-active".to_string(),
            ProbeSnapshot {
                node_id: "n-active".to_string(),
                tested_at: "2026-12-25T00:00:00Z".to_string(),
                ok: false,
                latency_ms: None,
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-backup".to_string(),
            ProbeSnapshot {
                node_id: "n-backup".to_string(),
                tested_at: "2026-12-25T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(20.0),
                down_mbps: Some(100.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );

        let group = MultiGroup {
            id: "grp-empty-trigger".to_string(),
            name: "Empty-Trigger-Policy".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-active".to_string(), "n-backup".to_string()],
            active_node_id: Some("n-active".to_string()),
            trigger_rules: vec![TriggerRule {
                expr: String::new(),
                consecutive_failures: 4,
                bypass_cooldown_on_disconnect: false,
            }],
            ..Default::default()
        };

        // 1. Evaluator must not error on empty `expr`, must not mark any rule triggered,
        //    must retain `consecutive_failures == 4`, and must disable `bypass_cooldown`.
        let rep = evaluate_group_candidates(&group, &nodes, &snaps)
            .expect("empty-expr trigger rule must evaluate without syntax error");
        let active = rep.active_assessment.as_ref().expect("active assessment");
        assert!(active.is_disconnected);
        assert!(!active.any_rule_triggered);
        assert!(active.triggered_rules.is_empty());
        assert_eq!(active.required_consecutive_failures, 4);
        assert!(!active.bypass_cooldown);

        // 2. Whitespace-only `expr` behaves identically.
        let mut ws_group = group.clone();
        ws_group.trigger_rules[0].expr = "   \t  ".to_string();
        let ws_rep = evaluate_group_candidates(&ws_group, &nodes, &snaps)
            .expect("whitespace-only trigger rule must evaluate without syntax error");
        let ws_active = ws_rep.active_assessment.as_ref().expect("active assessment");
        assert!(!ws_active.any_rule_triggered);
        assert_eq!(ws_active.required_consecutive_failures, 4);
        assert!(!ws_active.bypass_cooldown);

        // 3. Storage roundtrip must preserve empty `expr` TriggerRule entries verbatim.
        let db = crate::storage::Storage::open_in_memory().expect("open in-memory storage");
        db.upsert_multi_group(&group).expect("persist empty-expr trigger group");
        let loaded = db
            .get_multi_group(&group.id)
            .expect("load persisted group")
            .expect("group must exist");
        assert_eq!(loaded.trigger_rules.len(), 1);
        assert_eq!(loaded.trigger_rules[0].expr, "");
        assert_eq!(loaded.trigger_rules[0].consecutive_failures, 4);
        assert!(!loaded.trigger_rules[0].bypass_cooldown_on_disconnect);
    }

    #[test]
    fn manual_mode_evaluates_member_scores_without_dynamic_full_pool_fallback() {
        let nodes = vec![
            test_node("n-m1", "JP-Manual-1", "JP"),
            test_node("n-m2", "SG-Manual-2", "SG"),
            test_node("n-outside", "US-Outside", "US"),
        ];
        let mut snaps = HashMap::new();
        snaps.insert(
            "n-m1".to_string(),
            ProbeSnapshot {
                node_id: "n-m1".to_string(),
                tested_at: "2026-12-25T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(55.0),
                up_mbps: Some(10.0),
                down_mbps: Some(80.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-m2".to_string(),
            ProbeSnapshot {
                node_id: "n-m2".to_string(),
                tested_at: "2026-12-25T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(25.0),
                up_mbps: Some(30.0),
                down_mbps: Some(150.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-outside".to_string(),
            ProbeSnapshot {
                node_id: "n-outside".to_string(),
                tested_at: "2026-12-25T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(10.0),
                up_mbps: Some(100.0),
                down_mbps: Some(500.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );

        let group = MultiGroup {
            id: "grp-manual-eval".to_string(),
            name: "Manual-Eval".to_string(),
            mode: MultiGroupMode::Manual,
            member_node_ids: vec!["n-m1".to_string(), "n-m2".to_string()],
            // Even if a stale `dynamic_filter` remains on the struct, `Manual` strictly evaluates
            // `member_node_ids` without pulling outside nodes or filtering members out.
            dynamic_filter: Some(DynamicFilterSpec {
                region_codes: vec!["US".to_string()],
                ..Default::default()
            }),
            active_node_id: Some("n-m1".to_string()),
            formula_expr: "up_mbps * 10 - ping_ms * 0.1".to_string(),
            ..Default::default()
        };

        let rep = evaluate_group_candidates(&group, &nodes, &snaps).expect("manual eval ok");
        assert_eq!(rep.mode, MultiGroupMode::Manual);
        assert_eq!(rep.pool_size, 2);
        let ranked_ids: Vec<&str> = rep.gate_passed.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(ranked_ids, vec!["n-m2", "n-m1"]);
        assert!(!ranked_ids.contains(&"n-outside"));

        // Empty `member_node_ids` on `Manual` never triggers ConditionalPool full-library fallback.
        let empty_manual = MultiGroup {
            member_node_ids: Vec::new(),
            ..group
        };
        let empty_rep = evaluate_group_candidates(&empty_manual, &nodes, &snaps).unwrap();
        assert_eq!(empty_rep.pool_size, 0);
        assert!(empty_rep.gate_passed.is_empty());
    }

    #[test]
    fn chained_candidate_ranks_behind_healthy_direct_peer_even_with_higher_score() {
        let direct = test_node("n-direct", "TW-Direct", "TW");
        let mut chained = test_node("n-chained", "TW-Chained", "TW");
        chained.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "n-front".to_string(),
        });
        let nodes = vec![direct, chained];
        let mut snaps = HashMap::new();
        snaps.insert(
            "n-direct".to_string(),
            ProbeSnapshot {
                node_id: "n-direct".to_string(),
                tested_at: "2026-12-25T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(120.0),
                up_mbps: Some(20.0),
                down_mbps: Some(80.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-chained".to_string(),
            ProbeSnapshot {
                node_id: "n-chained".to_string(),
                tested_at: "2026-12-25T00:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(80.0),
                down_mbps: Some(300.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        let group = MultiGroup {
            id: "grp-chain-rank".to_string(),
            name: "Chain-Rank".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-direct".to_string(), "n-chained".to_string()],
            formula_expr: "up_mbps * 10 - ping_ms * 0.1".to_string(),
            ..Default::default()
        };

        let rep = evaluate_group_candidates(&group, &nodes, &snaps).unwrap();
        assert_eq!(rep.healthy_candidates[0].node_id, "n-direct");
        assert!(!rep.healthy_candidates[0].is_chained);
        assert_eq!(rep.healthy_candidates[1].node_id, "n-chained");
        assert!(rep.healthy_candidates[1].is_chained);
        assert!(rep.healthy_candidates[1].score > rep.healthy_candidates[0].score);
    }

    #[test]
    fn low_quota_high_multiplier_soft_demotion_is_continuous_and_safe() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let now_utc = Utc::now();
        let make_sub = |id: &str, total_gib: u64, used_bytes: u64, expire_offset_secs: Option<i64>| {
            SubscriptionRecord {
                id: id.to_string(),
                name: id.to_string(),
                url_or_cmd: "https://example.invalid/sub".to_string(),
                enabled: true,
                traffic_total_bytes: total_gib.saturating_mul(GIB),
                traffic_used_bytes: used_bytes,
                expires_at: expire_offset_secs.map(|s| (now_utc + chrono::Duration::seconds(s)).to_rfc3339()),
                ..Default::default()
            }
        };

        // 1. Continuity around the 10% ratio boundary on a 200 GiB plan (zero cliff):
        let sub_10pct = make_sub("s-10", 200, 180 * GIB, Some(86400));
        let sub_just_below = make_sub("s-999", 200, 180 * GIB + (GIB / 100), Some(86400));
        assert_eq!(subscription_quota_scarcity(&sub_10pct, now_utc), 0.0);
        let s_below = subscription_quota_scarcity(&sub_just_below, now_utc);
        assert!(s_below > 0.0 && s_below < 0.01, "expected smooth ramp near 10%, got {s_below}");

        // 2. Continuity around the 15 GiB absolute boundary on a 100 GiB plan (ratio 15% < 35%):
        let sub_15g = make_sub("s-15g", 100, 85 * GIB, Some(86400));
        let sub_1499g = make_sub("s-1499g", 100, 85 * GIB + (GIB / 100), Some(86400));
        assert_eq!(subscription_quota_scarcity(&sub_15g, now_utc), 0.0);
        let s_abs = subscription_quota_scarcity(&sub_1499g, now_utc);
        assert!(s_abs > 0.0 && s_abs < 0.01, "expected smooth ramp near 15 GiB, got {s_abs}");

        // 3. Small plan (10 GiB) near full health (9 GiB left, 90% >= 35%) MUST NOT be penalized,
        //    and a 30 GiB plan ramps smoothly from 0.0 right across its 35% (10.5 GiB) boundary.
        let sub_small_full = make_sub("s-small", 10, GIB, Some(86400));
        assert_eq!(subscription_quota_scarcity(&sub_small_full, now_utc), 0.0);
        let sub_30g_edge = make_sub("s-30g-edge", 30, 19 * GIB + GIB / 2, Some(86400));
        let sub_30g_just_below =
            make_sub("s-30g-below", 30, 19 * GIB + GIB / 2 + (GIB / 100), Some(86400));
        assert_eq!(subscription_quota_scarcity(&sub_30g_edge, now_utc), 0.0);
        let s_30g = subscription_quota_scarcity(&sub_30g_just_below, now_utc);
        assert!(s_30g > 0.0 && s_30g < 0.01, "expected smooth ramp on 30 GiB plan, got {s_30g}");

        // 4. Zero quota (`traffic_total_bytes == 0`) NEVER penalized; exhausted/expired => 1.0.
        let sub_zero = make_sub("s-zero", 0, 0, None);
        let sub_exhausted = make_sub("s-ex", 100, 100 * GIB, Some(86400));
        let sub_expired = make_sub("s-exp", 100, 10 * GIB, Some(-60));
        assert_eq!(subscription_quota_scarcity(&sub_zero, now_utc), 0.0);
        assert_eq!(subscription_quota_scarcity(&sub_exhausted, now_utc), 1.0);
        assert_eq!(subscription_quota_scarcity(&sub_expired, now_utc), 1.0);

        // 5. Negative-score pure latency group & active_assessment + clone source/front tracing:
        let sub_scarce = make_sub("sub-scarce", 100, 95 * GIB, Some(86400)); // 5% left => scarcity = 10/15
        let sub_plenty = make_sub("sub-plenty", 100, 10 * GIB, Some(86400));
        let sub_front_scarce = make_sub("sub-front-scarce", 100, 98 * GIB, Some(86400)); // 2% left => scarcity = 13/15
        let subs = vec![sub_scarce, sub_plenty, sub_front_scarce];

        let mut n_high_mult_scarce = test_node("n-scarce-2x", "Scarce-2x", "TW");
        n_high_mult_scarce.sub_id = "sub-scarce".to_string();
        n_high_mult_scarce.server = "entry-a.example.test".to_string();
        n_high_mult_scarce.multiplier = 2.0;

        let mut n_unit_mult_scarce = test_node("n-scarce-1x", "Scarce-1x", "TW");
        n_unit_mult_scarce.sub_id = "sub-scarce".to_string();
        n_unit_mult_scarce.server = "entry-b.example.test".to_string();
        n_unit_mult_scarce.multiplier = 1.0;

        let mut n_front_2x = test_node("n-front-2x", "Front-2x", "HK");
        n_front_2x.sub_id = "sub-front-scarce".to_string();
        n_front_2x.server = "front-2x.example.test".to_string();
        n_front_2x.multiplier = 2.0;

        // Clone node in `LOCAL_CHAIN_CLONES_SUB_ID` matching `n-scarce-2x` endpoint + scarce front:
        let mut n_clone = test_node("n-clone", "Clone-2x", "TW");
        n_clone.sub_id = LOCAL_CHAIN_CLONES_SUB_ID.to_string();
        n_clone.server = " ENTRY-A.EXAMPLE.TEST. ".to_string();
        n_clone.multiplier = 1.0; // own multiplier = 1.0, but front node is 2x on sub-front-scarce!
        n_clone.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "n-front-2x".to_string(),
        });

        let mut n_plenty = test_node("n-plenty-2x", "Plenty-2x", "TW");
        n_plenty.sub_id = "sub-plenty".to_string();
        n_plenty.server = "entry-c.example.test".to_string();
        n_plenty.multiplier = 2.0;

        let all_nodes = vec![
            n_high_mult_scarce.clone(),
            n_unit_mult_scarce.clone(),
            n_front_2x.clone(),
            n_clone.clone(),
            n_plenty.clone(),
        ];
        let mut snaps = HashMap::new();
        for (id, lat) in [
            ("n-scarce-2x", 60.0),
            ("n-scarce-1x", 80.0),
            ("n-clone", 50.0),
            ("n-plenty-2x", 75.0),
        ] {
            snaps.insert(
                id.to_string(),
                ProbeSnapshot {
                    node_id: id.to_string(),
                    tested_at: "2026-12-25T00:00:00Z".to_string(),
                    ok: true,
                    latency_ms: Some(lat),
                    up_mbps: Some(30.0),
                    down_mbps: Some(120.0),
                    google_clean: Some(true),
                    ..Default::default()
                },
            );
        }

        let neg_group = MultiGroup {
            id: "grp-neg-latency".to_string(),
            name: "Latency-Neg".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-scarce-2x".to_string(),
                "n-scarce-1x".to_string(),
                "n-clone".to_string(),
                "n-plenty-2x".to_string(),
            ],
            active_node_id: Some("n-scarce-2x".to_string()),
            formula_expr: "-ping_ms".to_string(),
            ..Default::default()
        };

        let rep = evaluate_group_candidates_with_runtime_and_subs(
            &neg_group,
            &[
                n_high_mult_scarce.clone(),
                n_unit_mult_scarce.clone(),
                n_clone.clone(),
                n_plenty.clone(),
            ],
            &snaps,
            None,
            Instant::now(),
            Some(&subs),
            Some(&all_nodes),
            now_utc,
        )
        .unwrap();

        let score_of = |id: &str| {
            rep.healthy_candidates
                .iter()
                .find(|c| c.node_id == id)
                .unwrap()
                .score
        };
        // `n-plenty-2x` (-75) and `n-scarce-1x` (-80) are unpenalized; `n-scarce-2x` (-60 - 60*(10/15)*1 = -100)
        // is strictly penalized even in a negative-score group, without breaking gates/thresholds.
        assert!((score_of("n-plenty-2x") - (-75.0)).abs() < 1e-6);
        assert!((score_of("n-scarce-1x") - (-80.0)).abs() < 1e-6);
        assert!(score_of("n-scarce-2x") < -99.0);
        // Active assessment applies the exact same penalty to `n-scarce-2x`:
        let active_score = rep.active_assessment.as_ref().and_then(|a| a.score).unwrap();
        assert!((active_score - score_of("n-scarce-2x")).abs() < 1e-6);
        // Clone node picks up its scarce 2x chain front penalty (`-50 - 60*(13/15)*1 = -102`):
        assert!(score_of("n-clone") < -100.0);
        assert_eq!(rep.healthy_candidates[0].node_id, "n-plenty-2x");
        // Verify clone source endpoint back-trace when clone itself has multiplier > 1.0:
        let mut n_clone_own_2x = n_clone;
        n_clone_own_2x.multiplier = 2.0;
        n_clone_own_2x.chain_dialer = None;
        let lookup = SubscriptionScarcityLookup::new(&subs, &all_nodes, now_utc);
        assert!(lookup.node_penalty(&n_clone_own_2x, 500.0, 2.0) > 100.0);
    }

    #[test]
    fn fallback_seats_and_multi_front_pooled_chain_rank_deterministically() {
        let now_utc = DateTime::parse_from_rfc3339("2027-01-02T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let front1 = test_node("hk-1", "HK-1", "HK");
        let front2 = test_node("hk-2", "HK-2", "HK");

        let mut tw_direct = test_node("tw-direct", "TW-Direct", "TW");
        tw_direct.multiplier = 1.0;

        let mut tw_pooled_chain = test_node("tw-pooled", "TW-Pooled-Home", "TW");
        tw_pooled_chain.chain_dialer = Some(crate::models::ChainDialerTarget::Group {
            group_id: "g-hk-pool".into(),
        });

        let mut tw_single_chain = test_node("tw-single-chain", "TW-Single-Chain", "TW");
        tw_single_chain.chain_dialer = Some(crate::models::ChainDialerTarget::Node {
            node_id: "hk-1".into(),
        });

        let jp_fallback = test_node("jp-fb", "JP-Fallback", "JP");

        let hk_pool = MultiGroup {
            id: "g-hk-pool".into(),
            name: "HK-Pool".into(),
            member_node_ids: vec!["hk-1".into(), "hk-2".into()],
            ..Default::default()
        };
        let tw_group = MultiGroup {
            id: "g-tw".into(),
            name: "TW-Group".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "tw-direct".into(),
                "tw-pooled".into(),
                "tw-single-chain".into(),
                "jp-fb".into(),
            ],
            fallback_member_node_ids: vec!["jp-fb".into()],
            formula_expr: "up_mbps * 10".into(),
            ..Default::default()
        };

        let all_nodes = vec![
            front1,
            front2,
            tw_direct.clone(),
            tw_pooled_chain.clone(),
            tw_single_chain.clone(),
            jp_fallback.clone(),
        ];
        let all_groups = vec![hk_pool, tw_group.clone()];

        let mk_snap = |id: &str, ok: bool, up: f64| ProbeSnapshot {
            node_id: id.into(),
            tested_at: "2027-01-02T00:00:00Z".into(),
            ok,
            latency_ms: Some(60.0),
            up_mbps: Some(up),
            down_mbps: Some(up),
            google_clean: Some(true),
            ..Default::default()
        };

        let mut snaps = HashMap::new();
        snaps.insert("tw-direct".into(), mk_snap("tw-direct", true, 12.0));
        snaps.insert("tw-pooled".into(), mk_snap("tw-pooled", true, 18.0));
        snaps.insert("tw-single-chain".into(), mk_snap("tw-single-chain", true, 25.0));
        snaps.insert("jp-fb".into(), mk_snap("jp-fb", true, 50.0));

        // 1. Normal operation:
        //    - `tw-pooled` (18 Mbps, multi-front pooled chain) beats `tw-direct` (12 Mbps) on score;
        //    - `tw-single-chain` (25 Mbps, single-node chain) stays demoted behind both;
        //    - `jp-fb` (50 Mbps, fallback seat) stays strictly behind ALL healthy primaries!
        let rep = evaluate_group_candidates_with_runtime_and_subs_and_groups(
            &tw_group,
            &[
                tw_direct.clone(),
                tw_pooled_chain.clone(),
                tw_single_chain.clone(),
                jp_fallback.clone(),
            ],
            &snaps,
            None,
            Instant::now(),
            None,
            Some(&all_nodes),
            Some(&all_groups),
            now_utc,
        )
        .unwrap();
        let ids: Vec<&str> = rep.healthy_candidates.iter().map(|c| c.node_id.as_str()).collect();
        assert_eq!(ids, vec!["tw-pooled", "tw-direct", "tw-single-chain", "jp-fb"]);
        assert!(rep.healthy_candidates[0].is_pooled_chain);
        assert!(!rep.healthy_candidates[0].is_fallback_member);
        assert!(rep.healthy_candidates[3].is_fallback_member);

        // 2. When ALL primaries fail (`ok = false`), healthy fallback `jp-fb` immediately jumps to #1.
        snaps.insert("tw-direct".into(), mk_snap("tw-direct", false, 0.0));
        snaps.insert("tw-pooled".into(), mk_snap("tw-pooled", false, 0.0));
        snaps.insert("tw-single-chain".into(), mk_snap("tw-single-chain", false, 0.0));
        let rep_outage = evaluate_group_candidates_with_runtime_and_subs_and_groups(
            &tw_group,
            &[tw_direct, tw_pooled_chain, tw_single_chain, jp_fallback],
            &snaps,
            None,
            Instant::now(),
            None,
            Some(&all_nodes),
            Some(&all_groups),
            now_utc,
        )
        .unwrap();
        assert_eq!(rep_outage.gate_passed[0].node_id, "jp-fb");

        // 3. Hard-risk primary (`google_clean = Some(false)`, tier 2) MUST yield to clean fallback
        //    `jp-fb`, whereas soft-intermittent primary (`recent_google_dirty_count = 1`, tier 1,
        //    currently clean) MUST stay ahead of `jp-fb` regardless of input order.
        let mut p_tier1_snap = mk_snap("tw-direct", true, 12.0);
        p_tier1_snap.recent_google_dirty_count = 1;
        let mut p_tier2_snap = mk_snap("tw-direct", true, 12.0);
        p_tier2_snap.google_clean = Some(false);
        let fb_clean_snap = mk_snap("jp-fb", true, 50.0);

        let pair_group = MultiGroup {
            id: "g-pair".into(),
            name: "Pair".into(),
            member_node_ids: vec!["tw-direct".into(), "jp-fb".into()],
            fallback_member_node_ids: vec!["jp-fb".into()],
            ..Default::default()
        };
        let p_node = test_node("tw-direct", "TW-Direct", "TW");
        let f_node = test_node("jp-fb", "JP-Fallback", "JP");

        for pair_nodes in [
            vec![p_node.clone(), f_node.clone()],
            vec![f_node.clone(), p_node.clone()],
        ] {
            let mut s_t1 = HashMap::new();
            s_t1.insert("tw-direct".into(), p_tier1_snap.clone());
            s_t1.insert("jp-fb".into(), fb_clean_snap.clone());
            let r_t1 = evaluate_group_candidates_with_runtime_and_subs_and_groups(
                &pair_group,
                &pair_nodes,
                &s_t1,
                None,
                Instant::now(),
                None,
                Some(&pair_nodes),
                Some(&[pair_group.clone()]),
                now_utc,
            )
            .unwrap();
            assert_eq!(r_t1.healthy_candidates[0].node_id, "tw-direct");

            let mut s_t2 = HashMap::new();
            s_t2.insert("tw-direct".into(), p_tier2_snap.clone());
            s_t2.insert("jp-fb".into(), fb_clean_snap.clone());
            let r_t2 = evaluate_group_candidates_with_runtime_and_subs_and_groups(
                &pair_group,
                &pair_nodes,
                &s_t2,
                None,
                Instant::now(),
                None,
                Some(&pair_nodes),
                Some(&[pair_group.clone()]),
                now_utc,
            )
            .unwrap();
            assert_eq!(r_t2.healthy_candidates[0].node_id, "jp-fb");
        }
    }
}
