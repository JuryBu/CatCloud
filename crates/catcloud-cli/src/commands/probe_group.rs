//! `probe` and `group` subcommand handlers, isolated probes, and multi-group evaluation.

use anyhow::{Context, Result};
use catcloud_core::config;
use catcloud_core::error::CatError;
use catcloud_core::core_adapter::config_compiler::{
    CompileInput, cascade_group_name_change_in_global_rules,
    compile_mihomo_config_with_tun_excludes_and_affinities,
};
use catcloud_core::core_adapter::port_guard::AllocatedPorts;
use catcloud_core::core_adapter::{
    BinaryResolution, MihomoAdapter, resolve_effective_controller_endpoint_info,
    resolve_mihomo_binary,
};
use catcloud_core::models::{
    ChainResolutionIndex, DEFAULT_CHEAP_FIRST_FORMULA, DEFAULT_COST_EFFECTIVE_FORMULA,
    DEFAULT_MAX_PERF_FORMULA, FallbackPolicy, HostRelayAffinity, MultiGroup, MultiGroupMode,
    PreAccelRelay, ProbeDefinition, ProbeKind, ProxyNode, SwitchMode, is_ipv6_only_node,
    resolve_effective_domestic_entry_node_in_slice, validate_group_chain_safety,
};
use catcloud_core::preaccel::generator::{NodePreAccelTarget, resolve_node_preaccel_target};
use catcloud_core::preaccel::schema::normalize_relay_host_key;
use catcloud_core::probe::registry::{FunnelTier, ProbeRegistry, validate_definition};
use catcloud_core::probe::{
    FunnelOptions, FunnelRunReport, IsolatedChainContext, IsolatedProbeCore, run_funnel_for_node,
};
use catcloud_core::process_guard::{JobGuard, signal_config_reload_for_data_dir};
use catcloud_core::sanitize::{redact_ip_or_host, sanitize_json_value};
use catcloud_core::storage::{Storage, normalize_affinity_host_key};
use catcloud_core::strategy::arbiter::{
    ArbiterGroupMemory, decide_group_action_with_context,
};
use catcloud_core::strategy::evaluator::{
    evaluate_dynamic_filter_for_probe, evaluate_group_candidates_with_runtime_and_subs_and_groups,
};
use catcloud_core::strategy::formula::validate_formula;
use catcloud_core::strategy::health_pool::{WatchdogStateSnapshot, read_watchdog_state_snapshot};
use catcloud_core::AppPaths;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use super::args::{
    GroupCommand, GroupCreateArgs, GroupMembersArgs, GroupPolicyArgs, ProbeCommand, ProbeRunArgs,
};
use super::preaccel::{
    CLI_AFFINITY_BATCH_SIZE, merge_host_relay_affinity_for_persist, probe_nodes_l0_via_relay,
    select_healthy_candidate_relays_for_affinity,
};
use super::redact_helpers::{
    emit_output, format_path_with_reveal, format_paths_with_reveal, open_storage, parse_csv_ids,
    parse_fallback_policy, parse_group_match_rules_arg, parse_group_mode, parse_switch_mode,
    redact_download_guidance, redact_funnel_report,
};

pub(super) async fn handle_probe(paths: &AppPaths, as_json: bool, action: ProbeCommand) -> Result<()> {
    match action {
        ProbeCommand::List => {
            let db = open_storage(paths)?;
            let defs = db.list_probe_definitions()?;
            let out = json!({ "ok": true, "count": defs.len(), "probes": defs });
            emit_output(as_json, &out, &format!("Listed {} probe definition(s).", defs.len()))
        }

        ProbeCommand::Add(args) => {
            let db = open_storage(paths)?;
            let def = ProbeDefinition {
                id: args.id.clone(),
                name: args.name,
                kind: ProbeKind::from_db_str(&args.kind),
                target_url: args.url,
                method: args.method,
                expected_status: args.expected_status,
                body_regex: args.regex,
                payload_bytes: args.payload_bytes,
                timeout_ms: args.timeout_ms,
                builtin: false,
            };
            validate_definition(&def)?;
            db.upsert_probe_definition(&def)?;
            drop(db);
            let live_reload_signaled =
                signal_config_reload_for_data_dir(&paths.root_data_dir);
            let out = json!({
                "ok": true,
                "probe": def,
                "live_reload_signaled": live_reload_signaled,
            });
            emit_output(as_json, &out, &format!("Saved probe `{}`.", args.id))
        }

        ProbeCommand::Remove { id } => {
            let db = open_storage(paths)?;
            let removed = db.delete_probe_definition(&id)?;
            drop(db);
            let live_reload_signaled = if removed {
                signal_config_reload_for_data_dir(&paths.root_data_dir)
            } else {
                false
            };
            let out = json!({
                "ok": true,
                "id": id,
                "removed": removed,
                "live_reload_signaled": live_reload_signaled,
            });
            emit_output(as_json, &out, &format!("Probe `{id}` removed={removed}."))
        }

        ProbeCommand::Run(args) => Box::pin(execute_probe_run(paths, as_json, args)).await,
    }
}

/// Resolve the terminal upstream proxy node that actually exits through domestic `:443`
/// pre-acceleration by walking effective chain bindings (structured `chain_dialer` and legacy
/// `raw_config["dialer-proxy"]` / `dialer_proxy`) via
/// `resolve_effective_domestic_entry_node_in_slice`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn resolve_effective_domestic_entry_node<'a>(
    node: &'a ProxyNode,
    all_nodes: &'a [ProxyNode],
    all_groups: &'a [MultiGroup],
) -> &'a ProxyNode {
    resolve_effective_domestic_entry_node_in_slice(node, all_nodes, all_groups)
}

/// Build a bucket-scoped `IsolatedChainContext` for an affinity probe bucket:
/// marks the resolved bottom-most non-chained entry node copies in `extra_nodes` with
/// `entry_direct_verified = false` and `preaccel_override = Some(true)` without ever mutating
/// chained landing nodes themselves.
pub(super) fn build_affinity_bucket_chain_context(
    base_ctx: &IsolatedChainContext,
    override_entry_node_ids: &HashSet<String>,
) -> IsolatedChainContext {
    let mut ctx = base_ctx.clone();
    if override_entry_node_ids.is_empty() {
        return ctx;
    }
    for extra in &mut ctx.extra_nodes {
        if !extra.has_effective_chain_dialer() && override_entry_node_ids.contains(&extra.id) {
            extra.entry_direct_verified = false;
            extra.preaccel_override = Some(true);
        }
    }
    ctx
}

/// Return `true` only when `node` is eligible for automatic bare-direct contrast retry after a
/// wrapped pre-accel L0 timeout. Explicitly excludes chained landing nodes
/// (`has_effective_chain_dialer()`).
pub(super) fn is_cli_node_eligible_for_auto_direct_retry(
    node: &ProxyNode,
    skip_443_native: bool,
) -> bool {
    !node.has_effective_chain_dialer()
        && node.preaccel_override.is_none()
        && node.should_apply_preaccel(skip_443_native)
        && !node.is_udp_only_transport()
        && !is_ipv6_only_node(node)
}

/// Partition a probe batch before first-pass probing using an optional pre-built
/// [`ChainResolutionIndex`]:
/// - Nodes already matching an effective enabled per-host affinity relay via
///   `resolve_node_preaccel_target` (or earlier chunks' `run_matched_affinity_by_host`) are
///   pre-bucketed by their winning affinity relay.
/// - For chained landing nodes (`has_effective_chain_dialer()`), bucketing strictly follows the
///   resolved bottom-most domestic `:443` entry node and NEVER sets `preaccel_override = Some(true)`
///   on the landing node itself; instead its bottom-most entry node ID is recorded in the bucket's
///   `override_entry_node_ids` for `build_affinity_bucket_chain_context`.
#[allow(clippy::type_complexity)]
fn partition_probe_batch_by_affinity_with_index<'a>(
    batch: &'a [ProxyNode],
    chain_index: Option<&ChainResolutionIndex<'a>>,
    skip_443_native: bool,
    preaccel_relays: &[PreAccelRelay],
    host_affinities: &HashMap<String, HostRelayAffinity>,
    run_matched_affinity_by_host: &HashMap<String, PreAccelRelay>,
) -> (Vec<ProxyNode>, Vec<(PreAccelRelay, Vec<ProxyNode>, HashSet<String>)>) {
    if preaccel_relays.is_empty() {
        return (batch.to_vec(), Vec::new());
    }
    let mut default_batch: Vec<ProxyNode> = Vec::with_capacity(batch.len());
    let mut bucket_index: HashMap<String, usize> = HashMap::new();
    let mut affinity_buckets: Vec<(PreAccelRelay, Vec<ProxyNode>, HashSet<String>)> = Vec::new();

    for node in batch {
        let effective_entry: &'a ProxyNode = match chain_index {
            Some(idx) => idx.resolve_effective_domestic_entry_node(node),
            None => node,
        };
        let entry_host_key = normalize_affinity_host_key(&effective_entry.server);
        let matched_relay: Option<PreAccelRelay> =
            if effective_entry.has_effective_chain_dialer() {
                None
            } else {
                match resolve_node_preaccel_target(
                    effective_entry,
                    skip_443_native,
                    preaccel_relays,
                    Some(host_affinities),
                ) {
                    NodePreAccelTarget::AffinityRelays(relays) => {
                        relays.first().map(|r| (*r).clone())
                    }
                    _ => run_matched_affinity_by_host.get(&entry_host_key).and_then(|r| {
                        let skip_native_cn_443 = skip_443_native
                            && effective_entry.is_443_native
                            && effective_entry.entry_is_cn == Some(true)
                            && !effective_entry.entry_direct_verified
                            && effective_entry.preaccel_override != Some(true);
                        let eligible = effective_entry.enabled
                            && effective_entry.preaccel_override != Some(false)
                            && (effective_entry.preaccel_override == Some(true)
                                || (effective_entry.preaccel_eligible
                                    && !effective_entry.is_udp_only_transport()))
                            && !skip_native_cn_443
                            && !(is_ipv6_only_node(effective_entry)
                                && effective_entry.preaccel_override != Some(true)
                                && !r.supports_ipv6);
                        eligible.then(|| r.clone())
                    }),
                }
            };

        if let Some(aff_relay) = matched_relay {
            let mut cloned = node.clone();
            let mut override_entry_id: Option<String> = None;
            if !cloned.has_effective_chain_dialer() {
                cloned.entry_direct_verified = false;
                cloned.preaccel_override = Some(true);
            } else {
                override_entry_id = Some(effective_entry.id.clone());
            }
            if let Some(&idx) = bucket_index.get(&aff_relay.id) {
                affinity_buckets[idx].1.push(cloned);
                if let Some(eid) = override_entry_id {
                    affinity_buckets[idx].2.insert(eid);
                }
            } else {
                let idx = affinity_buckets.len();
                bucket_index.insert(aff_relay.id.clone(), idx);
                let mut entry_ids = HashSet::new();
                if let Some(eid) = override_entry_id {
                    entry_ids.insert(eid);
                }
                affinity_buckets.push((aff_relay, vec![cloned], entry_ids));
            }
        } else {
            default_batch.push(node.clone());
        }
    }

    (default_batch, affinity_buckets)
}

/// Partition a probe batch before first-pass probing:
/// - Nodes already matching an effective enabled per-host affinity relay via
///   `resolve_node_preaccel_target` (or earlier chunks' `run_matched_affinity_by_host`) are
///   pre-bucketed by their winning affinity relay.
/// - For chained landing nodes (`has_effective_chain_dialer()`), bucketing strictly follows the
///   resolved bottom-most domestic `:443` entry node and NEVER sets `preaccel_override = Some(true)`
///   on the landing node itself; instead its bottom-most entry node ID is recorded in the bucket's
///   `override_entry_node_ids` for `build_affinity_bucket_chain_context`.
#[allow(clippy::type_complexity)]
pub(super) fn partition_probe_batch_by_affinity_with_chain(
    batch: &[ProxyNode],
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    skip_443_native: bool,
    preaccel_relays: &[PreAccelRelay],
    host_affinities: &HashMap<String, HostRelayAffinity>,
    run_matched_affinity_by_host: &HashMap<String, PreAccelRelay>,
) -> (Vec<ProxyNode>, Vec<(PreAccelRelay, Vec<ProxyNode>, HashSet<String>)>) {
    if preaccel_relays.is_empty() {
        return (batch.to_vec(), Vec::new());
    }
    let chain_index = batch
        .iter()
        .any(ProxyNode::has_effective_chain_dialer)
        .then(|| ChainResolutionIndex::new(all_nodes, all_groups));
    partition_probe_batch_by_affinity_with_index(
        batch,
        chain_index.as_ref(),
        skip_443_native,
        preaccel_relays,
        host_affinities,
        run_matched_affinity_by_host,
    )
}

/// Backward-compatible non-chain affinity partition wrapper used by existing CLI tests.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn partition_probe_batch_by_affinity(
    batch: &[ProxyNode],
    skip_443_native: bool,
    preaccel_relays: &[PreAccelRelay],
    host_affinities: &HashMap<String, HostRelayAffinity>,
    run_matched_affinity_by_host: &HashMap<String, PreAccelRelay>,
) -> (Vec<ProxyNode>, Vec<(PreAccelRelay, Vec<ProxyNode>)>) {
    let (default_batch, buckets) = partition_probe_batch_by_affinity_with_chain(
        batch,
        batch,
        &[],
        skip_443_native,
        preaccel_relays,
        host_affinities,
        run_matched_affinity_by_host,
    );
    let plain_buckets = buckets
        .into_iter()
        .map(|(relay, nodes, _)| (relay, nodes))
        .collect();
    (default_batch, plain_buckets)
}

async fn execute_probe_run(paths: &AppPaths, as_json: bool, args: ProbeRunArgs) -> Result<()> {
    let cfg = config::load_or_default(paths)?;
    let mut db = open_storage(paths)?;
    let mut reg = ProbeRegistry::new();
    for def in db.list_probe_definitions()? {
        let _ = reg.register_with_override(def, true);
    }
    let (max_tier, tiers) = match args.tier.to_ascii_lowercase().as_str() {
        "l0" => (FunnelTier::L0Connectivity, vec![FunnelTier::L0Connectivity]),
        "l1" => (
            FunnelTier::L1CleanAndUnlock,
            vec![FunnelTier::L0Connectivity, FunnelTier::L1CleanAndUnlock],
        ),
        "l2" | "all" => (
            FunnelTier::L2ThroughputAndKeepalive,
            vec![
                FunnelTier::L0Connectivity,
                FunnelTier::L1CleanAndUnlock,
                FunnelTier::L2ThroughputAndKeepalive,
            ],
        ),
        other => anyhow::bail!("unsupported funnel tier `{other}` (use l0|l1|l2|all)"),
    };
    let selected_probes: Vec<ProbeDefinition> = tiers
        .iter()
        .flat_map(|t| reg.select_funnel_tier(*t))
        .cloned()
        .collect();
    let probe_ids: Vec<String> = selected_probes.iter().map(|p| p.id.clone()).collect();
    let resolved = resolve_probe_run_targets(
        &db,
        args.node.as_deref(),
        args.group.as_deref(),
        args.untested_only,
    )?;
    let nodes = resolved.nodes;
    let plan = json!({
        "tier": &args.tier,
        "max_tier": max_tier,
        "group_id": &resolved.group_id,
        "group_name": &resolved.group_name,
        "untested_only": resolved.untested_only,
        "skipped_tested_count": resolved.skipped_tested_count,
        "node_count": nodes.len(),
        "node_ids": nodes.iter().map(|n| &n.id).collect::<Vec<_>>(),
        "probe_count": selected_probes.len(),
        "probes": &probe_ids,
    });

    if args.dry_run {
        let bin_res = resolve_mihomo_binary(&cfg, paths, &[], false)?;
        let (mut out, human) = build_probe_run_dry_run_payload(
            &args.tier,
            nodes.len(),
            &probe_ids,
            &plan,
            &bin_res,
            args.reveal_secrets,
        );
        if let Some(obj) = out.as_object_mut() {
            obj.insert("group_id".to_string(), json!(&resolved.group_id));
            obj.insert("group_name".to_string(), json!(&resolved.group_name));
            obj.insert("untested_only".to_string(), json!(resolved.untested_only));
            obj.insert(
                "skipped_tested_count".to_string(),
                json!(resolved.skipped_tested_count),
            );
        }
        return emit_output(as_json, &out, &human);
    }

    if nodes.is_empty() {
        let (reason, human) = if resolved.untested_only && resolved.skipped_tested_count > 0 {
            (
                "all candidate nodes already have probe snapshots",
                format!(
                    "All candidate node(s) already tested; skipped {} node(s).",
                    resolved.skipped_tested_count
                ),
            )
        } else if resolved.group_id.is_some() {
            (
                "no enabled nodes available in target group to probe",
                "No enabled nodes available in target group to probe.".to_string(),
            )
        } else {
            (
                "no enabled nodes available to probe",
                "No enabled nodes available to probe.".to_string(),
            )
        };
        let out = json!({
            "ok": true,
            "sanitized": !args.reveal_secrets,
            "dry_run": false,
            "executed": false,
            "reason": reason,
            "tier": &args.tier,
            "group_id": &resolved.group_id,
            "group_name": &resolved.group_name,
            "untested_only": resolved.untested_only,
            "skipped_tested_count": resolved.skipped_tested_count,
            "node_count": 0,
            "probe_count": selected_probes.len(),
            "probes": &probe_ids,
            "plan": plan,
            "reports": [],
        });
        return emit_output(as_json, &out, &human);
    }

    let bin_res = resolve_mihomo_binary(&cfg, paths, &[], false)?;
    let Some(mihomo_bin) = bin_res.path else {
        let (mut out, human) = build_probe_run_missing_binary_payload(
            &args.tier,
            nodes.len(),
            &probe_ids,
            &plan,
            &bin_res,
            args.reveal_secrets,
        );
        if let Some(obj) = out.as_object_mut() {
            obj.insert("group_id".to_string(), json!(&resolved.group_id));
            obj.insert("group_name".to_string(), json!(&resolved.group_name));
            obj.insert("untested_only".to_string(), json!(resolved.untested_only));
            obj.insert(
                "skipped_tested_count".to_string(),
                json!(resolved.skipped_tested_count),
            );
        }
        return emit_output(as_json, &out, &human);
    };

    let job_guard = Arc::new(JobGuard::new()?);
    let registry = Arc::new(reg);
    let options = Arc::new(FunnelOptions {
        max_tier,
        sustained_upload_pass2: true,
        ..FunnelOptions::default()
    });
    let all_nodes_for_chain = db.list_nodes()?;
    let all_groups_for_chain = db.list_multi_groups()?;
    let base_chain_ctx = IsolatedChainContext {
        extra_nodes: all_nodes_for_chain.clone(),
        extra_groups: all_groups_for_chain.clone(),
    };
    let all_relays = db.list_preaccel_relays(false).unwrap_or_default();
    let all_existing_relay_ids: HashSet<String> =
        all_relays.iter().map(|r| r.id.clone()).collect();
    let (active_relay, preaccel_relays): (Option<PreAccelRelay>, Vec<PreAccelRelay>) =
        if cfg.preaccel.enabled {
            let mut enabled_relays: Vec<PreAccelRelay> = all_relays
                .into_iter()
                .filter(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0)
                .collect();
            enabled_relays
                .sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
            let preferred_id = cfg
                .preaccel
                .active_relay_id
                .as_deref()
                .filter(|aid| enabled_relays.iter().any(|r| r.id == *aid))
                .map(ToString::to_string)
                .or_else(|| {
                    catcloud_core::preaccel::generator::pick_best_healthy_relay_id(
                        &enabled_relays,
                        None,
                    )
                });
            let chosen = preferred_id
                .and_then(|aid| enabled_relays.iter().find(|r| r.id == aid).cloned())
                .or_else(|| enabled_relays.first().cloned());
            (chosen, enabled_relays)
        } else {
            (None, Vec::new())
        };
    let active_relay_host_key = active_relay
        .as_ref()
        .map(|r| normalize_relay_host_key(&r.server))
        .filter(|h| !h.is_empty());
    let alt_healthy_relays: Vec<PreAccelRelay> = active_relay
        .as_ref()
        .map(|active| {
            select_healthy_candidate_relays_for_affinity(&preaccel_relays, Some(&active.server))
        })
        .unwrap_or_default();
    let mut host_affinities = db.list_host_relay_affinities().unwrap_or_default();
    let mut run_matched_affinity_by_host: HashMap<String, PreAccelRelay> = HashMap::new();
    let mut run_exhausted_affinity_hosts: HashSet<String> = HashSet::new();
    let mut affinity_matched_hosts: BTreeSet<String> = BTreeSet::new();
    let mut affinity_persisted_count = 0usize;
    let probe_temp_dir = paths.runtime_dir.join("probe-tmp");
    let mut reports: Vec<FunnelRunReport> = Vec::with_capacity(nodes.len());
    let mut persisted_records = 0usize;
    let mut auto_direct_hosts: HashSet<String> = HashSet::new();
    const CLI_AUTO_DIRECT_ENTRY_MAX_LATENCY_MS: f64 = 2500.0;
    let run_chain_index = (active_relay.is_some()
        && nodes.iter().any(ProxyNode::has_effective_chain_dialer))
    .then(|| ChainResolutionIndex::new(&all_nodes_for_chain, &all_groups_for_chain));

    for batch in nodes.chunks(32) {
        let (default_batch, pre_routed_affinity_buckets) = if active_relay.is_some() {
            partition_probe_batch_by_affinity_with_index(
                batch,
                run_chain_index.as_ref(),
                cfg.preaccel.skip_443_native,
                &preaccel_relays,
                &host_affinities,
                &run_matched_affinity_by_host,
            )
        } else {
            (batch.to_vec(), Vec::new())
        };

        let mut batch_reports: Vec<FunnelRunReport> = Vec::with_capacity(batch.len());

        // First-pass measurement for nodes already bound to an effective enabled affinity relay.
        for (aff_relay, bucket_nodes, override_entry_ids) in pre_routed_affinity_buckets {
            if bucket_nodes.is_empty() {
                continue;
            }
            let bucket_chain_ctx =
                build_affinity_bucket_chain_context(&base_chain_ctx, &override_entry_ids);
            let aff_core = Box::pin(IsolatedProbeCore::spawn_with_preaccel_and_chain(
                &mihomo_bin,
                &probe_temp_dir,
                job_guard.as_ref(),
                &bucket_nodes,
                Some(&aff_relay),
                cfg.preaccel.skip_443_native,
                Some(&bucket_chain_ctx),
            ))
            .await?;

            let sem = Arc::new(tokio::sync::Semaphore::new(8));
            let mut join_set = tokio::task::JoinSet::new();
            for binding in aff_core.bindings().to_vec() {
                let sem_clone = Arc::clone(&sem);
                let reg_clone = Arc::clone(&registry);
                let opts_clone = Arc::clone(&options);
                let guard_clone = Arc::clone(&job_guard);
                join_set.spawn(async move {
                    let _permit = sem_clone
                        .acquire_owned()
                        .await
                        .map_err(|e| anyhow::anyhow!("probe semaphore closed: {e}"))?;
                    let report = run_funnel_for_node(
                        reg_clone.as_ref(),
                        &binding.node_id,
                        binding.listen_port,
                        opts_clone.as_ref(),
                        Some(guard_clone.as_ref()),
                        None,
                    )
                    .await?;
                    Ok::<FunnelRunReport, anyhow::Error>(report)
                });
            }

            let mut bucket_err: Option<anyhow::Error> = None;
            while let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok(Ok(report)) => batch_reports.push(report),
                    Ok(Err(err)) => {
                        if bucket_err.is_none() {
                            bucket_err = Some(err);
                        }
                    }
                    Err(join_err) => {
                        if bucket_err.is_none() {
                            bucket_err = Some(anyhow::anyhow!("probe task panicked: {join_err}"));
                        }
                    }
                }
            }
            let _ = aff_core.shutdown().await;
            if let Some(err) = bucket_err {
                let _ = std::fs::remove_dir(&probe_temp_dir);
                return Err(err);
            }
        }

        if !default_batch.is_empty() {
            let default_nodes_by_id: HashMap<&str, &ProxyNode> =
                default_batch.iter().map(|n| (n.id.as_str(), n)).collect();
            let core = Box::pin(IsolatedProbeCore::spawn_with_preaccel_and_chain(
                &mihomo_bin,
                &probe_temp_dir,
                job_guard.as_ref(),
                &default_batch,
                active_relay.as_ref(),
                cfg.preaccel.skip_443_native,
                Some(&base_chain_ctx),
            ))
            .await?;

            let sem = Arc::new(tokio::sync::Semaphore::new(8));
            let mut join_set = tokio::task::JoinSet::new();

            for binding in core.bindings().to_vec() {
                let sem_clone = Arc::clone(&sem);
                let reg_clone = Arc::clone(&registry);
                let opts_clone = Arc::clone(&options);
                let guard_clone = Arc::clone(&job_guard);
                join_set.spawn(async move {
                    let _permit = sem_clone
                        .acquire_owned()
                        .await
                        .map_err(|e| anyhow::anyhow!("probe semaphore closed: {e}"))?;
                    let report = run_funnel_for_node(
                        reg_clone.as_ref(),
                        &binding.node_id,
                        binding.listen_port,
                        opts_clone.as_ref(),
                        Some(guard_clone.as_ref()),
                        None,
                    )
                    .await?;
                    Ok::<FunnelRunReport, anyhow::Error>(report)
                });
            }

            let mut default_reports: Vec<FunnelRunReport> = Vec::with_capacity(default_batch.len());
            let mut first_err: Option<anyhow::Error> = None;
            while let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok(Ok(report)) => default_reports.push(report),
                    Ok(Err(err)) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                    Err(join_err) => {
                        if first_err.is_none() {
                            first_err = Some(anyhow::anyhow!("probe task panicked: {join_err}"));
                        }
                    }
                }
            }

            let mut failed_wrapped_auto_ids: HashSet<String> = HashSet::new();
            let mut wrapped_ok_hosts: HashSet<String> = HashSet::new();
            let mut wrapped_fail_host_counts: HashMap<String, usize> = HashMap::new();
            let mut chunk_wrapped_l0_ok = false;
            if active_relay.is_some() && first_err.is_none() {
                for report in &default_reports {
                    let Some(node) = default_nodes_by_id.get(report.node_id.as_str()) else {
                        continue;
                    };
                    let norm_host = node
                        .server
                        .trim()
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    let eligible =
                        is_cli_node_eligible_for_auto_direct_retry(node, cfg.preaccel.skip_443_native);
                    if !eligible {
                        continue;
                    }
                    let l0_ok = report
                        .snapshot
                        .latency_ms
                        .is_some_and(|v| v.is_finite() && v > 0.0)
                        && report.snapshot.ok;
                    if l0_ok {
                        chunk_wrapped_l0_ok = true;
                        if !norm_host.is_empty() {
                            wrapped_ok_hosts.insert(norm_host);
                        }
                    } else if !report.records.is_empty() {
                        if !norm_host.is_empty() {
                            *wrapped_fail_host_counts.entry(norm_host).or_insert(0) += 1;
                        }
                        failed_wrapped_auto_ids.insert(node.id.clone());
                    }
                }
            }
            let chunk_relay_confirmed_alive = if !failed_wrapped_auto_ids.is_empty() {
                if chunk_wrapped_l0_ok {
                    true
                } else {
                    core.probe_relay_e2e_alive(1, Duration::from_secs(2)).await
                }
            } else {
                false
            };
            let mut confirmed_wrapped_fail_hosts: HashSet<String> = HashSet::new();
            if chunk_relay_confirmed_alive && !failed_wrapped_auto_ids.is_empty() {
                let mut single_host_recheck: HashMap<String, u16> = HashMap::new();
                for node in &default_batch {
                    if !failed_wrapped_auto_ids.contains(&node.id) {
                        continue;
                    }
                    let norm = node
                        .server
                        .trim()
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if norm.is_empty() || wrapped_ok_hosts.contains(&norm) {
                        continue;
                    }
                    if wrapped_fail_host_counts.get(&norm).copied().unwrap_or(0) >= 2 {
                        confirmed_wrapped_fail_hosts.insert(norm);
                    } else if !single_host_recheck.contains_key(&norm)
                        && let Some(port) = core.port_for_node(&node.id)
                    {
                        single_host_recheck.insert(norm, port);
                    }
                }
                for (norm, port) in single_host_recheck {
                    let still_failed = match catcloud_core::probe::build_isolated_http_client(
                        port,
                        Duration::from_secs(2),
                    ) {
                        Ok(client) => !matches!(
                            client
                                .get("https://cp.cloudflare.com/generate_204")
                                .send()
                                .await,
                            Ok(resp) if resp.status().as_u16() == 204
                        ),
                        Err(_) => false,
                    };
                    if still_failed {
                        confirmed_wrapped_fail_hosts.insert(norm);
                    }
                }
            }

            let _ = core.shutdown().await;
            if let Some(err) = first_err {
                let _ = std::fs::remove_dir(&probe_temp_dir);
                return Err(err);
            }

            // Multi-cloud relay affinity fallback before bare direct re-probe:
            // When the default relay is confirmed alive yet specific entry hosts fail L0
            // through it, probe up to 4 alternate distinct-physical-host healthy relays first.
            // Persist verified passing relay IDs merged with any still-existing DB relay IDs and
            // NEVER wipe `entry_is_cn = 2`; only hosts failing all alternate relays proceed to
            // direct contrast re-probe.
            if chunk_relay_confirmed_alive && !confirmed_wrapped_fail_hosts.is_empty() {
                let mut rep_by_host: HashMap<String, ProxyNode> = HashMap::new();
                let mut pending_hosts: Vec<String> = Vec::new();
                for node in &default_batch {
                    if !failed_wrapped_auto_ids.contains(&node.id)
                        || node.has_effective_chain_dialer()
                    {
                        continue;
                    }
                    let host_key = normalize_affinity_host_key(&node.server);
                    if host_key.is_empty()
                        || !confirmed_wrapped_fail_hosts.contains(&host_key)
                        || run_matched_affinity_by_host.contains_key(&host_key)
                        || run_exhausted_affinity_hosts.contains(&host_key)
                    {
                        continue;
                    }
                    match rep_by_host.get(&host_key) {
                        None => {
                            rep_by_host.insert(host_key.clone(), node.clone());
                            pending_hosts.push(host_key);
                        }
                        Some(existing)
                            if is_ipv6_only_node(existing) && !is_ipv6_only_node(node) =>
                        {
                            rep_by_host.insert(host_key, node.clone());
                        }
                        Some(_) => {}
                    }
                }

                if !pending_hosts.is_empty() {
                    let mut tested_by_host: HashMap<String, BTreeSet<String>> = HashMap::new();
                    for host_key in &pending_hosts {
                        let entry = tested_by_host.entry(host_key.clone()).or_default();
                        if let Some(ref active_host) = active_relay_host_key {
                            entry.insert(active_host.clone());
                        }
                    }

                    for alt_relay in &alt_healthy_relays {
                        let alt_host_key = normalize_relay_host_key(&alt_relay.server);
                        if alt_host_key.is_empty() {
                            continue;
                        }
                        let hosts_for_alt: Vec<String> = pending_hosts
                            .iter()
                            .filter(|h| {
                                if run_matched_affinity_by_host.contains_key(*h) {
                                    return false;
                                }
                                let Some(rep) = rep_by_host.get(*h) else {
                                    return false;
                                };
                                !(is_ipv6_only_node(rep) && !alt_relay.supports_ipv6)
                            })
                            .cloned()
                            .collect();
                        if hosts_for_alt.is_empty() {
                            continue;
                        }

                        for chunk in hosts_for_alt.chunks(CLI_AFFINITY_BATCH_SIZE) {
                            let mut batch_reps: Vec<ProxyNode> = Vec::with_capacity(chunk.len());
                            let mut host_by_node_id: HashMap<String, String> =
                                HashMap::with_capacity(chunk.len());
                            for host_key in chunk {
                                if let Some(rep) = rep_by_host.get(host_key) {
                                    batch_reps.push(rep.clone());
                                    host_by_node_id.insert(rep.id.clone(), host_key.clone());
                                    tested_by_host
                                        .entry(host_key.clone())
                                        .or_default()
                                        .insert(alt_host_key.clone());
                                }
                            }
                            if let Ok(passed_ids) = Box::pin(probe_nodes_l0_via_relay(
                                &mihomo_bin,
                                &probe_temp_dir,
                                job_guard.as_ref(),
                                &batch_reps,
                                alt_relay,
                                cfg.preaccel.skip_443_native,
                            ))
                            .await
                            {
                                for node_id in passed_ids {
                                    if let Some(host_key) = host_by_node_id.get(&node_id) {
                                        run_matched_affinity_by_host
                                            .entry(host_key.clone())
                                            .or_insert_with(|| alt_relay.clone());
                                        affinity_matched_hosts.insert(host_key.clone());
                                    }
                                }
                            }
                        }
                    }

                    // Same-window reverse re-check against the default primary relay for hosts
                    // that are NOT already verified direct-only (`entry_is_cn == 2`): prevents a
                    // momentary target jitter from permanently locking a normal overseas host onto
                    // a narrow backup relay.
                    let mut false_positive_hosts: HashSet<String> = HashSet::new();
                    if let Some(ref primary_relay) = active_relay {
                        let mut recheck_reps: Vec<ProxyNode> = Vec::new();
                        let mut recheck_host_by_id: HashMap<String, String> = HashMap::new();
                        for host_key in &pending_hosts {
                            if !run_matched_affinity_by_host.contains_key(host_key) {
                                continue;
                            }
                            if let Some(rep) = rep_by_host.get(host_key) {
                                if !rep.entry_direct_verified {
                                    recheck_reps.push(rep.clone());
                                    recheck_host_by_id.insert(rep.id.clone(), host_key.clone());
                                }
                            }
                        }
                        if !recheck_reps.is_empty() {
                            if let Ok(primary_passed_ids) = Box::pin(probe_nodes_l0_via_relay(
                                &mihomo_bin,
                                &probe_temp_dir,
                                job_guard.as_ref(),
                                &recheck_reps,
                                primary_relay,
                                cfg.preaccel.skip_443_native,
                            ))
                            .await
                            {
                                for node_id in primary_passed_ids {
                                    if let Some(host_key) = recheck_host_by_id.get(&node_id) {
                                        run_matched_affinity_by_host.remove(host_key);
                                        affinity_matched_hosts.remove(host_key);
                                        confirmed_wrapped_fail_hosts.remove(host_key);
                                        wrapped_ok_hosts.insert(host_key.clone());
                                        false_positive_hosts.insert(host_key.clone());
                                    }
                                }
                            }
                        }
                    }

                    for host_key in &pending_hosts {
                        if false_positive_hosts.contains(host_key) {
                            continue;
                        }
                        let new_tested = tested_by_host.remove(host_key).unwrap_or_default();
                        let new_relays: Vec<String> = run_matched_affinity_by_host
                            .get(host_key)
                            .map(|r| vec![r.id.clone()])
                            .unwrap_or_default();
                        let (merged_relay_ids, merged_tested) =
                            merge_host_relay_affinity_for_persist(
                                host_affinities.get(host_key),
                                &new_relays,
                                new_tested,
                                &all_existing_relay_ids,
                            );
                        if let Ok(saved) = db.upsert_host_relay_affinity(
                            host_key,
                            &merged_relay_ids,
                            &merged_tested,
                        ) {
                            host_affinities.insert(host_key.clone(), saved);
                            if !new_relays.is_empty() {
                                affinity_persisted_count += 1;
                            }
                        }
                        if new_relays.is_empty() {
                            run_exhausted_affinity_hosts.insert(host_key.clone());
                        }
                    }

                    // Move transient-jitter false-positive hosts out of `failed_wrapped_auto_ids`
                    // and re-run them via the verified primary relay so they NEVER fall through
                    // into bare-direct contrast and get misclassified as `entry_is_cn = 2`.
                    if !false_positive_hosts.is_empty() {
                        if let Some(ref primary_relay) = active_relay {
                            let mut fp_nodes: Vec<ProxyNode> = Vec::new();
                            let mut fp_ids: Vec<String> = Vec::new();
                            for node in &default_batch {
                                if !failed_wrapped_auto_ids.contains(&node.id)
                                    || node.has_effective_chain_dialer()
                                {
                                    continue;
                                }
                                let host_key = normalize_affinity_host_key(&node.server);
                                if false_positive_hosts.contains(&host_key) {
                                    fp_ids.push(node.id.clone());
                                    let mut cloned = node.clone();
                                    cloned.entry_direct_verified = false;
                                    cloned.preaccel_override = Some(true);
                                    fp_nodes.push(cloned);
                                }
                            }
                            for nid in &fp_ids {
                                failed_wrapped_auto_ids.remove(nid);
                            }
                            if !fp_nodes.is_empty() {
                                if let Ok(fp_core) = Box::pin(IsolatedProbeCore::spawn_with_preaccel(
                                    &mihomo_bin,
                                    &probe_temp_dir,
                                    job_guard.as_ref(),
                                    &fp_nodes,
                                    Some(primary_relay),
                                    cfg.preaccel.skip_443_native,
                                ))
                                .await
                                {
                                    let f_sem = Arc::new(tokio::sync::Semaphore::new(8));
                                    let mut f_set = tokio::task::JoinSet::new();
                                    for binding in fp_core.bindings().to_vec() {
                                        let sem_clone = Arc::clone(&f_sem);
                                        let reg_clone = Arc::clone(&registry);
                                        let opts_clone = Arc::clone(&options);
                                        let guard_clone = Arc::clone(&job_guard);
                                        f_set.spawn(async move {
                                            let _permit = sem_clone
                                                .acquire_owned()
                                                .await
                                                .map_err(|e| {
                                                    anyhow::anyhow!("probe semaphore closed: {e}")
                                                })?;
                                            run_funnel_for_node(
                                                reg_clone.as_ref(),
                                                &binding.node_id,
                                                binding.listen_port,
                                                opts_clone.as_ref(),
                                                Some(guard_clone.as_ref()),
                                                None,
                                            )
                                            .await
                                            .map_err(anyhow::Error::from)
                                        });
                                    }
                                    let mut fp_by_id: HashMap<String, FunnelRunReport> =
                                        HashMap::new();
                                    while let Some(joined) = f_set.join_next().await {
                                        if let Ok(Ok(report)) = joined {
                                            fp_by_id.insert(report.node_id.clone(), report);
                                        }
                                    }
                                    let _ = fp_core.shutdown().await;
                                    for report in &mut default_reports {
                                        if let Some(fp_rep) = fp_by_id.remove(&report.node_id) {
                                            *report = fp_rep;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // For any failed-on-default nodes whose host matched an alternate relay,
                // remove them from bare-direct fallback and re-run their funnel through the
                // verified affinity relay so persisted probe metrics reflect the real path.
                let mut affinity_retry_groups: HashMap<String, (PreAccelRelay, Vec<ProxyNode>)> =
                    HashMap::new();
                let mut affinity_recovered_ids: Vec<String> = Vec::new();
                for node in &default_batch {
                    if !failed_wrapped_auto_ids.contains(&node.id)
                        || node.has_effective_chain_dialer()
                    {
                        continue;
                    }
                    let host_key = normalize_affinity_host_key(&node.server);
                    if let Some(alt_relay) = run_matched_affinity_by_host.get(&host_key) {
                        affinity_recovered_ids.push(node.id.clone());
                        let mut cloned = node.clone();
                        cloned.entry_direct_verified = false;
                        cloned.preaccel_override = Some(true);
                        affinity_retry_groups
                            .entry(alt_relay.id.clone())
                            .or_insert_with(|| (alt_relay.clone(), Vec::new()))
                            .1
                            .push(cloned);
                    }
                }
                for nid in &affinity_recovered_ids {
                    failed_wrapped_auto_ids.remove(nid);
                }
                for (_, (alt_relay, retry_nodes)) in affinity_retry_groups {
                    if retry_nodes.is_empty() {
                        continue;
                    }
                    if let Ok(aff_core) = Box::pin(IsolatedProbeCore::spawn_with_preaccel(
                        &mihomo_bin,
                        &probe_temp_dir,
                        job_guard.as_ref(),
                        &retry_nodes,
                        Some(&alt_relay),
                        cfg.preaccel.skip_443_native,
                    ))
                    .await
                    {
                        let a_sem = Arc::new(tokio::sync::Semaphore::new(8));
                        let mut a_set = tokio::task::JoinSet::new();
                        for binding in aff_core.bindings().to_vec() {
                            let sem_clone = Arc::clone(&a_sem);
                            let reg_clone = Arc::clone(&registry);
                            let opts_clone = Arc::clone(&options);
                            let guard_clone = Arc::clone(&job_guard);
                            a_set.spawn(async move {
                                let _permit = sem_clone
                                    .acquire_owned()
                                    .await
                                    .map_err(|e| anyhow::anyhow!("probe semaphore closed: {e}"))?;
                                run_funnel_for_node(
                                    reg_clone.as_ref(),
                                    &binding.node_id,
                                    binding.listen_port,
                                    opts_clone.as_ref(),
                                    Some(guard_clone.as_ref()),
                                    None,
                                )
                                .await
                                .map_err(anyhow::Error::from)
                            });
                        }
                        let mut aff_by_id: HashMap<String, FunnelRunReport> = HashMap::new();
                        while let Some(joined) = a_set.join_next().await {
                            if let Ok(Ok(report)) = joined {
                                aff_by_id.insert(report.node_id.clone(), report);
                            }
                        }
                        let _ = aff_core.shutdown().await;
                        for report in &mut default_reports {
                            if let Some(aff_rep) = aff_by_id.remove(&report.node_id) {
                                *report = aff_rep;
                            }
                        }
                    }
                }
            }

            // Direct contrast re-probe for relay-incompatible domestic/BGP entries:
            // mirrors Desktop `run_isolated_probes` so CLI probing also penetrates TUN via
            // physical exit NIC and persists `entry_is_cn = 2` when direct succeeds.
            if !failed_wrapped_auto_ids.is_empty() {
                let retry_nodes: Vec<ProxyNode> = default_batch
                    .iter()
                    .filter(|n| {
                        !n.has_effective_chain_dialer() && failed_wrapped_auto_ids.contains(&n.id)
                    })
                    .cloned()
                    .collect();
                if !retry_nodes.is_empty() {
                    if let Ok(direct_core) = Box::pin(IsolatedProbeCore::spawn_with_preaccel(
                        &mihomo_bin,
                        &probe_temp_dir,
                        job_guard.as_ref(),
                        &retry_nodes,
                        None,
                        cfg.preaccel.skip_443_native,
                    ))
                    .await
                    {
                        let d_sem = Arc::new(tokio::sync::Semaphore::new(8));
                        let mut d_set = tokio::task::JoinSet::new();
                        for binding in direct_core.bindings().to_vec() {
                            let sem_clone = Arc::clone(&d_sem);
                            let reg_clone = Arc::clone(&registry);
                            let opts_clone = Arc::clone(&options);
                            let guard_clone = Arc::clone(&job_guard);
                            d_set.spawn(async move {
                                let _permit = sem_clone
                                    .acquire_owned()
                                    .await
                                    .map_err(|e| anyhow::anyhow!("probe semaphore closed: {e}"))?;
                                run_funnel_for_node(
                                    reg_clone.as_ref(),
                                    &binding.node_id,
                                    binding.listen_port,
                                    opts_clone.as_ref(),
                                    Some(guard_clone.as_ref()),
                                    None,
                                )
                                .await
                                .map_err(anyhow::Error::from)
                            });
                        }
                        let mut direct_by_id: HashMap<String, FunnelRunReport> = HashMap::new();
                        while let Some(joined) = d_set.join_next().await {
                            if let Ok(Ok(report)) = joined {
                                let direct_l0_ok = report.snapshot.ok
                                    && report
                                        .snapshot
                                        .latency_ms
                                        .is_some_and(|v| v.is_finite() && v > 0.0);
                                if direct_l0_ok {
                                    if chunk_relay_confirmed_alive
                                        && report.snapshot.latency_ms.is_some_and(|ms| {
                                            ms.is_finite()
                                                && ms > 0.0
                                                && ms <= CLI_AUTO_DIRECT_ENTRY_MAX_LATENCY_MS
                                        })
                                    {
                                        if let Some(node) =
                                            default_nodes_by_id.get(report.node_id.as_str())
                                        {
                                            let norm = node
                                                .server
                                                .trim()
                                                .trim_start_matches('[')
                                                .trim_end_matches(']')
                                                .trim_end_matches('.')
                                                .to_ascii_lowercase();
                                            if !node.has_effective_chain_dialer()
                                                && !norm.is_empty()
                                                && !wrapped_ok_hosts.contains(&norm)
                                                && confirmed_wrapped_fail_hosts.contains(&norm)
                                            {
                                                auto_direct_hosts.insert(node.server.clone());
                                            }
                                        }
                                    }
                                    direct_by_id.insert(report.node_id.clone(), report);
                                }
                            }
                        }
                        let _ = direct_core.shutdown().await;
                        for report in &mut default_reports {
                            if let Some(direct_rep) = direct_by_id.remove(&report.node_id) {
                                *report = direct_rep;
                            }
                        }
                    }
                }
            }

            batch_reports.extend(default_reports);
        }

        for report in &batch_reports {
            if !report.records.is_empty() {
                persisted_records += db.insert_probe_results_batch(&report.records)?;
            }
        }
        reports.extend(batch_reports);
    }

    let auto_direct_marked_rows = if !auto_direct_hosts.is_empty() {
        let host_list: Vec<String> = auto_direct_hosts.into_iter().collect();
        db.mark_nodes_entry_direct_by_server(&host_list).unwrap_or(0)
    } else {
        0
    };

    let _ = std::fs::remove_dir(&probe_temp_dir);
    let _ = db.prune_old_probe_results(20);
    drop(db);
    let live_reload_signaled = if persisted_records > 0
        || auto_direct_marked_rows > 0
        || affinity_persisted_count > 0
    {
        signal_config_reload_for_data_dir(&paths.root_data_dir)
    } else {
        false
    };

    let order_map: HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect();
    reports.sort_by_key(|r| {
        order_map
            .get(r.node_id.as_str())
            .copied()
            .unwrap_or(usize::MAX)
    });

    let passed_nodes = reports
        .iter()
        .filter(|r| !r.short_circuited && r.records.iter().any(|rec| rec.ok))
        .count();
    let snapshots: HashMap<String, _> = reports
        .iter()
        .map(|r| (r.node_id.clone(), r.snapshot.clone()))
        .collect();

    let display_binary_path = format_path_with_reveal(&mihomo_bin, args.reveal_secrets);
    let display_reports: Vec<FunnelRunReport> = if args.reveal_secrets {
        reports
    } else {
        reports.iter().map(redact_funnel_report).collect()
    };

    let display_affinity_matched_hosts: Vec<String> = if args.reveal_secrets {
        affinity_matched_hosts.into_iter().collect()
    } else {
        affinity_matched_hosts
            .into_iter()
            .map(|h| redact_ip_or_host(&h))
            .collect()
    };

    let out = json!({
        "ok": true,
        "sanitized": !args.reveal_secrets,
        "dry_run": false,
        "executed": true,
        "tier": &args.tier,
        "group_id": &resolved.group_id,
        "group_name": &resolved.group_name,
        "untested_only": resolved.untested_only,
        "skipped_tested_count": resolved.skipped_tested_count,
        "speed_unit": "Mbps",
        "binary_path": &display_binary_path,
        "used_preaccel": active_relay.is_some(),
        "preaccel_relay_name": active_relay.as_ref().map(|r| &r.name),
        "node_count": nodes.len(),
        "passed_nodes": passed_nodes,
        "probe_count": selected_probes.len(),
        "probes": &probe_ids,
        "persisted_records": persisted_records,
        "auto_direct_marked_rows": auto_direct_marked_rows,
        "affinity_matched_hosts": &display_affinity_matched_hosts,
        "affinity_persisted_count": affinity_persisted_count,
        "snapshots": &snapshots,
        "reports": &display_reports,
        "live_reload_signaled": live_reload_signaled,
    });
    emit_output(
        as_json,
        &out,
        &format!(
            "Executed isolated probe funnel ({} tier, speed unit: Mbps): {}/{} node(s) healthy, {} result(s) saved to SQLite.",
            args.tier,
            passed_nodes,
            nodes.len(),
            persisted_records
        ),
    )
}

async fn try_switch_live_controller_group_proxy(
    paths: &AppPaths,
    group_name: &str,
    target_node_name: &str,
    force_close_old: bool,
) -> (bool, usize) {
    let gname = group_name.trim();
    let nname = target_node_name.trim();
    if gname.is_empty() || nname.is_empty() {
        return (false, 0);
    }
    let Ok(cfg) = config::load_or_default(paths) else {
        return (false, 0);
    };
    let ep = resolve_effective_controller_endpoint_info(paths, &cfg);
    let Ok(job_guard) = JobGuard::new() else {
        return (false, 0);
    };
    let Ok(adapter) = MihomoAdapter::with_controller_endpoint(
        Arc::new(job_guard),
        &ep.host,
        ep.port,
        ep.secret,
    ) else {
        return (false, 0);
    };
    let prev_proxy = if force_close_old {
        tokio::time::timeout(
            Duration::from_secs(1),
            adapter.get_group_selected_proxy(gname),
        )
        .await
        .ok()
        .and_then(|res| res.ok())
        .flatten()
    } else {
        None
    };
    let switched = tokio::time::timeout(
        Duration::from_secs(2),
        adapter.select_group_proxy(gname, nname),
    )
    .await
    .is_ok_and(|res| res.is_ok());
    let mut closed_connections = 0usize;
    if switched && force_close_old && prev_proxy.as_deref() != Some(nname) {
        closed_connections = tokio::time::timeout(
            Duration::from_secs(2),
            adapter.close_stale_group_connections_except(gname, nname),
        )
        .await
        .ok()
        .and_then(|res| res.ok())
        .unwrap_or(0);
    }
    (switched, closed_connections)
}

fn resolve_compiled_switch_targets(
    paths: &AppPaths,
    group: &MultiGroup,
    all_groups: &[MultiGroup],
    nodes: &[ProxyNode],
    relays: &[PreAccelRelay],
    target_node_id: &str,
) -> (String, Option<String>) {
    let fallback_group_name = if group.name.trim().is_empty() {
        group.id.clone()
    } else {
        group.name.trim().to_string()
    };
    let fallback_node_name = nodes
        .iter()
        .find(|n| n.id == target_node_id)
        .map(|n| n.name.clone());
    let Ok(cfg) = config::load_or_default(paths) else {
        return (fallback_group_name, fallback_node_name);
    };
    let ports = AllocatedPorts {
        bind_host: "127.0.0.1".to_string(),
        mixed_port: cfg.mixed_port,
        controller_port: cfg.controller_port,
        dns_port: cfg.dns_listen_port,
        shifted: Vec::new(),
    };
    let empty_filter = HashMap::new();
    let host_affinities = open_storage(paths)
        .and_then(|db| db.list_host_relay_affinities().map_err(Into::into))
        .unwrap_or_default();
    let Ok(compiled) = compile_mihomo_config_with_tun_excludes_and_affinities(
        &CompileInput {
            config: &cfg,
            nodes,
            groups: all_groups,
            relays,
            controller_secret: "cli-group-switch-map",
            allocated_ports: &ports,
            extra_prepend_rules: &[],
            extra_fake_ip_filters: &[],
            group_filtered_members: &empty_filter,
        },
        Some(&paths.runtime_dir),
        &[],
        (!host_affinities.is_empty()).then_some(&host_affinities),
    ) else {
        return (fallback_group_name, fallback_node_name);
    };
    let compiled_group = compiled
        .group_mappings
        .iter()
        .find(|m| m.group_id == group.id)
        .map(|m| m.group_name.clone())
        .unwrap_or(fallback_group_name);
    let compiled_node = compiled
        .node_id_to_proxy_name
        .get(target_node_id)
        .cloned()
        .or(fallback_node_name);
    (compiled_group, compiled_node)
}

struct GroupSwitchPlan {
    group: MultiGroup,
    all_groups: Vec<MultiGroup>,
    nodes: Vec<ProxyNode>,
    relays: Vec<PreAccelRelay>,
    previous_node_id: Option<String>,
    active_node_id: String,
}

fn select_and_persist_group_switch(
    db: &Storage,
    group_id: &str,
    node: Option<&str>,
) -> Result<GroupSwitchPlan> {
    let plan = db.with_savepoint("cli_group_switch", |_| {
        let mut group = db
            .get_multi_group(group_id)?
            .ok_or_else(|| CatError::NotFound(format!("multi-group `{group_id}` not found")))?;
        let all_groups = db.list_multi_groups()?;
        let nodes = db.list_nodes()?;
        let relays = db.list_preaccel_relays(false)?;
        let previous_node_id = group.active_node_id.clone();

        let next_id = if let Some(explicit) = node {
            if !nodes.iter().any(|n| n.id == explicit && n.enabled) {
                return Err(CatError::Validation(format!(
                    "node `{explicit}` not found or disabled"
                )));
            }
            if group.mode == MultiGroupMode::Manual
                && !group
                    .member_node_ids
                    .iter()
                    .any(|mid| mid.trim() == explicit)
            {
                return Err(CatError::Validation(format!(
                    "分组「{}」为手动固定模式（manual），节点「{}」不在该组成员列表中，已拒绝切换",
                    group.id, explicit
                )));
            }
            let mut candidate_group = group.clone();
            candidate_group.active_node_id = Some(explicit.to_string());
            if let Err(err) = validate_group_chain_safety(&nodes, &all_groups, &candidate_group) {
                return Err(CatError::Validation(format!(
                    "切换分组「{}」到节点「{}」未通过链式安全校验，已拒绝写入：{err}",
                    group.id, explicit
                )));
            }
            explicit.to_string()
        } else {
            if group.mode == MultiGroupMode::Manual {
                return Err(CatError::Validation(format!(
                    "分组「{}」为手动固定模式（manual），不自动挑选候选节点，请显式指定 --node <node_id> 手动切换",
                    group.id
                )));
            }
            let pool: Vec<&ProxyNode> = if group.member_node_ids.is_empty() {
                nodes.iter().filter(|n| n.enabled).collect()
            } else {
                nodes
                    .iter()
                    .filter(|n| n.enabled && group.member_node_ids.contains(&n.id))
                    .collect()
            };
            if pool.is_empty() {
                return Err(CatError::Validation(
                    "no enabled candidate nodes available".to_string(),
                ));
            }
            let enabled_pool_ids: HashSet<&str> = pool.iter().map(|n| n.id.as_str()).collect();
            let effective_split = group.has_effective_fallback_split(&enabled_pool_ids);
            let ordered_candidate_pools: Vec<Vec<&ProxyNode>> = if effective_split {
                let primaries: Vec<&ProxyNode> = pool
                    .iter()
                    .copied()
                    .filter(|n| !group.is_fallback_member(&n.id))
                    .collect();
                let fallbacks: Vec<&ProxyNode> = pool
                    .iter()
                    .copied()
                    .filter(|n| group.is_fallback_member(&n.id))
                    .collect();
                vec![primaries, fallbacks]
            } else {
                vec![pool]
            };
            let mut chosen: Option<String> = None;
            let mut last_chain_err: Option<String> = None;
            for sub_pool in ordered_candidate_pools {
                if sub_pool.is_empty() {
                    continue;
                }
                let cur = group
                    .active_node_id
                    .as_deref()
                    .and_then(|id| sub_pool.iter().position(|n| n.id == id))
                    .unwrap_or(sub_pool.len() - 1);
                for offset in 1..=sub_pool.len() {
                    let cand = sub_pool[(cur + offset) % sub_pool.len()];
                    let mut candidate_group = group.clone();
                    candidate_group.active_node_id = Some(cand.id.clone());
                    match validate_group_chain_safety(&nodes, &all_groups, &candidate_group) {
                        Ok(()) => {
                            chosen = Some(cand.id.clone());
                            break;
                        }
                        Err(err) => {
                            last_chain_err = Some(err);
                        }
                    }
                }
                if chosen.is_some() {
                    break;
                }
            }
            match chosen {
                Some(id) => id,
                None => {
                    let detail = last_chain_err.unwrap_or_else(|| {
                        "所有候选节点均会引入链式循环或违反安全约束".to_string()
                    });
                    return Err(CatError::Validation(format!(
                        "分组「{}」无可切换的合法无环候选节点，未修改当前配置：{detail}",
                        group.id
                    )));
                }
            }
        };

        group.active_node_id = Some(next_id.clone());
        db.upsert_multi_group_with_backfill_scope(&group, Some(&HashSet::new()))?;
        Ok(GroupSwitchPlan {
            group,
            all_groups,
            nodes,
            relays,
            previous_node_id,
            active_node_id: next_id,
        })
    })?;
    Ok(plan)
}

pub(super) async fn handle_group(
    paths: &AppPaths,
    as_json: bool,
    action: GroupCommand,
) -> Result<()> {
    match action {
        GroupCommand::List => {
            let db = open_storage(paths)?;
            let groups = db.list_multi_groups()?;
            let nodes = db.list_nodes()?;
            let enabled_node_ids: HashSet<&str> = nodes
                .iter()
                .filter(|n| n.enabled)
                .map(|n| n.id.as_str())
                .collect();
            let group_fallback_summary: Vec<Value> = groups
                .iter()
                .map(|g| {
                    json!({
                        "group_id": g.id,
                        "group_name": g.name,
                        "primary_count": g.primary_member_ids().len(),
                        "fallback_count": g.fallback_member_node_ids.len(),
                        "in_fallback_mode": g.is_active_in_fallback_mode_with_nodes(&enabled_node_ids),
                    })
                })
                .collect();
            let out = json!({
                "ok": true,
                "count": groups.len(),
                "groups": groups,
                "group_fallback_summary": group_fallback_summary,
            });
            emit_output(as_json, &out, &format!("Listed {} multi-group(s).", groups.len()))
        }

        GroupCommand::Create(args) => {
            let (out, human) = execute_group_create(paths, args)?;
            emit_output(as_json, &out, &human)
        }

        GroupCommand::Members(args) => {
            let (out, human) = execute_group_members(paths, args)?;
            emit_output(as_json, &out, &human)
        }

        GroupCommand::Switch { group_id, node } => {
            let db = open_storage(paths)?;
            let GroupSwitchPlan {
                group,
                all_groups,
                nodes,
                relays,
                previous_node_id: prev,
                active_node_id: next_id,
            } = select_and_persist_group_switch(&db, &group_id, node.as_deref())?;
            drop(db);
            let supports_select_controller = matches!(
                group.mode,
                MultiGroupMode::StickyBest
                    | MultiGroupMode::ConditionalPool
                    | MultiGroupMode::Manual
            );
            let force_close_old = matches!(group.switch_mode, SwitchMode::ForceCloseOld);
            let (controller_switched, closed_connections) = if supports_select_controller {
                let (compiled_group_name, compiled_node_name) = resolve_compiled_switch_targets(
                    paths,
                    &group,
                    &all_groups,
                    &nodes,
                    &relays,
                    &next_id,
                );
                match compiled_node_name.as_deref() {
                    Some(name) => {
                        try_switch_live_controller_group_proxy(
                            paths,
                            &compiled_group_name,
                            name,
                            force_close_old,
                        )
                        .await
                    }
                    None => (false, 0),
                }
            } else {
                (false, 0)
            };
            let live_reload_signaled =
                signal_config_reload_for_data_dir(&paths.root_data_dir);
            let out = json!({
                "ok": true,
                "group_id": group_id,
                "previous_node_id": prev,
                "active_node_id": next_id,
                "controller_switched": controller_switched,
                "closed_connections": closed_connections,
                "live_reload_signaled": live_reload_signaled,
            });
            emit_output(
                as_json,
                &out,
                &format!("Switched group `{group_id}` to `{next_id}`."),
            )
        }

        GroupCommand::Policy(args) => {
            let (out, human) = execute_group_policy(paths, args)?;
            emit_output(as_json, &out, &human)
        }

        GroupCommand::Eval { group_id } => {
            let (out, human) = build_group_eval_payload(paths, &group_id)?;
            emit_output(as_json, &out, &human)
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ResolvedProbeTargets {
    pub nodes: Vec<ProxyNode>,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub untested_only: bool,
    pub skipped_tested_count: usize,
}

/// Resolve candidate nodes for `catcloud probe run`, supporting `--node`, `--group` (by ID or
/// exact name, covering static members and conditional dynamic pools), and `--untested-only`.
pub(super) fn resolve_probe_run_targets(
    db: &Storage,
    node: Option<&str>,
    group: Option<&str>,
    untested_only: bool,
) -> Result<ResolvedProbeTargets> {
    if node.is_some() && group.is_some() {
        anyhow::bail!("--node and --group cannot be used together");
    }

    let node_arg = match node {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                anyhow::bail!("--node cannot be empty");
            }
            Some(trimmed)
        }
        None => None,
    };
    let group_arg = match group {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                anyhow::bail!("--group cannot be empty");
            }
            Some(trimmed)
        }
        None => None,
    };

    let (mut candidates, group_id, group_name) = if let Some(id) = node_arg {
        let found = db
            .get_node(id)?
            .with_context(|| format!("node `{id}` not found"))?;
        (vec![found], None, None)
    } else if let Some(group_ref) = group_arg {
        let target_group = match db.get_multi_group(group_ref)? {
            Some(g) => g,
            None => {
                let matches: Vec<MultiGroup> = db
                    .list_multi_groups()?
                    .into_iter()
                    .filter(|g| g.name.trim() == group_ref)
                    .collect();
                match matches.len() {
                    0 => anyhow::bail!("multi-group `{group_ref}` not found"),
                    1 => matches.into_iter().next().unwrap(),
                    _ => {
                        let ids: Vec<String> = matches.iter().map(|g| g.id.clone()).collect();
                        anyhow::bail!(
                            "multiple multi-groups named `{group_ref}` found; specify --group by ID ({})",
                            ids.join(", ")
                        );
                    }
                }
            }
        };

        let all_nodes = db.list_nodes()?;
        let enabled_by_id: HashMap<&str, &ProxyNode> = all_nodes
            .iter()
            .filter(|n| n.enabled)
            .map(|n| (n.id.as_str(), n))
            .collect();
        let trimmed_member_ids: Vec<&str> = target_group
            .member_node_ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();

        // Mirror `evaluate_group_candidates` pool membership rules verbatim:
        // - Non-empty member list restricts the base pool (ordered & deduplicated), intersected
        //   with `dynamic_filter` whenever present.
        // - Empty member list evaluates `dynamic_filter` across enabled nodes for all group modes,
        //   or falls back to all enabled nodes only for unfiltered ConditionalPool groups.
        let base_nodes: Vec<ProxyNode> = if !trimmed_member_ids.is_empty() {
            let mut seen = HashSet::new();
            let mut ordered = Vec::with_capacity(trimmed_member_ids.len());
            for mid in trimmed_member_ids {
                if seen.insert(mid) {
                    if let Some(n) = enabled_by_id.get(mid) {
                        ordered.push((*n).clone());
                    }
                }
            }
            ordered
        } else if target_group.mode != MultiGroupMode::Manual
            && (target_group.dynamic_filter.is_some()
                || target_group.mode == MultiGroupMode::ConditionalPool)
        {
            all_nodes.into_iter().filter(|n| n.enabled).collect()
        } else {
            Vec::new()
        };

        let group_nodes: Vec<ProxyNode> = if target_group.mode != MultiGroupMode::Manual {
            if let Some(ref filter) = target_group.dynamic_filter {
                if base_nodes.is_empty() {
                    Vec::new()
                } else {
                    let ids: Vec<String> = base_nodes.iter().map(|n| n.id.clone()).collect();
                    let snaps = db.get_probe_snapshots_batch(
                        &ids,
                        target_group.primary_probe_id.as_deref(),
                    )?;
                    let primary_probe = target_group.primary_probe_id.as_deref();
                    let mut matched = Vec::with_capacity(base_nodes.len());
                    for n in base_nodes {
                        if evaluate_dynamic_filter_for_probe(
                            &n,
                            snaps.get(&n.id),
                            filter,
                            primary_probe,
                        )? {
                            matched.push(n);
                        }
                    }
                    matched
                }
            } else {
                base_nodes
            }
        } else {
            base_nodes
        };

        (
            group_nodes,
            Some(target_group.id),
            Some(target_group.name),
        )
    } else {
        let enabled_nodes: Vec<ProxyNode> = db
            .list_nodes()?
            .into_iter()
            .filter(|n| n.enabled)
            .collect();
        (enabled_nodes, None, None)
    };

    let mut skipped_tested_count = 0usize;
    if untested_only && !candidates.is_empty() {
        let ids: Vec<String> = candidates.iter().map(|n| n.id.clone()).collect();
        let existing_snaps = db.get_probe_snapshots_batch(&ids, None)?;
        let before = candidates.len();
        candidates.retain(|n| !existing_snaps.contains_key(&n.id));
        skipped_tested_count = before.saturating_sub(candidates.len());
    }

    Ok(ResolvedProbeTargets {
        nodes: candidates,
        group_id,
        group_name,
        untested_only,
        skipped_tested_count,
    })
}

pub(super) fn build_probe_run_dry_run_payload(
    tier: &str,
    node_count: usize,
    probe_ids: &[String],
    plan: &Value,
    bin_res: &BinaryResolution,
    reveal_secrets: bool,
) -> (Value, String) {
    let display_binary_path = bin_res
        .path
        .as_ref()
        .map(|p| format_path_with_reveal(p, reveal_secrets));
    let display_candidates = format_paths_with_reveal(&bin_res.checked_candidates, reveal_secrets);
    let out = json!({
        "ok": true,
        "sanitized": !reveal_secrets,
        "dry_run": true,
        "executed": false,
        "tier": tier,
        "binary_found": bin_res.found,
        "binary_path": display_binary_path,
        "checked_candidates": display_candidates,
        "node_count": node_count,
        "probe_count": probe_ids.len(),
        "probes": probe_ids,
        "plan": plan,
    });
    let human = format!(
        "Prepared isolated probe plan (dry-run, {tier} tier): {} probe(s) x {node_count} node(s).",
        probe_ids.len()
    );
    (out, human)
}

pub(super) fn build_probe_run_missing_binary_payload(
    tier: &str,
    node_count: usize,
    probe_ids: &[String],
    plan: &Value,
    bin_res: &BinaryResolution,
    reveal_secrets: bool,
) -> (Value, String) {
    let display_candidates = format_paths_with_reveal(&bin_res.checked_candidates, reveal_secrets);
    let display_guidance = bin_res.download_guidance.as_ref().map(|g| {
        if reveal_secrets {
            g.clone()
        } else {
            redact_download_guidance(g)
        }
    });
    let out = json!({
        "ok": false,
        "sanitized": !reveal_secrets,
        "dry_run": false,
        "executed": false,
        "reason": "mihomo binary not found",
        "tier": tier,
        "node_count": node_count,
        "probe_count": probe_ids.len(),
        "probes": probe_ids,
        "plan": plan,
        "checked_candidates": display_candidates,
        "download_guidance": display_guidance,
    });
    let human = match &display_guidance {
        Some(g) => format!(
            "Probe execution skipped: Mihomo binary not found. {}",
            g.instructions
        ),
        None => "Probe execution skipped: Mihomo binary not found.".to_string(),
    };
    (out, human)
}

fn resolve_group_formula_preset(
    preset: Option<&str>,
    formula: Option<String>,
) -> Result<Option<String>> {
    if preset.is_some() && formula.is_some() {
        anyhow::bail!("--preset 与 --formula 不能同时指定，请二选一");
    }
    if let Some(raw_preset) = preset {
        let resolved = match raw_preset.trim().to_ascii_lowercase().as_str() {
            "cheap_first" | "cheap-first" | "data_saver" | "data-saver" | "cheap" => {
                DEFAULT_CHEAP_FIRST_FORMULA
            }
            "cost_effective" | "cost-effective" | "balanced" => DEFAULT_COST_EFFECTIVE_FORMULA,
            "max_perf" | "max-perf" | "performance" => DEFAULT_MAX_PERF_FORMULA,
            other => anyhow::bail!(
                "不支持的评分预设「{other}」，可选：cheap_first（省流便宜优先）| cost_effective（性价比均衡）| max_perf（纯性能最快）"
            ),
        };
        return Ok(Some(resolved.to_string()));
    }
    if let Some(expr) = formula {
        validate_formula(&expr)?;
        return Ok(Some(expr));
    }
    Ok(None)
}

pub(super) fn execute_group_create(paths: &AppPaths, args: GroupCreateArgs) -> Result<(Value, String)> {
    if args.clear_fallback_nodes && args.fallback_nodes.is_some() {
        anyhow::bail!("--clear-fallback-nodes 与 --fallback-nodes 不能同时指定");
    }
    for gate in &args.hard_gate {
        validate_formula(gate)?;
    }
    let resolved_formula = resolve_group_formula_preset(args.preset.as_deref(), args.formula)?;

    let parsed_mode = args
        .mode
        .as_deref()
        .map(parse_group_mode)
        .transpose()?;
    let parsed_fallback = args
        .fallback
        .as_deref()
        .map(parse_fallback_policy)
        .transpose()?;
    let parsed_switch_mode = args
        .switch_mode
        .as_deref()
        .map(parse_switch_mode)
        .transpose()?;
    let default_formula = resolved_formula
        .clone()
        .unwrap_or_else(|| DEFAULT_COST_EFFECTIVE_FORMULA.to_string());
    validate_formula(&default_formula)?;

    let db = open_storage(paths)?;
    let (group, created, old_name) = db.with_savepoint("cli_group_create", |_| {
        let existing = db.get_multi_group(&args.id)?;
        let created = existing.is_none();
        let old_name: Option<String> = existing.as_ref().map(|g| g.name.clone());

        let group = if let Some(mut existing_group) = existing {
            if let Some(ref name) = args.name {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    existing_group.name = trimmed.to_string();
                }
            }
            if let Some(ref mode) = parsed_mode {
                existing_group.mode = mode.clone();
            }
            if let Some(ref formula) = resolved_formula {
                existing_group.formula_expr = formula.clone();
            }
            if let Some(ref fb) = parsed_fallback {
                existing_group.fallback_policy = fb.clone();
            }
            if let Some(ref sw) = parsed_switch_mode {
                existing_group.switch_mode = sw.clone();
            }
            if let Some(ref nodes_csv) = args.nodes {
                existing_group.member_node_ids = parse_csv_ids(Some(nodes_csv));
                if let Some(ref active) = existing_group.active_node_id {
                    if !existing_group.member_node_ids.iter().any(|id| id == active) {
                        existing_group.active_node_id = None;
                    }
                }
                existing_group.normalize_fallback_members();
            }
            if args.clear_fallback_nodes {
                existing_group.fallback_member_node_ids.clear();
            } else if let Some(ref fb_csv) = args.fallback_nodes {
                let fb_ids = parse_csv_ids(Some(fb_csv));
                for fid in &fb_ids {
                    if !existing_group.member_node_ids.iter().any(|id| id == fid) {
                        existing_group.member_node_ids.push(fid.clone());
                    }
                }
                existing_group.fallback_member_node_ids = fb_ids;
                existing_group.normalize_fallback_members();
            }
            if let Some(indep) = args.independent_routing {
                existing_group.independent_routing = indep;
            }
            if !args.hard_gate.is_empty() {
                existing_group.hard_gates = args.hard_gate.clone();
            }
            if let Some(ref raw_rules) = args.match_rules {
                existing_group.match_rules = parse_group_match_rules_arg(raw_rules);
            }
            if !args.add_match_rule.is_empty() {
                let mut seen: HashSet<String> = existing_group.match_rules.iter().cloned().collect();
                for raw in &args.add_match_rule {
                    for rule in parse_group_match_rules_arg(raw) {
                        if seen.insert(rule.clone()) {
                            existing_group.match_rules.push(rule);
                        }
                    }
                }
            }
            existing_group
        } else {
            let name = args
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| args.id.clone());
            let mode = parsed_mode.clone().unwrap_or(MultiGroupMode::StickyBest);
            let fallback_policy = parsed_fallback
                .clone()
                .unwrap_or(FallbackPolicy::DegradeBestWarn);
            let switch_mode = parsed_switch_mode
                .clone()
                .unwrap_or(SwitchMode::ForceCloseOld);
            let mut member_node_ids = parse_csv_ids(args.nodes.as_deref());
            let fallback_member_node_ids = if args.clear_fallback_nodes {
                Vec::new()
            } else {
                parse_csv_ids(args.fallback_nodes.as_deref())
            };
            for fid in &fallback_member_node_ids {
                if !member_node_ids.iter().any(|id| id == fid) {
                    member_node_ids.push(fid.clone());
                }
            }
            let mut match_rules: Vec<String> = args
                .match_rules
                .as_deref()
                .map(parse_group_match_rules_arg)
                .unwrap_or_default();
            if !args.add_match_rule.is_empty() {
                let mut seen: HashSet<String> = match_rules.iter().cloned().collect();
                for raw in &args.add_match_rule {
                    for rule in parse_group_match_rules_arg(raw) {
                        if seen.insert(rule.clone()) {
                            match_rules.push(rule);
                        }
                    }
                }
            }
            let mut created_group = MultiGroup {
                id: args.id.clone(),
                name,
                mode,
                match_rules,
                member_node_ids,
                fallback_member_node_ids,
                hard_gates: args.hard_gate.clone(),
                formula_expr: default_formula.clone(),
                fallback_policy,
                switch_mode,
                independent_routing: args.independent_routing.unwrap_or(false),
                ..MultiGroup::default()
            };
            created_group.normalize_fallback_members();
            created_group
        };

        db.upsert_multi_group_checked_with_backfill_scope(&group, Some(&HashSet::new()))?;
        Ok((group, created, old_name))
    })?;
    drop(db);

    let mut cascaded_global_rules = 0usize;
    if let Some(prev_name) = old_name.as_deref() {
        let prev_trimmed = prev_name.trim();
        let next_trimmed = group.name.trim();
        if !prev_trimmed.is_empty() && !next_trimmed.is_empty() && prev_trimmed != next_trimmed {
            let mut cfg = config::load_or_default(paths)?;
            cascaded_global_rules = cascade_group_name_change_in_global_rules(
                &mut cfg,
                prev_trimmed,
                Some(next_trimmed),
            );
            if cascaded_global_rules > 0 {
                config::save_preserving_disk_preaccel_locked(paths, &mut cfg)?;
            }
        }
    }

    let live_reload_signaled = signal_config_reload_for_data_dir(&paths.root_data_dir);
    let out = json!({
        "ok": true,
        "created": created,
        "updated": !created,
        "group": group,
        "cascaded_global_rules": cascaded_global_rules,
        "live_reload_signaled": live_reload_signaled,
    });
    let verb = if created { "Created" } else { "Updated" };
    Ok((out, format!("{verb} multi-group `{}`.", args.id)))
}

pub(super) fn execute_group_members(paths: &AppPaths, args: GroupMembersArgs) -> Result<(Value, String)> {
    let action_norm = args.action.trim().to_ascii_lowercase();
    let parsed_nodes = parse_csv_ids(args.nodes.as_deref());
    if args.clear {
        if action_norm != "set" {
            anyhow::bail!("--clear is only supported with `group members set`");
        }
        if !parsed_nodes.is_empty() {
            anyhow::bail!("--clear cannot be combined with non-empty --nodes");
        }
    } else if args.nodes.is_none() {
        anyhow::bail!("--nodes is required unless --clear is specified");
    }
    let target_ids = if args.clear { Vec::new() } else { parsed_nodes };

    let db = open_storage(paths)?;
    let (group, added, removed, members_mutated, in_fallback_mode) =
        db.with_savepoint("cli_group_members", |_| {
            let mut group = db.get_multi_group(&args.id)?.ok_or_else(|| {
                CatError::NotFound(format!("multi-group `{}` not found", args.id))
            })?;
            let mut added: Vec<String> = Vec::new();
            let mut removed: Vec<String> = Vec::new();
            let members_mutated;

            if args.fallback {
                let prev_member_count = group.member_node_ids.len();
                match action_norm.as_str() {
                    "add" => {
                        if target_ids.is_empty() {
                            return Err(CatError::Validation(
                                "--nodes must specify at least one node ID for `add --fallback`"
                                    .to_string(),
                            ));
                        }
                        let mut existing_members: HashSet<String> =
                            group.member_node_ids.iter().cloned().collect();
                        let mut existing_fb: HashSet<String> =
                            group.fallback_member_node_ids.iter().cloned().collect();
                        for nid in &target_ids {
                            if existing_members.insert(nid.clone()) {
                                group.member_node_ids.push(nid.clone());
                            }
                            if existing_fb.insert(nid.clone()) {
                                group.fallback_member_node_ids.push(nid.clone());
                                added.push(nid.clone());
                            }
                        }
                    }
                    "remove" => {
                        if target_ids.is_empty() {
                            return Err(CatError::Validation(
                                "--nodes must specify at least one node ID for `remove --fallback`"
                                    .to_string(),
                            ));
                        }
                        // Only demote out of fallback seats (promote back to primary) without
                        // removing the node from `member_node_ids`.
                        let remove_set: HashSet<&str> =
                            target_ids.iter().map(String::as_str).collect();
                        let mut kept = Vec::with_capacity(group.fallback_member_node_ids.len());
                        for nid in group.fallback_member_node_ids.drain(..) {
                            if remove_set.contains(nid.as_str()) {
                                removed.push(nid);
                            } else {
                                kept.push(nid);
                            }
                        }
                        group.fallback_member_node_ids = kept;
                    }
                    "set" => {
                        let mut existing_members: HashSet<String> =
                            group.member_node_ids.iter().cloned().collect();
                        for nid in &target_ids {
                            if existing_members.insert(nid.clone()) {
                                group.member_node_ids.push(nid.clone());
                            }
                        }
                        let old_fb: HashSet<String> =
                            group.fallback_member_node_ids.iter().cloned().collect();
                        let new_fb: HashSet<&str> = target_ids.iter().map(String::as_str).collect();
                        for nid in &target_ids {
                            if !old_fb.contains(nid) {
                                added.push(nid.clone());
                            }
                        }
                        for nid in &group.fallback_member_node_ids {
                            if !new_fb.contains(nid.as_str()) {
                                removed.push(nid.clone());
                            }
                        }
                        group.fallback_member_node_ids = target_ids.clone();
                    }
                    other => {
                        return Err(CatError::Validation(format!(
                            "unsupported members action `{other}` (use add|remove|set)"
                        )));
                    }
                }
                group.normalize_fallback_members();
                members_mutated = group.member_node_ids.len() != prev_member_count;
                if members_mutated {
                    db.upsert_multi_group_checked_with_backfill_scope(
                        &group,
                        Some(&HashSet::new()),
                    )?;
                } else {
                    group = db
                        .update_multi_group_fallback_members(
                            &group.id,
                            &group.fallback_member_node_ids,
                        )?
                        .ok_or_else(|| {
                            CatError::NotFound(format!("multi-group `{}` not found", group.id))
                        })?;
                }
            } else {
                members_mutated = true;
                match action_norm.as_str() {
                    "add" => {
                        if target_ids.is_empty() {
                            return Err(CatError::Validation(
                                "--nodes must specify at least one node ID for `add`".to_string(),
                            ));
                        }
                        let mut existing_set: HashSet<String> =
                            group.member_node_ids.iter().cloned().collect();
                        for nid in &target_ids {
                            if existing_set.insert(nid.clone()) {
                                group.member_node_ids.push(nid.clone());
                                added.push(nid.clone());
                            }
                        }
                    }
                    "remove" => {
                        if target_ids.is_empty() {
                            return Err(CatError::Validation(
                                "--nodes must specify at least one node ID for `remove`"
                                    .to_string(),
                            ));
                        }
                        let remove_set: HashSet<&str> =
                            target_ids.iter().map(String::as_str).collect();
                        let mut kept = Vec::with_capacity(group.member_node_ids.len());
                        for nid in group.member_node_ids.drain(..) {
                            if remove_set.contains(nid.as_str()) {
                                removed.push(nid);
                            } else {
                                kept.push(nid);
                            }
                        }
                        group.member_node_ids = kept;
                    }
                    "set" => {
                        let old_set: HashSet<String> =
                            group.member_node_ids.iter().cloned().collect();
                        let new_set: HashSet<&str> =
                            target_ids.iter().map(String::as_str).collect();
                        for nid in &target_ids {
                            if !old_set.contains(nid) {
                                added.push(nid.clone());
                            }
                        }
                        for nid in &group.member_node_ids {
                            if !new_set.contains(nid.as_str()) {
                                removed.push(nid.clone());
                            }
                        }
                        group.member_node_ids = target_ids.clone();
                    }
                    other => {
                        return Err(CatError::Validation(format!(
                            "unsupported members action `{other}` (use add|remove|set)"
                        )));
                    }
                }

                if let Some(ref active) = group.active_node_id {
                    if !group.member_node_ids.iter().any(|id| id == active) {
                        group.active_node_id = None;
                    }
                }
                group.normalize_fallback_members();
                db.upsert_multi_group_checked_with_backfill_scope(&group, Some(&HashSet::new()))?;
            }

            let nodes = db.list_nodes()?;
            let enabled_node_ids: HashSet<&str> = nodes
                .iter()
                .filter(|n| n.enabled)
                .map(|n| n.id.as_str())
                .collect();
            let in_fallback_mode = group.is_active_in_fallback_mode_with_nodes(&enabled_node_ids);
            Ok((group, added, removed, members_mutated, in_fallback_mode))
        })?;

    drop(db);
    // Role-only fallback edits do not alter Mihomo proxy group membership; still signal reload
    // when members were added/removed so desktop picks up new core topology immediately.
    let live_reload_signaled = if members_mutated {
        signal_config_reload_for_data_dir(&paths.root_data_dir)
    } else {
        false
    };
    let primary_member_ids = group.primary_member_ids();
    let out = json!({
        "ok": true,
        "group_id": &group.id,
        "action": action_norm,
        "fallback_mode": args.fallback,
        "added": added,
        "removed": removed,
        "member_count": group.member_node_ids.len(),
        "primary_count": primary_member_ids.len(),
        "fallback_count": group.fallback_member_node_ids.len(),
        "in_fallback_mode": in_fallback_mode,
        "active_node_id": &group.active_node_id,
        "member_node_ids": &group.member_node_ids,
        "primary_member_ids": &primary_member_ids,
        "fallback_member_node_ids": &group.fallback_member_node_ids,
        "live_reload_signaled": live_reload_signaled,
    });
    let human = if args.fallback {
        format!(
            "Updated fallback seats of group `{}` (action={}, added={}, removed={}, primary_count={}, fallback_count={}).",
            group.id,
            action_norm,
            out["added"].as_array().map(|a| a.len()).unwrap_or(0),
            out["removed"].as_array().map(|a| a.len()).unwrap_or(0),
            primary_member_ids.len(),
            group.fallback_member_node_ids.len()
        )
    } else {
        format!(
            "Updated members of group `{}` (action={}, added={}, removed={}, member_count={}, fallback_count={}).",
            group.id,
            action_norm,
            out["added"].as_array().map(|a| a.len()).unwrap_or(0),
            out["removed"].as_array().map(|a| a.len()).unwrap_or(0),
            group.member_node_ids.len(),
            group.fallback_member_node_ids.len()
        )
    };
    Ok((out, human))
}

pub(super) fn execute_group_policy(paths: &AppPaths, args: GroupPolicyArgs) -> Result<(Value, String)> {
    let resolved_formula = resolve_group_formula_preset(args.preset.as_deref(), args.formula)?;
    let db = open_storage(paths)?;
    let mut group = db
        .get_multi_group(&args.group_id)?
        .with_context(|| format!("multi-group `{}` not found", args.group_id))?;
    if let Some(expr) = resolved_formula {
        group.formula_expr = expr;
    }
    if let Some(fb) = args.fallback {
        group.fallback_policy = parse_fallback_policy(&fb)?;
    }
    if let Some(sw) = args.switch_mode {
        group.switch_mode = parse_switch_mode(&sw)?;
    }
    if !args.hard_gate.is_empty() {
        for g in &args.hard_gate {
            validate_formula(g)?;
        }
        group.hard_gates = args.hard_gate;
    }
    if args.clear_match_rules {
        group.match_rules.clear();
    }
    if let Some(raw_rules) = args.match_rules {
        group.match_rules = parse_group_match_rules_arg(&raw_rules);
    }
    if !args.add_match_rule.is_empty() {
        let mut seen: HashSet<String> = group.match_rules.iter().cloned().collect();
        for raw in args.add_match_rule {
            for rule in parse_group_match_rules_arg(&raw) {
                if seen.insert(rule.clone()) {
                    group.match_rules.push(rule);
                }
            }
        }
    }
    if let Some(indep) = args.independent_routing {
        group.independent_routing = indep;
    }
    db.upsert_multi_group_checked_with_backfill_scope(&group, Some(&HashSet::new()))?;
    drop(db);
    let live_reload_signaled = signal_config_reload_for_data_dir(&paths.root_data_dir);
    let out = json!({
        "ok": true,
        "group": group,
        "live_reload_signaled": live_reload_signaled,
    });
    Ok((
        out,
        format!("Updated policy for multi-group `{}`.", args.group_id),
    ))
}

/// Maximum age (seconds) for a stateless runtime `degraded`/`probation` entry in
/// `watchdog-state.json` (matching the 2-hour runtime memory instability decay window) before
/// `cli group eval` treats it as expired historical state.
const GROUP_EVAL_RUNTIME_DEGRADED_MAX_AGE_SECS: u64 = 2 * 3600;
const GROUP_EVAL_MAX_COOLDOWN_ENTRIES: usize = 256;
const GROUP_EVAL_MAX_FUTURE_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone)]
struct ActiveRuntimeCooldownInfo {
    stage: String,
    cooldown_remaining_sec: u64,
    snapshot_remaining_sec: u64,
    reason: String,
}

#[derive(Debug, Clone)]
struct RuntimeCooldownOverlay {
    snapshot_updated_at: String,
    snapshot_age_sec: u64,
    clock_skew: bool,
    active_by_node_id: HashMap<String, ActiveRuntimeCooldownInfo>,
}

fn runtime_stage_severity(stage: &str) -> u8 {
    match stage.trim().to_ascii_lowercase().as_str() {
        "storm_cooldown" | "l1_stall_cooldown" => 5,
        "cooldown" => 4,
        s if s.starts_with("cooldown_s") => 4,
        "probation" => 3,
        "degraded" => 2,
        "recovery_pending" => 1,
        _ => 0,
    }
}

fn is_stateless_runtime_cooling_stage(stage: &str) -> bool {
    matches!(
        stage.trim().to_ascii_lowercase().as_str(),
        "degraded" | "probation" | "recovery_pending"
    )
}

fn build_runtime_cooldown_overlay(
    snapshot: Option<&WatchdogStateSnapshot>,
    now: DateTime<Utc>,
) -> Option<RuntimeCooldownOverlay> {
    let snap = snapshot?;
    let updated_raw = snap.updated_at.trim();
    if updated_raw.is_empty() {
        return None;
    }
    let updated_at = DateTime::parse_from_rfc3339(updated_raw)
        .ok()?
        .with_timezone(&Utc);
    let raw_delta_sec = now.signed_duration_since(updated_at).num_seconds();
    if raw_delta_sec < -GROUP_EVAL_MAX_FUTURE_SKEW_SECS {
        return Some(RuntimeCooldownOverlay {
            snapshot_updated_at: updated_raw.to_string(),
            snapshot_age_sec: 0,
            clock_skew: true,
            active_by_node_id: HashMap::new(),
        });
    }
    let snapshot_age_sec = raw_delta_sec.max(0) as u64;

    let mut active_by_node_id: HashMap<String, ActiveRuntimeCooldownInfo> = HashMap::new();
    for entry in snap.cooldown_nodes.iter().take(GROUP_EVAL_MAX_COOLDOWN_ENTRIES) {
        let node_id = entry.node_id.trim();
        if node_id.is_empty() {
            continue;
        }
        let stage = entry.stage.trim();
        let effective_remaining = if entry.cooldown_remaining_sec > 0 {
            let rem = entry.cooldown_remaining_sec.saturating_sub(snapshot_age_sec);
            if rem == 0 {
                continue;
            }
            rem
        } else {
            if !is_stateless_runtime_cooling_stage(stage)
                || snapshot_age_sec > GROUP_EVAL_RUNTIME_DEGRADED_MAX_AGE_SECS
            {
                continue;
            }
            0
        };
        let candidate = ActiveRuntimeCooldownInfo {
            stage: stage.to_string(),
            cooldown_remaining_sec: effective_remaining,
            snapshot_remaining_sec: entry.cooldown_remaining_sec,
            reason: entry.reason.clone(),
        };
        let replace = match active_by_node_id.get(node_id) {
            None => true,
            Some(prev) => {
                (
                    candidate.cooldown_remaining_sec,
                    runtime_stage_severity(&candidate.stage),
                ) > (
                    prev.cooldown_remaining_sec,
                    runtime_stage_severity(&prev.stage),
                )
            }
        };
        if replace {
            active_by_node_id.insert(node_id.to_string(), candidate);
        }
    }

    Some(RuntimeCooldownOverlay {
        snapshot_updated_at: updated_raw.to_string(),
        snapshot_age_sec,
        clock_skew: false,
        active_by_node_id,
    })
}

fn annotate_single_eval_object(
    obj: &mut serde_json::Map<String, Value>,
    overlay: &RuntimeCooldownOverlay,
    annotated_node_ids: &mut HashSet<String>,
) {
    let Some(nid) = obj
        .get("node_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .map(ToString::to_string)
    else {
        return;
    };
    if let Some(info) = overlay.active_by_node_id.get(&nid) {
        annotated_node_ids.insert(nid);
        obj.insert("runtime_cooling".to_string(), json!(true));
        obj.insert("runtime_stage".to_string(), json!(info.stage));
        obj.insert(
            "runtime_cooldown_remaining_sec".to_string(),
            json!(info.cooldown_remaining_sec),
        );
        obj.insert("runtime_cooldown_reason".to_string(), json!(info.reason));
    }
}

fn annotate_eval_candidates_with_runtime_cooldown(
    eval_obj: &mut Value,
    overlay: &RuntimeCooldownOverlay,
) -> usize {
    if overlay.active_by_node_id.is_empty() {
        return 0;
    }
    let mut annotated_node_ids: HashSet<String> = HashSet::new();
    if let Some(active_obj) = eval_obj
        .get_mut("active_assessment")
        .and_then(Value::as_object_mut)
    {
        annotate_single_eval_object(active_obj, overlay, &mut annotated_node_ids);
    }
    for field in ["gate_passed", "healthy_candidates", "gate_rejected"] {
        if let Some(arr) = eval_obj.get_mut(field).and_then(Value::as_array_mut) {
            for item in arr {
                if let Some(obj) = item.as_object_mut() {
                    annotate_single_eval_object(obj, overlay, &mut annotated_node_ids);
                }
            }
        }
    }
    annotated_node_ids.len()
}

pub(super) fn build_group_eval_payload(paths: &AppPaths, group_id: &str) -> Result<(Value, String)> {
    build_group_eval_payload_at(paths, group_id, Utc::now())
}

fn build_group_eval_payload_at(
    paths: &AppPaths,
    group_id: &str,
    now_utc: DateTime<Utc>,
) -> Result<(Value, String)> {
    let db = open_storage(paths)?;
    let group = db
        .get_multi_group(group_id)?
        .with_context(|| format!("multi-group `{group_id}` not found"))?;
    let nodes = db.list_nodes()?;
    let subs = db.list_subscriptions()?;
    let all_groups = db.list_multi_groups()?;
    let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let snaps = db.get_probe_snapshots_batch(&ids, group.primary_probe_id.as_deref())?;
    let eval_report = evaluate_group_candidates_with_runtime_and_subs_and_groups(
        &group,
        &nodes,
        &snaps,
        None,
        Instant::now(),
        Some(&subs),
        Some(&nodes),
        Some(&all_groups),
        now_utc,
    )?;
    let mut mem = ArbiterGroupMemory::default();
    let decision = decide_group_action_with_context(
        &group,
        Some(&all_groups),
        Some(&subs),
        &nodes,
        &snaps,
        None,
        &mut mem,
        now_utc.timestamp(),
    )?;
    let watchdog_snapshot = read_watchdog_state_snapshot(&paths.root_data_dir);
    let runtime_overlay = build_runtime_cooldown_overlay(watchdog_snapshot.as_ref(), now_utc);
    let mut eval_val = serde_json::to_value(&eval_report)?;
    let annotated_in_group = runtime_overlay
        .as_ref()
        .map(|overlay| annotate_eval_candidates_with_runtime_cooldown(&mut eval_val, overlay))
        .unwrap_or(0);
    let decision_target_id = decision.target_node_id.as_deref();
    let runtime_overlay_json = runtime_overlay.as_ref().map(|overlay| {
        let active_nodes: serde_json::Map<String, Value> = overlay
            .active_by_node_id
            .iter()
            .map(|(nid, info)| {
                (
                    nid.clone(),
                    json!({
                        "stage": info.stage,
                        "cooldown_remaining_sec": info.cooldown_remaining_sec,
                        "snapshot_remaining_sec": info.snapshot_remaining_sec,
                        "reason": info.reason,
                    }),
                )
            })
            .collect();
        let decision_target_info =
            decision_target_id.and_then(|tid| overlay.active_by_node_id.get(tid));
        json!({
            "snapshot_updated_at": overlay.snapshot_updated_at,
            "snapshot_age_sec": overlay.snapshot_age_sec,
            "clock_skew": overlay.clock_skew,
            "active_cooldown_count": overlay.active_by_node_id.len(),
            "active_in_group_count": annotated_in_group,
            "decision_target_cooling": decision_target_info.is_some(),
            "decision_target_stage": decision_target_info.map(|info| info.stage.as_str()),
            "active_nodes": active_nodes,
        })
    });
    let enabled_node_ids: HashSet<&str> = nodes
        .iter()
        .filter(|n| n.enabled)
        .map(|n| n.id.as_str())
        .collect();
    let primary_member_ids = group.primary_member_ids();
    let in_fallback_mode = group.is_active_in_fallback_mode_with_nodes(&enabled_node_ids);
    let mut out = json!({
        "ok": true,
        "sanitized": true,
        "evaluation_mode": "offline_dry_run",
        "primary_member_ids": &primary_member_ids,
        "fallback_member_node_ids": &group.fallback_member_node_ids,
        "in_fallback_mode": in_fallback_mode,
        "evaluation": eval_val,
        "decision": decision,
        "runtime_cooldown_overlay": runtime_overlay_json,
        "watchdog_snapshot": watchdog_snapshot,
    });
    sanitize_json_value(&mut out);
    let gate_passed_count = out["evaluation"]["gate_passed"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    let human = if annotated_in_group > 0 {
        format!(
            "Evaluated group `{group_id}` (offline_dry_run): {gate_passed_count} gate-passed candidate(s) ranked; {annotated_in_group} candidate(s) in active runtime watchdog cooldown/degraded state."
        )
    } else {
        format!(
            "Evaluated group `{group_id}` (offline_dry_run): {gate_passed_count} gate-passed candidate(s) ranked."
        )
    };
    Ok((out, human))
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::models::{ChainDialerTarget, SubscriptionRecord};
    use catcloud_core::probe::generate_controller_secret;

    fn make_node(id: &str, server: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: "sub-1".to_string(),
            name: id.to_string(),
            protocol: "anytls".to_string(),
            server: server.to_string(),
            port: 8443,
            enabled: true,
            preaccel_eligible: true,
            ..Default::default()
        }
    }

    fn make_relay(id: &str, server: &str, priority: i32) -> PreAccelRelay {
        PreAccelRelay {
            id: id.to_string(),
            name: id.to_string(),
            server: server.to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            enabled: true,
            priority,
            ..Default::default()
        }
    }

    #[test]
    fn cli_probe_affinity_bucketing_follows_bottom_entry_node_and_excludes_chain_from_direct_retry() {
        let mut hk_entry = make_node("hk-1", "198.51.100.10");
        hk_entry.entry_direct_verified = true;
        let mut tw_landing = make_node("tw-1", "203.0.113.20");
        tw_landing.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-hk".to_string(),
        });
        let plain_us = make_node("us-1", "198.51.100.99");

        let hk_group = MultiGroup {
            id: "g-hk".to_string(),
            name: "香港前置组".to_string(),
            member_node_ids: vec!["hk-1".to_string()],
            active_node_id: Some("hk-1".to_string()),
            ..Default::default()
        };

        let r_default = make_relay("relay-default", "10.0.0.1", 1);
        let r_aff = make_relay("relay-cmcc", "10.0.0.2", 2);
        let relays = vec![r_default, r_aff];

        let mut affinities = HashMap::new();
        affinities.insert(
            "198.51.100.10".to_string(),
            HostRelayAffinity {
                host_key: "198.51.100.10".to_string(),
                relay_ids: vec!["relay-cmcc".to_string()],
                tested_relay_hosts: vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()],
                updated_at: Utc::now().to_rfc3339(),
            },
        );

        let all_nodes = vec![hk_entry, tw_landing.clone(), plain_us.clone()];
        let all_groups = vec![hk_group];

        // Chained landing node is strictly excluded from bare-direct auto retry.
        assert!(!is_cli_node_eligible_for_auto_direct_retry(&tw_landing, true));
        assert!(is_cli_node_eligible_for_auto_direct_retry(&plain_us, true));

        // Probe batch containing only `[tw_landing, plain_us]` must route `tw_landing` into
        // `relay-cmcc` via its bottom entry `hk-1`, without mutating `tw_landing.preaccel_override`.
        let (default_batch, buckets) = partition_probe_batch_by_affinity_with_chain(
            &[tw_landing, plain_us],
            &all_nodes,
            &all_groups,
            true,
            &relays,
            &affinities,
            &HashMap::new(),
        );
        assert_eq!(default_batch.len(), 1);
        assert_eq!(default_batch[0].id, "us-1");
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].0.id, "relay-cmcc");
        assert_eq!(buckets[0].1.len(), 1);
        assert_eq!(buckets[0].1[0].id, "tw-1");
        assert_eq!(
            buckets[0].1[0].preaccel_override, None,
            "chained landing node must NEVER receive preaccel_override = Some(true)"
        );
        assert!(buckets[0].2.contains("hk-1"));

        let base_ctx = IsolatedChainContext {
            extra_nodes: all_nodes,
            extra_groups: all_groups,
        };
        let bucket_ctx = build_affinity_bucket_chain_context(&base_ctx, &buckets[0].2);
        let hk_in_ctx = bucket_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "hk-1")
            .unwrap();
        assert_eq!(hk_in_ctx.preaccel_override, Some(true));
        assert!(!hk_in_ctx.entry_direct_verified);
        let tw_in_ctx = bucket_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "tw-1")
            .unwrap();
        assert_eq!(tw_in_ctx.preaccel_override, None);
    }

    #[test]
    fn cli_probe_legacy_raw_dialer_proxy_resolves_entry_buckets_and_blocks_direct_retry() {
        let mut hk_entry = make_node("hk-1", "198.51.100.10");
        hk_entry.name = "香港前置".to_string();
        hk_entry.entry_direct_verified = true;

        // Legacy hyphen key targeting a multi-group name (`chain_dialer == None`).
        let mut tw_legacy_hyphen = make_node("tw-legacy", "203.0.113.21");
        tw_legacy_hyphen.name = "台湾落地-Legacy".to_string();
        tw_legacy_hyphen.raw_config = json!({
            "name": "台湾落地-Legacy",
            "type": "anytls",
            "server": "203.0.113.21",
            "port": 8443,
            "dialer-proxy": "香港前置组"
        });

        // Legacy underscore alias targeting an upstream node name (`chain_dialer == None`).
        let mut sg_legacy_underscore = make_node("sg-legacy", "203.0.113.22");
        sg_legacy_underscore.name = "新加坡落地-Legacy".to_string();
        sg_legacy_underscore.raw_config = json!({
            "name": "新加坡落地-Legacy",
            "type": "anytls",
            "server": "203.0.113.22",
            "port": 8443,
            "dialer_proxy": "香港前置"
        });

        // Broken/dangling legacy target must fail closed without receiving preaccel_override.
        let mut broken_legacy = make_node("jp-broken", "203.0.113.23");
        broken_legacy.raw_config = json!({
            "name": "jp-broken",
            "type": "anytls",
            "server": "203.0.113.23",
            "port": 8443,
            "dialer-proxy": "不存在的前置"
        });

        // Explicit `DIRECT` in legacy raw_config is NOT a custom chain dialer.
        let mut direct_raw = make_node("us-direct-raw", "198.51.100.88");
        direct_raw.raw_config = json!({
            "name": "us-direct-raw",
            "type": "anytls",
            "server": "198.51.100.88",
            "port": 8443,
            "dialer-proxy": "DIRECT"
        });

        let plain_us = make_node("us-1", "198.51.100.99");

        let hk_group = MultiGroup {
            id: "g-hk".to_string(),
            name: "香港前置组".to_string(),
            member_node_ids: vec!["hk-1".to_string()],
            active_node_id: Some("hk-1".to_string()),
            ..Default::default()
        };

        let all_nodes = vec![
            hk_entry,
            tw_legacy_hyphen.clone(),
            sg_legacy_underscore.clone(),
            broken_legacy.clone(),
            direct_raw.clone(),
            plain_us.clone(),
        ];
        let all_groups = vec![hk_group];

        // 1. `resolve_effective_domestic_entry_node` resolves both legacy hyphen & underscore chains
        //    to the underlying domestic entry node `hk-1`, while broken chains stay fail-closed.
        assert_eq!(
            resolve_effective_domestic_entry_node(&tw_legacy_hyphen, &all_nodes, &all_groups).id,
            "hk-1"
        );
        assert_eq!(
            resolve_effective_domestic_entry_node(&sg_legacy_underscore, &all_nodes, &all_groups)
                .id,
            "hk-1"
        );
        let broken_resolved =
            resolve_effective_domestic_entry_node(&broken_legacy, &all_nodes, &all_groups);
        assert_eq!(broken_resolved.id, "jp-broken");
        assert!(broken_resolved.has_effective_chain_dialer());

        // 2. Auto bare-direct retry strictly excludes every legacy chained landing node while
        //    keeping plain and `dialer-proxy: DIRECT` nodes eligible.
        assert!(!is_cli_node_eligible_for_auto_direct_retry(
            &tw_legacy_hyphen,
            true
        ));
        assert!(!is_cli_node_eligible_for_auto_direct_retry(
            &sg_legacy_underscore,
            true
        ));
        assert!(!is_cli_node_eligible_for_auto_direct_retry(
            &broken_legacy,
            true
        ));
        assert!(is_cli_node_eligible_for_auto_direct_retry(&plain_us, true));
        assert!(is_cli_node_eligible_for_auto_direct_retry(
            &direct_raw,
            true
        ));

        // 3. Affinity bucketing routes both legacy chained landing nodes via `hk-1`'s affinity
        //    relay without EVER mutating `preaccel_override` on the landing nodes themselves.
        let r_default = make_relay("relay-default", "10.0.0.1", 1);
        let r_aff = make_relay("relay-cmcc", "10.0.0.2", 2);
        let relays = vec![r_default, r_aff];

        let mut affinities = HashMap::new();
        affinities.insert(
            "198.51.100.10".to_string(),
            HostRelayAffinity {
                host_key: "198.51.100.10".to_string(),
                relay_ids: vec!["relay-cmcc".to_string()],
                tested_relay_hosts: vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()],
                updated_at: Utc::now().to_rfc3339(),
            },
        );

        let (default_batch, buckets) = partition_probe_batch_by_affinity_with_chain(
            &[
                tw_legacy_hyphen,
                sg_legacy_underscore,
                broken_legacy,
                plain_us,
            ],
            &all_nodes,
            &all_groups,
            true,
            &relays,
            &affinities,
            &HashMap::new(),
        );
        let default_ids: Vec<&str> = default_batch.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(default_ids, vec!["jp-broken", "us-1"]);
        assert_eq!(default_batch[0].preaccel_override, None);

        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].0.id, "relay-cmcc");
        let bucket_ids: Vec<&str> = buckets[0].1.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(bucket_ids, vec!["tw-legacy", "sg-legacy"]);
        for landing in &buckets[0].1 {
            assert_eq!(
                landing.preaccel_override, None,
                "legacy chained landing node `{}` must NEVER receive preaccel_override = Some(true)",
                landing.id
            );
        }
        assert!(buckets[0].2.contains("hk-1"));
        assert!(!buckets[0].2.contains("tw-legacy"));
        assert!(!buckets[0].2.contains("sg-legacy"));

        // 4. `build_affinity_bucket_chain_context` applies override only to non-chained entry
        //    nodes and refuses to mutate legacy chained nodes even if their IDs were passed in.
        let base_ctx = IsolatedChainContext {
            extra_nodes: all_nodes,
            extra_groups: all_groups,
        };
        let mut forced_ids = buckets[0].2.clone();
        forced_ids.insert("tw-legacy".to_string());
        let bucket_ctx = build_affinity_bucket_chain_context(&base_ctx, &forced_ids);
        let hk_in_ctx = bucket_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "hk-1")
            .unwrap();
        assert_eq!(hk_in_ctx.preaccel_override, Some(true));
        assert!(!hk_in_ctx.entry_direct_verified);
        let tw_in_ctx = bucket_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "tw-legacy")
            .unwrap();
        assert_eq!(tw_in_ctx.preaccel_override, None);
    }

    #[test]
    fn cli_group_members_and_create_enforce_chain_cycle_safety() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-cli-group-chain-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        {
            let db = open_storage(&paths).unwrap();
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-1".to_string(),
                name: "Sub 1".to_string(),
                ..Default::default()
            })
            .unwrap();
            let hk = make_node("hk-1", "198.51.100.1");
            let mut tw = make_node("tw-1", "203.0.113.2");
            tw.chain_dialer = Some(ChainDialerTarget::Group {
                group_id: "g-hk".to_string(),
            });
            db.upsert_node(&hk).unwrap();
            db.upsert_node(&tw).unwrap();
            db.upsert_multi_group(&MultiGroup {
                id: "g-hk".to_string(),
                name: "香港前置组".to_string(),
                member_node_ids: vec!["hk-1".to_string()],
                ..Default::default()
            })
            .unwrap();
        }

        // Adding tw-1 into its own relay group g-hk must fail.
        assert!(
            execute_group_members(
                &paths,
                GroupMembersArgs {
                    id: "g-hk".to_string(),
                    action: "add".to_string(),
                    nodes: Some("tw-1".to_string()),
                    clear: false,
                    fallback: false,
                },
            )
            .is_err()
        );
        // Removing the last static enabled member hk-1 from active relay group g-hk must fail.
        assert!(
            execute_group_members(
                &paths,
                GroupMembersArgs {
                    id: "g-hk".to_string(),
                    action: "remove".to_string(),
                    nodes: Some("hk-1".to_string()),
                    clear: false,
                    fallback: false,
                },
            )
            .is_err()
        );
        // Updating via `group create --id g-hk --nodes tw-1` must also fail.
        assert!(
            execute_group_create(
                &paths,
                GroupCreateArgs {
                    id: "g-hk".to_string(),
                    name: None,
                    mode: None,
                    preset: None,
                    formula: None,
                    fallback: None,
                    switch_mode: None,
                    nodes: Some("tw-1".to_string()),
                    fallback_nodes: None,
                    clear_fallback_nodes: false,
                    independent_routing: None,
                    match_rules: None,
                    add_match_rule: Vec::new(),
                    hard_gate: Vec::new(),
                },
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_group_eval_overlays_active_runtime_cooldown_and_filters_expired_entries() {
        use catcloud_core::models::ProbeResultRecord;
        use catcloud_core::strategy::health_pool::{
            WatchdogCooldownNodeEntry, write_watchdog_state_snapshot,
        };
        use chrono::TimeDelta;

        let dir = std::env::temp_dir().join(format!(
            "catcloud-cli-group-eval-cd-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let now = Utc::now();
        {
            let mut db = open_storage(&paths).unwrap();
            db.upsert_subscription(&SubscriptionRecord {
                id: "sub-1".to_string(),
                name: "Sub 1".to_string(),
                ..Default::default()
            })
            .unwrap();
            let n_active_cd = make_node("node-cooling", "203.0.113.10");
            let n_expired_cd = make_node("node-expired", "203.0.113.11");
            let n_degraded = make_node("node-degraded", "203.0.113.12");
            db.upsert_node(&n_active_cd).unwrap();
            db.upsert_node(&n_expired_cd).unwrap();
            db.upsert_node(&n_degraded).unwrap();
            let probe_records: Vec<ProbeResultRecord> = [
                ("node-cooling", 80.0),
                ("node-expired", 100.0),
                ("node-degraded", 120.0),
            ]
            .into_iter()
            .map(|(nid, latency)| ProbeResultRecord {
                node_id: nid.to_string(),
                probe_id: "builtin_download".to_string(),
                tested_at: now.to_rfc3339(),
                ok: true,
                latency_ms: Some(latency),
                jitter_ms: Some(2.0),
                loss_pct: Some(0.0),
                up_mbps: Some(20.0),
                down_mbps: Some(25.0),
                cf_loc: Some("TW".to_string()),
                yt_gl: Some("TW".to_string()),
                google_clean: Some(true),
                keepalive_60s_ok: Some(true),
                unlocked_map: HashMap::new(),
                detail: None,
                ip_clean: Some(true),
                ip_risk_level: None,
                ip_asn: None,
                ip_risk_flags: None,
            })
            .collect();
            db.insert_probe_results_batch(&probe_records).unwrap();
            db.upsert_multi_group(&MultiGroup {
                id: "g-tw".to_string(),
                name: "TW-Group".to_string(),
                member_node_ids: vec![
                    "node-cooling".to_string(),
                    "node-expired".to_string(),
                    "node-degraded".to_string(),
                ],
                active_node_id: Some("node-cooling".to_string()),
                ..Default::default()
            })
            .unwrap();
        }

        // Write a watchdog snapshot captured 120 seconds ago:
        // - `node-cooling` appears twice (900s storm_cooldown + weaker 300s entry) -> deterministic merge keeps 780s;
        // - `node-expired` has 60s remaining -> already expired (0s) and must NOT be flagged;
        // - `node-degraded` is stateless `degraded` -> active within 2h window;
        // - zero-remaining `"healthy"` / `"storm_cooldown"` entries MUST be rejected.
        let snap_time = now - TimeDelta::seconds(120);
        write_watchdog_state_snapshot(
            &paths.root_data_dir,
            &WatchdogStateSnapshot {
                updated_at: snap_time.to_rfc3339(),
                active_backoffs: Vec::new(),
                cooldown_nodes: vec![
                    WatchdogCooldownNodeEntry {
                        node_id: "node-cooling".to_string(),
                        node_name: "node-cooling".to_string(),
                        stage: "storm_cooldown".to_string(),
                        cooldown_remaining_sec: 900,
                        reason: "近期高并发断流风暴，强冷却保护中".to_string(),
                    },
                    WatchdogCooldownNodeEntry {
                        node_id: "node-cooling".to_string(),
                        node_name: "node-cooling".to_string(),
                        stage: "degraded".to_string(),
                        cooldown_remaining_sec: 300,
                        reason: "较弱重复条目不应覆盖".to_string(),
                    },
                    WatchdogCooldownNodeEntry {
                        node_id: "node-expired".to_string(),
                        node_name: "node-expired".to_string(),
                        stage: "storm_cooldown".to_string(),
                        cooldown_remaining_sec: 60,
                        reason: "已过期冷却".to_string(),
                    },
                    WatchdogCooldownNodeEntry {
                        node_id: "node-expired".to_string(),
                        node_name: "node-expired".to_string(),
                        stage: "storm_cooldown".to_string(),
                        cooldown_remaining_sec: 0,
                        reason: "归零定时冷却不应误标".to_string(),
                    },
                    WatchdogCooldownNodeEntry {
                        node_id: "node-healthy-zero".to_string(),
                        node_name: "node-healthy-zero".to_string(),
                        stage: "healthy".to_string(),
                        cooldown_remaining_sec: 0,
                        reason: "健康条目不应误标".to_string(),
                    },
                    WatchdogCooldownNodeEntry {
                        node_id: "node-degraded".to_string(),
                        node_name: "node-degraded".to_string(),
                        stage: "degraded".to_string(),
                        cooldown_remaining_sec: 0,
                        reason: "双源半残降权".to_string(),
                    },
                ],
                recent_events: Vec::new(),
                ..WatchdogStateSnapshot::default()
            },
        )
        .unwrap();

        let (out, human) = build_group_eval_payload_at(&paths, "g-tw", now).unwrap();
        assert_eq!(out["runtime_cooldown_overlay"]["snapshot_age_sec"], json!(120));
        assert_eq!(out["runtime_cooldown_overlay"]["clock_skew"], json!(false));
        assert_eq!(out["runtime_cooldown_overlay"]["active_cooldown_count"], json!(2));
        assert_eq!(out["runtime_cooldown_overlay"]["active_in_group_count"], json!(2));
        assert_eq!(out["runtime_cooldown_overlay"]["decision_target_cooling"], json!(true));
        assert_eq!(
            out["runtime_cooldown_overlay"]["decision_target_stage"],
            json!("storm_cooldown")
        );
        assert!(human.contains("2 candidate(s) in active runtime watchdog cooldown/degraded state"));

        // `active_assessment` is also annotated consistently.
        assert_eq!(out["evaluation"]["active_assessment"]["runtime_cooling"], json!(true));
        assert_eq!(
            out["evaluation"]["active_assessment"]["runtime_cooldown_remaining_sec"],
            json!(780)
        );

        let gate_passed = out["evaluation"]["gate_passed"].as_array().unwrap();
        let cooling = gate_passed
            .iter()
            .find(|c| c["node_id"] == "node-cooling")
            .unwrap();
        assert_eq!(cooling["runtime_cooling"], json!(true));
        assert_eq!(cooling["runtime_stage"], json!("storm_cooldown"));
        assert_eq!(cooling["runtime_cooldown_remaining_sec"], json!(780));

        let expired = gate_passed
            .iter()
            .find(|c| c["node_id"] == "node-expired")
            .unwrap();
        assert!(expired.get("runtime_cooling").is_none());

        let degraded = gate_passed
            .iter()
            .find(|c| c["node_id"] == "node-degraded")
            .unwrap();
        assert_eq!(degraded["runtime_cooling"], json!(true));
        assert_eq!(degraded["runtime_stage"], json!("degraded"));
        assert_eq!(degraded["runtime_cooldown_remaining_sec"], json!(0));

        // Snapshot older than 2h expires stateless `degraded` entries too.
        let stale_now = now + TimeDelta::seconds(3 * 3600);
        let (stale_out, _) = build_group_eval_payload_at(&paths, "g-tw", stale_now).unwrap();
        assert_eq!(stale_out["runtime_cooldown_overlay"]["active_cooldown_count"], json!(0));
        assert_eq!(stale_out["runtime_cooldown_overlay"]["active_in_group_count"], json!(0));

        // Future timestamp (> 5m clock skew) flags `clock_skew: true` and annotates zero nodes.
        let past_now = snap_time - TimeDelta::seconds(600);
        let (skew_out, _) = build_group_eval_payload_at(&paths, "g-tw", past_now).unwrap();
        assert_eq!(skew_out["runtime_cooldown_overlay"]["clock_skew"], json!(true));
        assert_eq!(skew_out["runtime_cooldown_overlay"]["active_cooldown_count"], json!(0));

        // `cooldown_s*` stages outrank `degraded` and lose only to `storm_cooldown` / `l1_stall_cooldown`.
        assert!(runtime_stage_severity("cooldown_s2") > runtime_stage_severity("degraded"));
        assert!(runtime_stage_severity("storm_cooldown") > runtime_stage_severity("cooldown_s2"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_group_switch_blocks_dynamic_pool_active_node_fallback_cycle() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-cli-group-switch-cycle-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let db = open_storage(&paths).unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-1".to_string(),
            name: "Sub 1".to_string(),
            ..Default::default()
        })
        .unwrap();

        // Ordering in `list_nodes()` is `sub_id, region_code, multiplier, name`:
        // 01-Front (`front-1`) -> 02-Landing (`landing-1`) -> 03-Safe (`safe-1`).
        let mut front = make_node("front-1", "198.51.100.1");
        front.name = "01-Front".to_string();
        let mut landing = make_node("landing-1", "203.0.113.2");
        landing.name = "02-Landing".to_string();
        landing.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "front-pool".to_string(),
        });
        let mut safe = make_node("safe-1", "198.51.100.3");
        safe.name = "03-Safe".to_string();
        db.upsert_node(&front).unwrap();
        db.upsert_node(&landing).unwrap();
        db.upsert_node(&safe).unwrap();

        // Cycle topology: `landing-1 -> front-pool -fallback-> dyn-pool -> landing-1`.
        db.upsert_multi_group(&MultiGroup {
            id: "front-pool".to_string(),
            name: "Front-Pool".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["front-1".to_string()],
            active_node_id: Some("front-1".to_string()),
            fallback_pool_id: Some("dyn-pool".to_string()),
            ..Default::default()
        })
        .unwrap();
        db.upsert_multi_group(&MultiGroup {
            id: "dyn-pool".to_string(),
            name: "Dyn-Pool".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: Vec::new(),
            active_node_id: Some("front-1".to_string()),
            ..Default::default()
        })
        .unwrap();

        // 1. Explicit `--node landing-1` MUST be rejected without mutating SQLite.
        let explicit_err = select_and_persist_group_switch(&db, "dyn-pool", Some("landing-1"))
            .err()
            .expect("explicit switch closing dynamic-pool fallback cycle must fail");
        assert!(
            explicit_err.to_string().contains("循环依赖") || explicit_err.to_string().contains("安全校验"),
            "unexpected error: {explicit_err}"
        );
        assert_eq!(
            db.get_multi_group("dyn-pool").unwrap().unwrap().active_node_id.as_deref(),
            Some("front-1"),
            "rejected explicit switch must not persist cyclic active_node_id"
        );

        // 2. Round-robin (`node = None`) from `front-1` MUST skip cyclic `landing-1` and land on `safe-1`.
        let rotated = select_and_persist_group_switch(&db, "dyn-pool", None)
            .expect("round-robin should skip cyclic candidate and choose safe-1");
        assert_eq!(rotated.active_node_id, "safe-1");
        assert_eq!(
            db.get_multi_group("dyn-pool").unwrap().unwrap().active_node_id.as_deref(),
            Some("safe-1")
        );

        // 3. When every enabled candidate would form a cycle, round-robin MUST fail without mutating SQLite.
        front.enabled = false;
        safe.enabled = false;
        db.upsert_node(&front).unwrap();
        db.upsert_node(&safe).unwrap();
        let all_bad_err = select_and_persist_group_switch(&db, "dyn-pool", None)
            .err()
            .expect("round-robin with no acyclic candidates must fail");
        assert!(
            all_bad_err.to_string().contains("合法无环候选"),
            "unexpected error: {all_bad_err}"
        );
        assert_eq!(
            db.get_multi_group("dyn-pool").unwrap().unwrap().active_node_id.as_deref(),
            Some("safe-1"),
            "failed round-robin must preserve previous active_node_id"
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_manual_group_allows_explicit_switch_rejects_auto_rotate_and_eval_keeps_current() {
        assert_eq!(parse_group_mode("manual").unwrap(), MultiGroupMode::Manual);
        assert_eq!(parse_group_mode(" MANUAL ").unwrap(), MultiGroupMode::Manual);

        let dir = std::env::temp_dir().join(format!(
            "catcloud-cli-manual-group-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let db = open_storage(&paths).unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-1".to_string(),
            name: "Sub 1".to_string(),
            ..Default::default()
        })
        .unwrap();

        let n1 = make_node("n-1", "198.51.100.1");
        let n2 = make_node("n-2", "198.51.100.2");
        db.upsert_node(&n1).unwrap();
        db.upsert_node(&n2).unwrap();
        db.upsert_multi_group(&MultiGroup {
            id: "grp-manual".to_string(),
            name: "Manual-Group".to_string(),
            mode: MultiGroupMode::Manual,
            member_node_ids: vec!["n-1".to_string(), "n-2".to_string()],
            active_node_id: Some("n-1".to_string()),
            ..Default::default()
        })
        .unwrap();

        // 1. Auto-rotate (`node = None`) MUST be rejected for Manual groups and keep `n-1`.
        let auto_err = select_and_persist_group_switch(&db, "grp-manual", None)
            .err()
            .expect("manual group must reject auto-select switch without --node");
        assert!(
            auto_err.to_string().contains("manual") || auto_err.to_string().contains("手动"),
            "unexpected error: {auto_err}"
        );
        assert_eq!(
            db.get_multi_group("grp-manual")
                .unwrap()
                .unwrap()
                .active_node_id
                .as_deref(),
            Some("n-1")
        );

        // 2. Explicit `--node n-2` MUST succeed and persist `active_node_id = Some("n-2")`.
        let switched = select_and_persist_group_switch(&db, "grp-manual", Some("n-2"))
            .expect("manual group must allow explicit --node switch");
        assert_eq!(switched.previous_node_id.as_deref(), Some("n-1"));
        assert_eq!(switched.active_node_id, "n-2");
        assert_eq!(
            db.get_multi_group("grp-manual")
                .unwrap()
                .unwrap()
                .active_node_id
                .as_deref(),
            Some("n-2")
        );
        drop(db);

        // 3. `group eval` reports candidate scores while arbiter decision stays `keep_current`.
        let (eval_out, _) =
            build_group_eval_payload(&paths, "grp-manual").expect("eval manual group");
        assert_eq!(eval_out["evaluation"]["mode"], json!("manual"));
        assert_eq!(eval_out["evaluation"]["pool_size"], json!(2));
        assert_eq!(eval_out["decision"]["action"], json!("keep_current"));
        assert_eq!(eval_out["decision"]["target_node_id"], json!("n-2"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_manual_group_rejects_explicit_switch_to_outside_node() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-cli-manual-outside-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let db = open_storage(&paths).unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-1".to_string(),
            name: "Sub 1".to_string(),
            ..Default::default()
        })
        .unwrap();

        let n1 = make_node("n-1", "198.51.100.1");
        let n2 = make_node("n-2", "198.51.100.2");
        let outside = make_node("n-outside", "198.51.100.99");
        db.upsert_node(&n1).unwrap();
        db.upsert_node(&n2).unwrap();
        db.upsert_node(&outside).unwrap();

        db.upsert_multi_group(&MultiGroup {
            id: "grp-manual".to_string(),
            name: "Manual-Group".to_string(),
            mode: MultiGroupMode::Manual,
            member_node_ids: vec!["n-1".to_string(), "n-2".to_string()],
            active_node_id: Some("n-1".to_string()),
            ..Default::default()
        })
        .unwrap();
        db.upsert_multi_group(&MultiGroup {
            id: "grp-manual-empty".to_string(),
            name: "Manual-Empty".to_string(),
            mode: MultiGroupMode::Manual,
            member_node_ids: Vec::new(),
            active_node_id: None,
            ..Default::default()
        })
        .unwrap();

        // 1. Explicit `--node n-outside` for a Manual group MUST fail validation and leave DB untouched.
        let outside_err = select_and_persist_group_switch(&db, "grp-manual", Some("n-outside"))
            .err()
            .expect("manual group must reject switching to a non-member node");
        assert!(
            matches!(
                outside_err.downcast_ref::<CatError>(),
                Some(CatError::Validation(_))
            ),
            "expected CatError::Validation, got: {outside_err:?}"
        );
        assert!(
            outside_err.to_string().contains("不在该组成员列表"),
            "unexpected error: {outside_err}"
        );
        let after = db.get_multi_group("grp-manual").unwrap().unwrap();
        assert_eq!(
            after.active_node_id.as_deref(),
            Some("n-1"),
            "rejected outside switch must keep original active_node_id"
        );
        assert_eq!(after.member_node_ids, vec!["n-1".to_string(), "n-2".to_string()]);

        // 2. Empty Manual group MUST also reject switching to any node outside its empty member list.
        let empty_err =
            select_and_persist_group_switch(&db, "grp-manual-empty", Some("n-outside"))
                .err()
                .expect("empty manual group must reject switching to non-member node");
        assert!(
            matches!(
                empty_err.downcast_ref::<CatError>(),
                Some(CatError::Validation(_))
            ),
            "expected CatError::Validation, got: {empty_err:?}"
        );
        assert_eq!(
            db.get_multi_group("grp-manual-empty")
                .unwrap()
                .unwrap()
                .active_node_id,
            None
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_group_fallback_members_and_eval_contract() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-cli-fallback-{}",
            &generate_controller_secret()[..12]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let db = open_storage(&paths).unwrap();
        db.upsert_subscription(&SubscriptionRecord {
            id: "sub-1".into(),
            name: "Sub 1".into(),
            ..Default::default()
        })
        .unwrap();

        let mut tw_node = make_node("n-tw", "198.51.100.1");
        let mut jp_node = make_node("n-jp", "198.51.100.2");
        let mut sg_node = make_node("n-sg", "198.51.100.3");
        tw_node.name = "TW-Primary".into();
        jp_node.name = "JP-Fallback".into();
        sg_node.name = "SG-Fallback".into();
        db.upsert_node(&tw_node).unwrap();
        db.upsert_node(&jp_node).unwrap();
        db.upsert_node(&sg_node).unwrap();
        drop(db);

        // 1. `group create --nodes n-tw --fallback-nodes n-jp` auto-merges n-jp into members and records fallback.
        let (create_out, _) = execute_group_create(
            &paths,
            GroupCreateArgs {
                id: "grp-tw".into(),
                name: Some("台湾主线".into()),
                mode: Some("sticky_best".into()),
                preset: None,
                formula: None,
                fallback: None,
                switch_mode: None,
                nodes: Some("n-tw".into()),
                fallback_nodes: Some("n-jp".into()),
                clear_fallback_nodes: false,
                independent_routing: None,
                match_rules: None,
                add_match_rule: Vec::new(),
                hard_gate: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            create_out["group"]["member_node_ids"],
            json!(["n-tw", "n-jp"])
        );
        assert_eq!(
            create_out["group"]["fallback_member_node_ids"],
            json!(["n-jp"])
        );

        // 2. `group members add --fallback --nodes n-sg` auto-adds n-sg into members AND fallback.
        let (add_fb_out, _) = execute_group_members(
            &paths,
            GroupMembersArgs {
                id: "grp-tw".into(),
                action: "add".into(),
                nodes: Some("n-sg".into()),
                clear: false,
                fallback: true,
            },
        )
        .unwrap();
        assert_eq!(add_fb_out["fallback_mode"], json!(true));
        assert_eq!(add_fb_out["member_node_ids"], json!(["n-tw", "n-jp", "n-sg"]));
        assert_eq!(add_fb_out["primary_member_ids"], json!(["n-tw"]));
        assert_eq!(add_fb_out["fallback_member_node_ids"], json!(["n-jp", "n-sg"]));

        // 3. `group members remove --fallback --nodes n-jp` promotes n-jp back to primary WITHOUT kicking it out of group.
        let (rm_fb_out, _) = execute_group_members(
            &paths,
            GroupMembersArgs {
                id: "grp-tw".into(),
                action: "remove".into(),
                nodes: Some("n-jp".into()),
                clear: false,
                fallback: true,
            },
        )
        .unwrap();
        assert_eq!(rm_fb_out["member_node_ids"], json!(["n-tw", "n-jp", "n-sg"]));
        assert_eq!(rm_fb_out["primary_member_ids"], json!(["n-tw", "n-jp"]));
        assert_eq!(rm_fb_out["fallback_member_node_ids"], json!(["n-sg"]));

        // 4. Non-fallback `remove --nodes n-sg` cascades removal from fallback_member_node_ids.
        let (rm_member_out, _) = execute_group_members(
            &paths,
            GroupMembersArgs {
                id: "grp-tw".into(),
                action: "remove".into(),
                nodes: Some("n-sg".into()),
                clear: false,
                fallback: false,
            },
        )
        .unwrap();
        assert_eq!(rm_member_out["member_node_ids"], json!(["n-tw", "n-jp"]));
        assert_eq!(rm_member_out["fallback_member_node_ids"], json!([]));

        // 5. `set --fallback --nodes n-jp`, verify `group switch` without `--node` stays in primary
        //    pool instead of rotating onto fallback `n-jp`, then verify cross-shell `set --clear --fallback`.
        let (set_fb_out, _) = execute_group_members(
            &paths,
            GroupMembersArgs {
                id: "grp-tw".into(),
                action: "set".into(),
                nodes: Some("n-jp".into()),
                clear: false,
                fallback: true,
            },
        )
        .unwrap();
        assert_eq!(set_fb_out["fallback_member_node_ids"], json!(["n-jp"]));

        let db_check = open_storage(&paths).unwrap();
        let sw = select_and_persist_group_switch(&db_check, "grp-tw", None).unwrap();
        assert_eq!(sw.active_node_id, "n-tw");
        drop(db_check);

        // Check `group eval` exposes primary/fallback/in_fallback_mode metadata.
        let (eval_out, _) = build_group_eval_payload(&paths, "grp-tw").unwrap();
        assert_eq!(eval_out["primary_member_ids"], json!(["n-tw"]));
        assert_eq!(eval_out["fallback_member_node_ids"], json!(["n-jp"]));
        assert_eq!(eval_out["in_fallback_mode"], json!(false));

        let (clear_fb_out, _) = execute_group_members(
            &paths,
            GroupMembersArgs {
                id: "grp-tw".into(),
                action: "set".into(),
                nodes: None,
                clear: true,
                fallback: true,
            },
        )
        .unwrap();
        assert_eq!(clear_fb_out["fallback_member_node_ids"], json!([]));
        assert_eq!(clear_fb_out["member_node_ids"], json!(["n-tw", "n-jp"]));

        // 6. Re-add fallback via `group create --fallback-nodes n-jp` and clear via `--clear-fallback-nodes`.
        let _ = execute_group_create(
            &paths,
            GroupCreateArgs {
                id: "grp-tw".into(),
                name: None,
                mode: None,
                preset: None,
                formula: None,
                fallback: None,
                switch_mode: None,
                nodes: None,
                fallback_nodes: Some("n-jp".into()),
                clear_fallback_nodes: false,
                independent_routing: None,
                match_rules: None,
                add_match_rule: Vec::new(),
                hard_gate: Vec::new(),
            },
        )
        .unwrap();
        let (cleared_via_create, _) = execute_group_create(
            &paths,
            GroupCreateArgs {
                id: "grp-tw".into(),
                name: None,
                mode: None,
                preset: None,
                formula: None,
                fallback: None,
                switch_mode: None,
                nodes: None,
                fallback_nodes: None,
                clear_fallback_nodes: true,
                independent_routing: None,
                match_rules: None,
                add_match_rule: Vec::new(),
                hard_gate: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            cleared_via_create["group"]["fallback_member_node_ids"],
            json!([])
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
