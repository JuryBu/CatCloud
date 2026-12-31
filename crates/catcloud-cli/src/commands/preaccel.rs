//! `preaccel` relay management, speed/campus testing, and live transport diagnostics.

use anyhow::{Context, Result};
use catcloud_core::config;
use catcloud_core::core_adapter::config_compiler::{
    DEFAULT_FALLBACK_GROUP_NAME, PREACCEL_SELECT_GROUP_NAME, PreAccelTransportDiagnostics,
    SINGLE_NODE_GROUP_NAME, build_preaccel_transport_diagnostics,
};
use catcloud_core::core_adapter::{
    ResolvedControllerEndpoint, compute_file_sha256, format_host_port, resolve_mihomo_binary,
};
use catcloud_core::models::{
    AppConfig, HostRelayAffinity, MultiGroup, PreAccelDispatchStrategy, PreAccelRelay,
    ProbeDefinition, ProbeKind, ProbeSnapshot, ProxyMode, ProxyNode, RouteTargetMode,
    is_ipv6_only_node,
};
use catcloud_core::platform::{
    PortListenerOwner, default_platform, get_process_start_time_unix, list_listening_port_owners,
};
use catcloud_core::preaccel::campus::{CampusBypassTracker, probe_campus_portal};
use catcloud_core::preaccel::classify_443_hosts_is_cn;
use catcloud_core::preaccel::generator::{
    NodePreAccelTarget, RelayBatchSpeedObservation, build_preaccel_compile_plan_with_affinity,
    evaluate_relay_batch_reference_health, is_likely_upstream_http_status_error,
    is_relay_degraded_in_pool, is_relay_observation_individually_dead,
    list_direct_hosts_eligible_for_relay_reprobe, pick_best_healthy_relay_id,
    resolve_node_preaccel_target, validate_domestic_probe_url,
};
use catcloud_core::preaccel::global_tunnel::{
    GlobalPreAccelRuntimeMeta, locate_windivert_files, read_global_preaccel_runtime_meta,
};
use catcloud_core::preaccel::relay_probe::measure_relay_real_rtt_ms;
use catcloud_core::preaccel::schema::{
    evaluate_expiry, normalize_relay_host_key, parse_mmrelay_clipboard, select_physical_host_relays,
};
use catcloud_core::probe::{
    DEFAULT_READY_TIMEOUT, IsolatedProbeCore, ThroughputProbeConfig, build_isolated_http_client,
    run_download_probe_with_config, run_latency_probe, run_upload_probe_with_config,
};
use catcloud_core::process_guard::{
    ConfigReloadWaitOutcome, JobGuard, signal_config_reload_for_data_dir,
    signal_config_reload_with_options_and_wait_outcome,
};
use catcloud_core::sanitize::{
    redact_ip_or_host, redact_path_for_display, redact_relay_for_readonly, sanitize_json_value,
    sanitize_log_line,
};
use catcloud_core::storage::normalize_affinity_host_key;
use catcloud_core::AppPaths;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use super::args::{AlreadyEmittedJsonError, PreaccelCommand, ReloadArgs};
use super::config_reload::{
    ActiveCorePortState, DESKTOP_RELOAD_DEFAULT_TIMEOUT, inspect_active_core_ports,
    is_valid_managed_pid, pid_start_time_matches_fail_closed,
    run_config_reload_with_desktop_handoff, run_config_reload_with_desktop_handoff_options,
};
use super::net_logs::{is_mihomo_like_process_name, probe_live_tun_connections};
use super::redact_helpers::{
    emit_output, format_paths_with_reveal, is_info_placeholder_node, open_storage,
    parse_preaccel_dispatch_strategy, parse_preaccel_lb_strategy, redact_download_guidance,
    redact_preaccel_config_for_output, resolve_valid_group_active_node, sanitize_multiline_text,
};

pub(super) async fn handle_preaccel(paths: &AppPaths, as_json: bool, action: PreaccelCommand) -> Result<()> {
    match action {
        PreaccelCommand::Add { file, uri } => {
            Box::pin(async move { execute_preaccel_add(paths, as_json, file, uri) }).await
        }
        PreaccelCommand::Pool { reveal_secrets } => {
            execute_preaccel_pool(paths, as_json, reveal_secrets)
        }
        PreaccelCommand::Bind {
            enabled,
            skip_443_native,
            probe_url,
            dispatch_strategy,
            lb_strategy,
        } => {
            Box::pin(async move {
                execute_preaccel_bind(
                    paths,
                    as_json,
                    enabled,
                    skip_443_native,
                    probe_url,
                    dispatch_strategy,
                    lb_strategy,
                )
            })
            .await
        }
        PreaccelCommand::Test {
            campus,
            speed,
            node_id,
        } => {
            Box::pin(execute_preaccel_test(paths, as_json, campus, speed, node_id)).await
        }
        PreaccelCommand::Select { relay_id } => {
            Box::pin(execute_preaccel_select(paths, as_json, &relay_id)).await
        }
        PreaccelCommand::ProbeAffinity { force } => {
            Box::pin(execute_preaccel_probe_affinity(paths, as_json, force)).await
        }
        PreaccelCommand::GlobalStatus => {
            let (out, human) = Box::pin(build_global_preaccel_status_payload(paths)).await?;
            emit_output(as_json, &out, &human)
        }
    }
}

fn execute_preaccel_add(
    paths: &AppPaths,
    as_json: bool,
    file: Option<PathBuf>,
    uri: Option<String>,
) -> Result<()> {
    let raw = if let Some(path) = file {
        std::fs::read_to_string(&path).with_context(|| {
            format!(
                "failed to read {}",
                redact_path_for_display(&path.to_string_lossy())
            )
        })?
    } else if let Some(u) = uri {
        u
    } else {
        anyhow::bail!("either --file or --uri must be provided");
    };
    let bundle = parse_mmrelay_clipboard(&raw)?;
    let db = open_storage(paths)?;
    let (imported_count, warnings) =
        catcloud_core::preaccel::import_relays_dedup_into_storage(&db, bundle.relays)?;
    if imported_count == 0 && !warnings.is_empty() {
        anyhow::bail!("{}", warnings.join("; "));
    }
    let persisted_relays = db.list_preaccel_relays(false)?;
    drop(db);
    let live_reload_signaled = if imported_count > 0 {
        signal_config_reload_for_data_dir(&paths.root_data_dir)
    } else {
        false
    };
    let redacted_relays: Vec<PreAccelRelay> = persisted_relays
        .iter()
        .map(redact_relay_for_readonly)
        .collect();
    let out = json!({
        "ok": true,
        "sanitized": true,
        "imported_relays": imported_count,
        "warnings": warnings,
        "relays": redacted_relays,
        "live_reload_signaled": live_reload_signaled,
    });
    emit_output(
        as_json,
        &out,
        &format!(
            "Imported {} verified domestic :443 relay(s).",
            imported_count
        ),
    )
}

fn execute_preaccel_pool(paths: &AppPaths, as_json: bool, reveal_secrets: bool) -> Result<()> {
    let db = open_storage(paths)?;
    let relays = db.list_preaccel_relays(false)?;
    let now = Utc::now();
    let items: Vec<Value> = relays
        .iter()
        .map(|r| {
            let shown = if reveal_secrets {
                r.clone()
            } else {
                redact_relay_for_readonly(r)
            };
            json!({
                "relay": shown,
                "expiry": evaluate_expiry(r.expires_at.as_deref(), now),
            })
        })
        .collect();
    let out = json!({
        "ok": true,
        "sanitized": !reveal_secrets,
        "speed_unit": "Mbps",
        "count": items.len(),
        "relays": items
    });
    let mut lines = vec![format!(
        "Domestic pre-acceleration pool has {} relay(s) (sanitized={}, speed unit: Mbps).",
        items.len(),
        !reveal_secrets
    )];
    for r in &relays {
        let valid_up = r.last_up_mbps.filter(|v| v.is_finite() && *v > 0.0);
        let valid_down = r
            .last_down_mbps
            .filter(|v| v.is_finite() && *v > 0.0)
            .or_else(|| r.last_mbps.filter(|v| v.is_finite() && *v > 0.0));
        if valid_up.is_some() || valid_down.is_some() {
            let up = valid_up
                .map(|v| format!("{v:.2} Mbps"))
                .unwrap_or_else(|| "--".to_string());
            let down = valid_down
                .map(|v| format!("{v:.2} Mbps"))
                .unwrap_or_else(|| "--".to_string());
            let via_suffix = r
                .last_speed_ref_node
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|name| {
                    let shown_name = if reveal_secrets {
                        name.to_string()
                    } else {
                        sanitize_log_line(name)
                    };
                    format!(" (via {shown_name})")
                })
                .unwrap_or_default();
            lines.push(format!(
                "- {} ({}): up={up} | down={down}{via_suffix}",
                r.name, r.id
            ));
        }
    }
    emit_output(as_json, &out, &lines.join("\n"))
}

fn execute_preaccel_bind(
    paths: &AppPaths,
    as_json: bool,
    enabled: Option<bool>,
    skip_443_native: Option<bool>,
    probe_url: Option<String>,
    dispatch_strategy: Option<String>,
    lb_strategy: Option<String>,
) -> Result<()> {
    // Hold the cross-process config write lock ONLY across the short disk/DB read-verify-save
    // critical section (never across desktop reload ACK polling).
    let (cfg, routing_intent_changed) = {
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &paths.root_data_dir,
            Duration::from_secs(3),
        )?;
        let mut cfg = config::load_or_init(paths)?;
        let db = open_storage(paths)?;
        let enabled_relays = db.list_preaccel_relays(true)?;
        if enabled == Some(true) && enabled_relays.is_empty() {
            anyhow::bail!(
                "NO_ENABLED_RELAY: 尚未添加或启用任何国内提速线路（当前已启用中转数为 0），请先通过 `catcloud preaccel add` 添加并启用至少一条中转后再开启提速"
            );
        }
        let old_enabled = cfg.preaccel.enabled;
        let old_dispatch_strategy = cfg.preaccel.dispatch_strategy;
        let old_active_relay_id = cfg.preaccel.active_relay_id.clone();
        if let Some(en) = enabled {
            cfg.preaccel.enabled = en;
            cfg.preaccel.global_bypass_enabled = en;
        }
        if let Some(skip) = skip_443_native {
            cfg.preaccel.skip_443_native = skip;
        }
        if let Some(url) = probe_url {
            validate_domestic_probe_url(&url)?;
            cfg.preaccel.probe_url = url;
        }
        if let Some(ds) = dispatch_strategy {
            cfg.preaccel.dispatch_strategy = parse_preaccel_dispatch_strategy(&ds)?;
            if matches!(
                cfg.preaccel.dispatch_strategy,
                PreAccelDispatchStrategy::Auto | PreAccelDispatchStrategy::LoadBalance
            ) {
                cfg.preaccel.active_relay_id = None;
            }
        }
        let enabled_ids: HashSet<String> = enabled_relays.into_iter().map(|r| r.id).collect();
        let _ = config::reconcile_dangling_active_relay(&mut cfg, &enabled_ids);
        if let Some(lb) = lb_strategy {
            cfg.preaccel.lb_strategy = parse_preaccel_lb_strategy(&lb)?;
        }
        cfg.preaccel.bump_write_revision();
        drop(db);
        config::save(paths, &cfg)?;
        let routing_intent_changed = cfg.preaccel.enabled != old_enabled
            || cfg.preaccel.dispatch_strategy != old_dispatch_strategy
            || cfg.preaccel.active_relay_id != old_active_relay_id;
        (cfg, routing_intent_changed)
    };
    // Only request an explicit preaccel selector unpin/reset when routing intent actually changed
    // (`enabled`, `dispatch_strategy`, or `active_relay_id`). Non-routing tweaks such as
    // `probe_url`, `skip_443_native`, or `lb_strategy` must preserve any active emergency pin.
    let (live_reload_signaled, reload_applied, reload_rejected, reload_timed_out, reload_level, reload_error, selector_synced, live_relay) =
        match signal_config_reload_with_options_and_wait_outcome(
            &paths.root_data_dir,
            false,
            routing_intent_changed,
            Duration::from_secs(3),
        ) {
            ConfigReloadWaitOutcome::Ack(ack) => (
                true,
                ack.applied,
                ack.rejected,
                false,
                ack.level,
                ack.error.as_deref().map(sanitize_log_line),
                ack.preaccel_selector_synced,
                ack.preaccel_live_relay,
            ),
            ConfigReloadWaitOutcome::TimedOut { .. } => (
                true,
                false,
                false,
                true,
                None,
                Some("桌面端热重载确认超时（配置已保存，请稍后核实实时状态）".to_string()),
                Some(false),
                None,
            ),
            ConfigReloadWaitOutcome::NotRunning => (false, false, false, false, None, None, None, None),
        };
    let sanitized_preaccel = redact_preaccel_config_for_output(&cfg.preaccel);
    let ok = !reload_rejected;
    let mut out = json!({
        "ok": ok,
        "saved": true,
        "sanitized": true,
        "preaccel": sanitized_preaccel,
        "routing_intent_changed": routing_intent_changed,
        "live_reload_signaled": live_reload_signaled,
        "reload_applied": reload_applied,
        "reload_rejected": reload_rejected,
        "reload_timed_out": reload_timed_out,
        "reload_level": reload_level,
        "reload_error": reload_error,
        "selector_synced": selector_synced,
        "live_relay": live_relay,
    });
    sanitize_json_value(&mut out);
    if reload_rejected {
        let msg = format!(
            "preaccel binding saved to disk, but desktop rejected live reload: {}",
            reload_error.as_deref().unwrap_or("rejected")
        );
        if as_json {
            emit_output(true, &out, "")?;
            return Err(AlreadyEmittedJsonError(msg).into());
        }
        anyhow::bail!("{msg}");
    }
    let runtime_note = if !live_reload_signaled {
        " (desktop not running; will apply on next start)".to_string()
    } else if reload_timed_out {
        " (saved; desktop live reload confirmation timed out)".to_string()
    } else if let Some(ref err) = reload_error {
        format!(" (saved; live reload warning: {err})")
    } else {
        String::new()
    };
    emit_output(
        as_json,
        &out,
        &format!(
            "Updated preaccel binding: enabled={}, skip_443_native={}, dispatch_strategy={}, lb_strategy={}.{runtime_note}",
            cfg.preaccel.enabled,
            cfg.preaccel.skip_443_native,
            cfg.preaccel.dispatch_strategy.as_str(),
            cfg.preaccel.lb_strategy.as_config_str()
        ),
    )
}

async fn execute_preaccel_test(
    paths: &AppPaths,
    as_json: bool,
    campus: bool,
    speed: bool,
    node_id: Option<String>,
) -> Result<()> {
    let cfg = config::load_or_default(paths)?;
    let db = open_storage(paths)?;
    let relays = db.list_preaccel_relays(false)?;
    let nodes = db.list_nodes()?;
    let host_affinities = db.list_host_relay_affinities().unwrap_or_default();
    let plan = build_preaccel_compile_plan_with_affinity(
        &cfg.preaccel,
        &relays,
        &nodes,
        &host_affinities,
    )?;
    let campus_state = if campus {
        let state = probe_campus_portal(&cfg.preaccel.probe_url, Duration::from_secs(5)).await;
        let mut tracker = CampusBypassTracker::new();
        let transition = tracker.apply_state(state);
        Some(json!({
            "state": transition.state,
            "temporary_rules": transition.active_direct_rules,
            "fake_ip_filter": transition.active_fake_ip_filter,
        }))
    } else {
        None
    };
    let mut warnings: Vec<String> = plan.warnings.iter().map(|w| sanitize_log_line(w)).collect();

    if !speed {
        let out = json!({
            "ok": true,
            "sanitized": true,
            "active": plan.active,
            "relay_count": plan.ordered_relay_ids.len(),
            "dialer_wrapped_nodes": plan.dialer_node_ids.len(),
            "skipped_nodes": plan.skipped_node_ids.len(),
            "anti_loop_rule_count": plan.anti_loop_rules.len(),
            "probe_url": plan.effective_probe_url,
            "warnings": warnings,
            "campus": campus_state,
        });
        return emit_output(
            as_json,
            &out,
            &format!(
                "Pre-acceleration check ok: active={}, relays={}, wrapped={}, skipped={}, anti_loop_rules={}.",
                plan.active,
                plan.ordered_relay_ids.len(),
                plan.dialer_node_ids.len(),
                plan.skipped_node_ids.len(),
                plan.anti_loop_rules.len()
            ),
        );
    }

    let groups = db.list_multi_groups()?;
    let target_relays: Vec<PreAccelRelay> = relays
        .iter()
        .filter(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0)
        .cloned()
        .collect();
    let relays_support_ipv6 =
        !target_relays.is_empty() && target_relays.iter().all(|r| r.supports_ipv6);
    let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let probe_snaps = db
        .get_probe_snapshots_batch(&node_ids, None)
        .unwrap_or_default();
    let (reference_node, ref_note) = select_preaccel_speed_reference_node_with_snapshots(
        &cfg,
        &groups,
        &nodes,
        &probe_snaps,
        node_id.as_deref(),
        relays_support_ipv6,
    )?;

    if target_relays.is_empty() {
        let speed_test = json!({
            "executed": false,
            "reason": "no enabled domestic relays available for speed test",
            "mode": if reference_node.is_some() { "dual_hop" } else { "single_hop" },
            "reference_node": reference_node.as_ref().map(|n| json!({
                "id": n.id,
                "name": n.name,
                "protocol": n.protocol,
                "region_code": n.region_code,
            })),
            "reference_note": ref_note,
            "tested_count": 0usize,
            "passed_count": 0usize,
            "results": [],
        });
        let out = json!({
            "ok": true,
            "sanitized": true,
            "active": plan.active,
            "relay_count": plan.ordered_relay_ids.len(),
            "dialer_wrapped_nodes": plan.dialer_node_ids.len(),
            "skipped_nodes": plan.skipped_node_ids.len(),
            "anti_loop_rule_count": plan.anti_loop_rules.len(),
            "probe_url": plan.effective_probe_url,
            "warnings": warnings,
            "campus": campus_state,
            "speed_test": speed_test,
        });
        return emit_output(
            as_json,
            &out,
            "Pre-acceleration speed test skipped: no enabled domestic relays available.",
        );
    }

    let bin_res = resolve_mihomo_binary(&cfg, paths, &[], false)?;
    let Some(mihomo_bin) = bin_res.path else {
        let checked_candidates = format_paths_with_reveal(&bin_res.checked_candidates, false);
        let download_guidance = bin_res
            .download_guidance
            .as_ref()
            .map(redact_download_guidance);
        let human = match &download_guidance {
            Some(g) => format!(
                "Pre-acceleration speed test failed: Mihomo binary not found. {}",
                g.instructions
            ),
            None => "Pre-acceleration speed test failed: Mihomo binary not found.".to_string(),
        };
        let out = json!({
            "ok": false,
            "sanitized": true,
            "reason": "mihomo binary not found",
            "checked_candidates": checked_candidates,
            "download_guidance": download_guidance,
            "error": &human,
        });
        if as_json {
            emit_output(true, &out, "")?;
            return Err(AlreadyEmittedJsonError(human).into());
        }
        anyhow::bail!("{human}");
    };

    let job_guard = JobGuard::new()?;
    let probe_temp_dir = paths.runtime_dir.join("probe-tmp");
    std::fs::create_dir_all(&probe_temp_dir)?;
    let empty_dns: &[String] = &[];
    let (probe_core, relay_ports) = IsolatedProbeCore::spawn_for_preaccel_relay_speeds(
        &mihomo_bin,
        &probe_temp_dir,
        &job_guard,
        &target_relays,
        reference_node.as_ref(),
        empty_dns,
        DEFAULT_READY_TIMEOUT,
    )
    .await?;

    let relay_by_id: HashMap<&str, &PreAccelRelay> = target_relays
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    struct PendingCliRelayResult {
        relay_id: String,
        sampled_identity: Option<catcloud_core::storage::PreAccelRelayDialIdentity>,
        actually_dual_hop: bool,
        observation: Option<RelayBatchSpeedObservation>,
        sample_passed: bool,
        rounded_chain_lat: Option<f64>,
        rounded_up: Option<f64>,
        rounded_down: Option<f64>,
        clean_err: Option<String>,
    }
    let mut pending_samples: Vec<PendingCliRelayResult> = Vec::with_capacity(relay_ports.len());
    let mut batch_observations: Vec<RelayBatchSpeedObservation> =
        Vec::with_capacity(relay_ports.len());
    let mut speed_results: Vec<Value> = Vec::with_capacity(relay_ports.len());
    let mut human_lines: Vec<String> = Vec::with_capacity(relay_ports.len() + 2);
    let mut passed_count = 0usize;
    let mut persisted_speed_updates = 0usize;
    let mut failed_relay_identities: HashMap<
        String,
        catcloud_core::storage::PreAccelRelayDialIdentity,
    > = HashMap::new();
    let mut persist_err: Option<anyhow::Error> = None;

    // Measure relays strictly one-by-one to prevent bandwidth contention, deferring DB persistence
    // until the full batch completes so a broken/403/throttled shared reference node never
    // condemns healthy domestic relays to `0.0/0.0`.
    for (relay_id, proxy_port) in relay_ports {
        let relay_opt = relay_by_id.get(relay_id.as_str()).copied();
        let actually_dual_hop = reference_node.as_ref().is_some_and(|ref_n| {
            !ref_n.is_udp_only_transport()
                && (relay_opt.is_some_and(|r| r.supports_ipv6) || !is_ipv6_only_node(ref_n))
        });
        let direct_probe_ok = if actually_dual_hop {
            if let Some(relay) = relay_opt {
                measure_relay_real_rtt_ms(relay).await.is_ok()
            } else {
                false
            }
        } else {
            false
        };
        let sample = Box::pin(measure_single_preaccel_relay_speed(proxy_port, &relay_id)).await;
        let rounded_chain_lat = sample
            .chain_latency_ms
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(|ms| ((ms * 10.0).round() / 10.0).max(0.1));
        let rounded_up = sample
            .up_mbps
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(|v| (v * 100.0).round() / 100.0);
        let rounded_down = sample
            .down_mbps
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(|v| (v * 100.0).round() / 100.0);
        let sample_passed = sample.ok && (rounded_up.is_some() || rounded_down.is_some());
        if sample_passed {
            passed_count += 1;
        }
        let clean_err = sample.error.as_deref().map(sanitize_multiline_text);
        let observation = if actually_dual_hop {
            let obs = RelayBatchSpeedObservation {
                direct_ok: direct_probe_ok || rounded_chain_lat.is_some() || sample_passed,
                chain_ok: sample_passed,
                chain_up_mbps: rounded_up,
                chain_down_mbps: rounded_down,
                chain_http_status_error: is_likely_upstream_http_status_error(
                    sample.error.as_deref(),
                ),
            };
            batch_observations.push(obs.clone());
            Some(obs)
        } else {
            None
        };
        pending_samples.push(PendingCliRelayResult {
            relay_id,
            sampled_identity: relay_opt
                .map(catcloud_core::storage::PreAccelRelayDialIdentity::from_relay),
            actually_dual_hop,
            observation,
            sample_passed,
            rounded_chain_lat,
            rounded_up,
            rounded_down,
            clean_err,
        });
    }

    let reference_verdict = if !batch_observations.is_empty() {
        evaluate_relay_batch_reference_health(&batch_observations)
    } else {
        catcloud_core::preaccel::generator::RelayBatchReferenceVerdict {
            reference_suspect: false,
            reason: None,
        }
    };
    if reference_verdict.reference_suspect {
        warnings.push(format!(
            "overseas reference node appears degraded/rejected ({}); preserved existing domestic relay speed baselines without overwriting to 0.0 Mbps",
            reference_verdict.reason.unwrap_or("reference_suspect")
        ));
    }

    // Hold the short cross-process config write lock across synchronous SQLite metric persistence
    // (no `.await` inside) so CLI speed-test updates serialize cleanly against desktop CRUD/rollback.
    {
        let _persist_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &paths.root_data_dir,
            Duration::from_secs(3),
        )?;
        for item in pending_samples {
            let PendingCliRelayResult {
                relay_id,
                sampled_identity,
                actually_dual_hop,
                observation,
                sample_passed,
                rounded_chain_lat,
                rounded_up,
                rounded_down,
                clean_err,
            } = item;
            let individually_dead = observation
                .as_ref()
                .is_some_and(is_relay_observation_individually_dead);
            let exempt_for_suspect_ref =
                actually_dual_hop && reference_verdict.reference_suspect && !individually_dead;
            // Never overwrite domestic direct `last_probe_ms` with dual-hop overseas latency on
            // pass; when the shared overseas reference node is suspect, preserve existing DB
            // baselines for reachable relays while still marking individually unreachable relays failed.
            // Always guard persistence by the 7-column sampled dial identity so edits made while the
            // speed test ran are never clobbered or used to trigger stale failover.
            if !exempt_for_suspect_ref {
                if let Some(expected_ident) = sampled_identity.as_ref() {
                    if sample_passed {
                        match db.replace_preaccel_e2e_speed_metrics_if_endpoint_matches(
                            &relay_id,
                            expected_ident,
                            None,
                            rounded_up,
                            rounded_down,
                            Some(if actually_dual_hop {
                                reference_node.as_ref().map(|n| n.name.as_str())
                            } else {
                                None
                            }),
                        ) {
                            Ok(true) => {
                                persisted_speed_updates += 1;
                            }
                            Ok(false) => {
                                warnings.push(format!(
                                    "skipped persisting stale speed result for relay `{relay_id}` because its dial configuration or enabled state changed during measurement"
                                ));
                            }
                            Err(err) => {
                                persist_err = Some(err.into());
                                break;
                            }
                        }
                    } else {
                        match db.mark_preaccel_relay_probe_failed_if_endpoint_matches(
                            &relay_id,
                            expected_ident,
                            None,
                        ) {
                            Ok(true) => {
                                persisted_speed_updates += 1;
                                failed_relay_identities
                                    .insert(relay_id.clone(), expected_ident.clone());
                            }
                            Ok(false) => {
                                warnings.push(format!(
                                    "skipped marking relay `{relay_id}` failed because its dial configuration or enabled state changed during measurement"
                                ));
                            }
                            Err(err) => {
                                persist_err = Some(err.into());
                                break;
                            }
                        }
                    }
                }
            }

            let relay_opt = relay_by_id.get(relay_id.as_str()).copied();
            let relay_name = relay_opt
                .map(|r| r.name.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(relay_id.as_str());

            speed_results.push(json!({
                "relay_id": &relay_id,
                "name": relay_name,
                "provider": relay_opt.map(|r| r.provider.as_str()).unwrap_or(""),
                "region": relay_opt.map(|r| r.region.as_str()).unwrap_or(""),
                "protocol": relay_opt.map(|r| r.protocol.as_str()).unwrap_or(""),
                "server": relay_opt.map(|r| redact_ip_or_host(&r.server)).unwrap_or_default(),
                "port": relay_opt.map(|r| r.port).unwrap_or(0),
                "ok": sample_passed,
                "last_probe_ms": if sample_passed || exempt_for_suspect_ref {
                    relay_opt.and_then(|r| r.last_probe_ms)
                } else {
                    None
                },
                "chain_latency_ms": rounded_chain_lat,
                "up_mbps": rounded_up,
                "down_mbps": rounded_down,
                "error": &clean_err,
            }));

            let lat_str = rounded_chain_lat
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "--".to_string());
            let up_str = rounded_up
                .map(|v| format!("{v:.2} Mbps"))
                .unwrap_or_else(|| "--".to_string());
            let down_str = rounded_down
                .map(|v| format!("{v:.2} Mbps"))
                .unwrap_or_else(|| "--".to_string());
            if let Some(err_text) = clean_err {
                human_lines.push(format!(
                    "- {relay_name} ({relay_id}): ok={sample_passed} | chain_latency={lat_str} | up={up_str} | down={down_str} | note={err_text}",
                ));
            } else {
                human_lines.push(format!(
                    "- {relay_name} ({relay_id}): ok={sample_passed} | chain_latency={lat_str} | up={up_str} | down={down_str}",
                ));
            }
        }
    }

    let _ = probe_core.shutdown().await;
    let _ = std::fs::remove_dir(&probe_temp_dir);
    drop(db);
    if let Some(err) = persist_err {
        return Err(err);
    }

    let active_relay_failover = if !failed_relay_identities.is_empty() {
        // Re-read BOTH `config.json` AND SQLite `preaccel_relays` inside the short cross-process
        // config write lock, re-verifying that each failed relay still matches its sampled 7-column
        // dial identity and that the chosen backup still exists & is enabled in the live DB pool.
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &paths.root_data_dir,
            Duration::from_secs(3),
        )?;
        let mut latest_cfg = config::load_or_init(paths)?;
        let locked_db = open_storage(paths)?;
        let live_relays = locked_db.list_preaccel_relays(false)?;
        // Require BOTH the exact 7-column dial identity AND the persisted 0.0/0.0 failure sentinel
        // to still be present in the live DB, so a newer concurrent successful speed test on the
        // same relay immediately supersedes this stale failure and cancels failover.
        let verified_failed_ids: HashSet<String> = live_relays
            .iter()
            .filter(|r| {
                r.enabled
                    && r.last_up_mbps == Some(0.0)
                    && r.last_down_mbps == Some(0.0)
                    && failed_relay_identities
                        .get(&r.id)
                        .is_some_and(|expected| {
                            catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(r)
                                == *expected
                        })
            })
            .map(|r| r.id.clone())
            .collect();
        if verified_failed_ids.is_empty() {
            None
        } else {
            let fo = if reference_verdict.reference_suspect {
                let surviving_healthy = live_relays
                    .iter()
                    .filter(|r| {
                        r.enabled
                            && !verified_failed_ids.contains(&r.id)
                            && !is_relay_degraded_in_pool(r, &live_relays)
                    })
                    .count();
                reconcile_active_relay_after_cli_speed_test(
                    &mut latest_cfg,
                    &live_relays,
                    &verified_failed_ids,
                    surviving_healthy,
                )
            } else {
                reconcile_active_relay_after_cli_speed_test(
                    &mut latest_cfg,
                    &live_relays,
                    &verified_failed_ids,
                    passed_count,
                )
            };
            if fo.is_some() {
                latest_cfg.preaccel.bump_write_revision();
                config::save(paths, &latest_cfg)?;
            }
            fo
        }
    } else {
        None
    };

    let live_reload_signaled = if persisted_speed_updates > 0 || active_relay_failover.is_some() {
        signal_config_reload_for_data_dir(&paths.root_data_dir)
    } else {
        false
    };

    let mode_label = if reference_node.is_some() {
        "dual_hop"
    } else {
        "single_hop"
    };
    let speed_test = json!({
        "executed": true,
        "mode": mode_label,
        "speed_unit": "Mbps",
        "binary_path": redact_path_for_display(&mihomo_bin.to_string_lossy()),
        "reference_node": reference_node.as_ref().map(|n| json!({
            "id": n.id,
            "name": n.name,
            "protocol": n.protocol,
            "region_code": n.region_code,
        })),
        "reference_note": &ref_note,
        "reference_node_suspect": reference_verdict.reference_suspect,
        "reference_suspect_reason": reference_verdict.reason,
        "tested_count": speed_results.len(),
        "passed_count": passed_count,
        "active_relay_failover": active_relay_failover.as_ref().map(|fo| json!({
            "from_relay_id": fo.from_relay_id,
            "to_relay_id": fo.to_relay_id,
            "to_relay_name": fo.to_relay_name,
        })),
        "results": &speed_results,
    });
    let out = json!({
        "ok": true,
        "sanitized": true,
        "speed_unit": "Mbps",
        "active": plan.active,
        "relay_count": plan.ordered_relay_ids.len(),
        "dialer_wrapped_nodes": plan.dialer_node_ids.len(),
        "skipped_nodes": plan.skipped_node_ids.len(),
        "anti_loop_rule_count": plan.anti_loop_rules.len(),
        "probe_url": plan.effective_probe_url,
        "warnings": warnings,
        "campus": campus_state,
        "speed_test": speed_test,
        "live_reload_signaled": live_reload_signaled,
    });
    let suspect_suffix = if reference_verdict.reference_suspect {
        " [reference suspect; existing DB baselines preserved]"
    } else {
        ""
    };
    let header = match &reference_node {
        Some(n) => format!(
            "Pre-acceleration speed test ({mode_label} via `{}`, unit: Mbps): {passed_count}/{} relay(s) passed.{suspect_suffix}",
            n.name,
            speed_results.len()
        ),
        None => format!(
            "Pre-acceleration speed test ({mode_label}, unit: Mbps): {passed_count}/{} relay(s) passed.{suspect_suffix}",
            speed_results.len()
        ),
    };
    let mut summary_lines = vec![header];
    if let Some(note) = ref_note {
        summary_lines.push(format!("Note: {}", sanitize_log_line(&note)));
    }
    for w in &warnings {
        summary_lines.push(format!("Warning: {}", sanitize_log_line(w)));
    }
    if let Some(ref fo) = active_relay_failover {
        summary_lines.push(format!(
            "Failover: active relay `{}` failed speed test; switched active_relay_id to `{}` ({}).",
            fo.from_relay_id, fo.to_relay_id, fo.to_relay_name
        ));
    }
    summary_lines.extend(human_lines);
    emit_output(as_json, &out, &summary_lines.join("\n"))
}

const CLI_AFFINITY_MAX_CANDIDATE_RELAYS: usize = 4;
pub(super) const CLI_AFFINITY_BATCH_SIZE: usize = 12;
const CLI_AFFINITY_L0_TIMEOUT: Duration = Duration::from_secs(3);
const CLI_AFFINITY_L0_MAX_LATENCY_MS: f64 = 2500.0;
const CLI_AFFINITY_L0_URL: &str = "https://cp.cloudflare.com/generate_204";

async fn execute_preaccel_select(
    paths: &AppPaths,
    as_json: bool,
    raw_relay_id: &str,
) -> Result<()> {
    let target_id = raw_relay_id.trim().to_string();
    if target_id.is_empty() {
        anyhow::bail!("RELAY_ID_EMPTY: 中转 ID 不能为空");
    }

    // Serialize target existence/enabled validation + SQLite priority promotion + `config.json`
    // revision commit under the short cross-process config write lock (released immediately before
    // signaling desktop/awaiting ACK).
    let (
        target_relay,
        old_cfg,
        cfg,
        old_priorities,
        updated_relays,
        written_rev,
        written_preaccel_bytes,
        written_priorities,
    ) = {
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &paths.root_data_dir,
            Duration::from_secs(3),
        )?;
        let locked_db = open_storage(paths)?;
        let target_relay = locked_db
            .get_preaccel_relay(&target_id)?
            .with_context(|| format!("RELAY_NOT_FOUND: 未找到国内提速中转 `{target_id}`"))?;
        if !target_relay.enabled {
            anyhow::bail!(
                "RELAY_DISABLED: 国内提速中转「{}」(`{target_id}`) 当前处于停用状态，请先启用后再设为首选主力",
                target_relay.name
            );
        }
        let old_cfg = config::load_or_init(paths)?;
        let mut cfg = old_cfg.clone();
        let old_priorities = locked_db.list_preaccel_relay_priorities()?;

        let updated_relays = locked_db.promote_preaccel_relay_to_top_atomic(&target_id)?;
        cfg.preaccel.active_relay_id = Some(target_id.clone());
        cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Fallback;
        cfg.preaccel.auto_failover = true;
        let written_rev = cfg.preaccel.bump_write_revision();
        let written_preaccel_bytes = serde_json::to_vec(&cfg.preaccel).ok();
        let written_priorities: Vec<(String, i32)> = updated_relays
            .iter()
            .map(|r| (r.id.clone(), r.priority))
            .collect();
        if let Err(err) = config::save(paths, &cfg) {
            let _ = locked_db.restore_preaccel_relay_priorities_atomic(&old_priorities);
            return Err(err.into());
        }
        (
            target_relay,
            old_cfg,
            cfg,
            old_priorities,
            updated_relays,
            written_rev,
            written_preaccel_bytes,
            written_priorities,
        )
    };

    let try_conditional_rollback = || -> (bool, bool, Option<String>) {
        // Re-acquire the short cross-process config write lock so ownership check + SQLite
        // priority restore + `config.json` preaccel-only rollback execute atomically without
        // clobbering concurrent non-preaccel edits or newer external preaccel commits.
        let _cfg_lock = match catcloud_core::process_guard::acquire_config_write_lock(
            &paths.root_data_dir,
            Duration::from_secs(3),
        ) {
            Ok(lock) => lock,
            Err(e) => {
                return (
                    false,
                    false,
                    Some(format!("获取跨进程配置写锁校验回滚所有权失败：{e}")),
                );
            }
        };
        if !paths.config_path.is_file() {
            return (
                false,
                false,
                Some("磁盘 config.json 已缺失，已跳过回滚以防止重建默认配置".to_string()),
            );
        }
        let mut disk_cfg = match config::load_or_default(paths) {
            Ok(cfg) => cfg,
            Err(e) => {
                return (
                    false,
                    false,
                    Some(format!("读取磁盘 config.json 校验回滚所有权失败：{e}")),
                );
            }
        };
        let rev_matches = disk_cfg.preaccel.write_revision == written_rev;
        let disk_matches = rev_matches
            && written_preaccel_bytes.as_ref().is_some_and(|expected| {
                serde_json::to_vec(&disk_cfg.preaccel).ok().as_deref() == Some(expected.as_slice())
            });
        if !disk_matches {
            return (
                false,
                true,
                Some("检测到并发配置写入，已跳过回滚以保护较新配置".to_string()),
            );
        }
        let rollback_db = match open_storage(paths) {
            Ok(db) => db,
            Err(e) => {
                return (
                    false,
                    false,
                    Some(format!("打开 DB 校验回滚所有权失败：{e}")),
                );
            }
        };
        match rollback_db.list_preaccel_relay_priorities() {
            Ok(cur) if cur == written_priorities => {}
            Ok(_) => {
                return (
                    false,
                    true,
                    Some("检测到并发中转顺位更新，已跳过回滚以保护较新顺位".to_string()),
                );
            }
            Err(e) => {
                return (
                    false,
                    false,
                    Some(format!("读取 DB 中转顺位校验回滚所有权失败：{e}")),
                );
            }
        }
        // Roll back SQLite priorities FIRST; if SQLite fails, do NOT touch `config.json` so the
        // two resources never diverge into a split-brain state.
        if let Err(e) = rollback_db.restore_preaccel_relay_priorities_atomic(&old_priorities) {
            return (false, false, Some(format!("DB 顺位回滚失败：{e}")));
        }
        let mut restored_preaccel = old_cfg.preaccel.clone();
        // Keep `write_revision` strictly monotonic across rollbacks so a rolled-back state never
        // reuses an earlier revision token.
        restored_preaccel.write_revision = written_rev.wrapping_add(1).max(1);
        disk_cfg.preaccel = restored_preaccel;
        if let Err(e) = config::save(paths, &disk_cfg) {
            let _ = rollback_db.restore_preaccel_relay_priorities_atomic(&written_priorities);
            return (false, false, Some(format!("config.json 回滚失败：{e}")));
        }
        (true, false, None)
    };

    let reload_args = ReloadArgs {
        dry_run: false,
        force: true,
        allow_restart: false,
    };
    let reload_outcome = Box::pin(run_config_reload_with_desktop_handoff_options(
        paths,
        &reload_args,
        DESKTOP_RELOAD_DEFAULT_TIMEOUT,
        None,
        true,
        true,
    ))
    .await;

    let (reload_ok, reload_detail, reload_human) = match reload_outcome {
        Ok(triple) => triple,
        Err(err) => {
            let (rolled_back, superseded, rollback_note) = try_conditional_rollback();
            let rb_suffix = if rolled_back {
                "已自动回滚中转优先级与 config.json"
            } else if superseded {
                "检测到并发写入已保留较新配置（未覆盖回滚）"
            } else {
                "回滚未完全成功，请核查配置与中转顺位"
            };
            let msg = format!(
                "平滑 L2 热重载失败，{rb_suffix}：{}",
                sanitize_log_line(&err.to_string())
            );
            if as_json {
                let mut err_out = json!({
                    "ok": false,
                    "sanitized": true,
                    "saved": !rolled_back,
                    "rolled_back": rolled_back,
                    "superseded_by_concurrent_write": superseded,
                    "rollback_note": rollback_note,
                    "relay_id": &target_id,
                    "relay_name": &target_relay.name,
                    "error": &msg,
                });
                sanitize_json_value(&mut err_out);
                emit_output(true, &err_out, "")?;
                return Err(AlreadyEmittedJsonError(msg).into());
            }
            anyhow::bail!("{msg}");
        }
    };

    if !reload_ok {
        let is_timed_out = reload_detail
            .get("timed_out")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_rejected = reload_detail
            .get("rejected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        // Never blindly roll back DB & config.json on a desktop ACK timeout (`timed_out=true,
        // rejected=false`): the desktop instance may have already applied (or still be applying)
        // this request, or another CLI write may have superseded it.
        if is_timed_out && !is_rejected {
            let msg = format!(
                "配置与中转置顶已保存，但等待桌面端热重载确认超时（未回滚，桌面端可能正在应用或已完成）：{}",
                sanitize_log_line(&reload_human)
            );
            if as_json {
                let mut err_out = json!({
                    "ok": false,
                    "sanitized": true,
                    "saved": true,
                    "timed_out": true,
                    "rejected": false,
                    "rolled_back": false,
                    "relay_id": &target_id,
                    "relay_name": &target_relay.name,
                    "error": &msg,
                    "reload_detail": &reload_detail,
                });
                sanitize_json_value(&mut err_out);
                emit_output(true, &err_out, "")?;
                return Err(AlreadyEmittedJsonError(msg).into());
            }
            anyhow::bail!("{msg}");
        }

        let (rolled_back, superseded, rollback_note) = try_conditional_rollback();
        let rb_suffix = if rolled_back {
            "已自动回滚中转优先级与 config.json"
        } else if superseded {
            "检测到并发写入已跳过回滚以保护较新配置"
        } else {
            "回滚未完全成功，请核查配置与中转顺位"
        };
        let msg = format!(
            "主核拒绝了平滑 L2 热重载，{rb_suffix}：{}",
            sanitize_log_line(&reload_human)
        );
        if as_json {
            let mut err_out = json!({
                "ok": false,
                "sanitized": true,
                "saved": !rolled_back,
                "timed_out": false,
                "rejected": is_rejected,
                "rolled_back": rolled_back,
                "superseded_by_concurrent_write": superseded,
                "rollback_note": rollback_note,
                "relay_id": &target_id,
                "relay_name": &target_relay.name,
                "error": &msg,
                "reload_detail": &reload_detail,
            });
            sanitize_json_value(&mut err_out);
            emit_output(true, &err_out, "")?;
            return Err(AlreadyEmittedJsonError(msg).into());
        }
        anyhow::bail!("{msg}");
    }

    let reload_level = reload_detail
        .get("level")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let reload_via = reload_detail
        .get("via")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let reload_error = reload_detail
        .get("error")
        .and_then(Value::as_str)
        .map(sanitize_log_line);
    let reloaded = match reload_level.as_deref() {
        Some("l2_hot_reload") | Some("l3_restart") => true,
        Some("state_synced") => false,
        _ => {
            reload_detail
                .get("hot_reloaded")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || (reload_detail
                    .get("applied")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && reload_level.as_deref() != Some("state_synced"))
        }
    };
    let selector_synced = reload_detail
        .get("preaccel_selector_synced")
        .and_then(Value::as_bool);
    let live_relay = reload_detail
        .get("preaccel_live_relay")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let redacted_relays: Vec<PreAccelRelay> = updated_relays
        .iter()
        .map(redact_relay_for_readonly)
        .collect();
    let promoted_priority = updated_relays
        .iter()
        .find(|r| r.id == target_id)
        .map(|r| r.priority)
        .unwrap_or(1);

    let mut out = json!({
        "ok": true,
        "sanitized": true,
        "saved": true,
        "relay_id": &target_id,
        "relay_name": &target_relay.name,
        "priority": promoted_priority,
        "dispatch_strategy": cfg.preaccel.dispatch_strategy.as_str(),
        "reloaded": reloaded,
        "reload_via": &reload_via,
        "reload_level": &reload_level,
        "reload_error": &reload_error,
        "selector_synced": selector_synced,
        "live_relay": &live_relay,
        "reload_detail": &reload_detail,
        "relays": redacted_relays,
    });
    sanitize_json_value(&mut out);

    let reload_note = if reload_level.as_deref() == Some("state_synced") || !reloaded {
        "主核当前未运行，已更新配置与界面状态（下次启动自动生效）。".to_string()
    } else if selector_synced == Some(false) {
        let detail = reload_error
            .as_deref()
            .map(|e| format!("（详情：{e}）"))
            .unwrap_or_default();
        let actual_hint = live_relay
            .as_deref()
            .map(|r| format!("，当前读回承载：{r}"))
            .unwrap_or_default();
        format!(
            "配置已保存，但主核外层预加速选择器同步未确认{actual_hint}{detail}，请稍后复核实时承载中转。"
        )
    } else if reload_via.as_deref() == Some("direct_controller") {
        "已通过直连控制器更新配置并热重载（未经过桌面端选择器协调）。".to_string()
    } else if let Some(ref actual) = live_relay {
        let verb = if reload_level.as_deref() == Some("unchanged") {
            "运行配置未变，已直接协调解除外层旧钉选"
        } else {
            "已通过平滑 L2 热重载解除旧钉选"
        };
        if actual == target_relay.name.trim() {
            format!("{verb}并立即生效（当前实际承载：{actual}）。")
        } else {
            format!("{verb}，当前 Fallback 健康组实际承载为「{actual}」（待目标恢复健康后自动切入）。")
        }
    } else if reload_level.as_deref() == Some("unchanged") {
        "运行配置无变化，已跳过核心重载并同步界面。".to_string()
    } else {
        "已通过平滑 L2 热重载同步配置。".to_string()
    };
    let human = format!(
        "已将国内提速中转「{}」(`{}`) 置顶为首选主力（优先级 #{}，策略=fallback）；{}",
        target_relay.name, target_id, promoted_priority, reload_note
    );
    emit_output(as_json, &out, &human)
}

pub(super) async fn probe_nodes_l0_via_relay(
    mihomo_bin: &Path,
    probe_temp_dir: &Path,
    job_guard: &JobGuard,
    rep_nodes: &[ProxyNode],
    relay: &PreAccelRelay,
    skip_443_native: bool,
) -> Result<HashSet<String>> {
    if rep_nodes.is_empty() {
        return Ok(HashSet::new());
    }
    // Clone nodes in memory with `preaccel_override = Some(true)` so `IsolatedProbeCore`
    // genuinely wraps `entry_direct_verified` (`entry_is_cn = 2`) representatives through `relay`
    // without ever mutating SQLite or clearing `entry_is_cn = 2`.
    let forced_nodes: Vec<ProxyNode> = rep_nodes
        .iter()
        .map(|n| {
            let mut cloned = n.clone();
            cloned.entry_direct_verified = false;
            cloned.preaccel_override = Some(true);
            cloned
        })
        .collect();

    let core = IsolatedProbeCore::spawn_with_preaccel(
        mihomo_bin,
        probe_temp_dir,
        job_guard,
        &forced_nodes,
        Some(relay),
        skip_443_native,
    )
    .await?;

    let sem = Arc::new(tokio::sync::Semaphore::new(8));
    let mut join_set = tokio::task::JoinSet::new();
    for binding in core.bindings().to_vec() {
        let sem_clone = Arc::clone(&sem);
        join_set.spawn(async move {
            let Ok(_permit) = sem_clone.acquire_owned().await else {
                return (binding.node_id, false);
            };
            let started = Instant::now();
            let passed = match build_isolated_http_client(binding.listen_port, CLI_AFFINITY_L0_TIMEOUT)
            {
                Ok(client) => match client.get(CLI_AFFINITY_L0_URL).send().await {
                    Ok(resp) => {
                        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                        resp.status().as_u16() == 204
                            && elapsed_ms.is_finite()
                            && elapsed_ms <= CLI_AFFINITY_L0_MAX_LATENCY_MS
                    }
                    Err(_) => false,
                },
                Err(_) => false,
            };
            (binding.node_id, passed)
        });
    }

    let mut passed_node_ids: HashSet<String> = HashSet::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok((node_id, true)) = joined {
            passed_node_ids.insert(node_id);
        }
    }
    let _ = core.shutdown().await;
    Ok(passed_node_ids)
}

pub(super) fn select_all_healthy_physical_host_relays_for_affinity(
    enabled_relays: &[PreAccelRelay],
    exclude_physical_host: Option<&str>,
) -> Vec<PreAccelRelay> {
    let excluded = exclude_physical_host
        .map(normalize_relay_host_key)
        .filter(|h| !h.is_empty());
    let healthy: Vec<PreAccelRelay> = enabled_relays
        .iter()
        .filter(|r| {
            if !r.enabled || r.server.trim().is_empty() || r.port == 0 {
                return false;
            }
            if is_relay_degraded_in_pool(r, enabled_relays) {
                return false;
            }
            if let Some(ref ex) = excluded {
                let host = normalize_relay_host_key(&r.server);
                if !host.is_empty() && host == *ex {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();
    select_physical_host_relays(&healthy).primary_host_relays
}

pub(super) fn select_healthy_candidate_relays_for_affinity(
    enabled_relays: &[PreAccelRelay],
    exclude_physical_host: Option<&str>,
) -> Vec<PreAccelRelay> {
    select_all_healthy_physical_host_relays_for_affinity(enabled_relays, exclude_physical_host)
        .into_iter()
        .take(CLI_AFFINITY_MAX_CANDIDATE_RELAYS)
        .collect()
}

/// Filter healthy physical-host representative relays BEFORE applying the 4-relay cap so newly
/// added 5th+ physical hosts are never starved when earlier 4 hosts were already tested.
pub(super) fn select_candidate_relays_for_affinity_reprobe(
    enabled_relays: &[PreAccelRelay],
    target_hosts: &[String],
    affinities: &HashMap<String, HostRelayAffinity>,
    force: bool,
) -> Vec<PreAccelRelay> {
    let all_healthy_reps = select_all_healthy_physical_host_relays_for_affinity(enabled_relays, None);
    if force {
        return all_healthy_reps
            .into_iter()
            .take(CLI_AFFINITY_MAX_CANDIDATE_RELAYS)
            .collect();
    }
    all_healthy_reps
        .into_iter()
        .filter(|relay| {
            let relay_host_key = normalize_relay_host_key(&relay.server);
            !relay_host_key.is_empty()
                && target_hosts.iter().any(|host_key| {
                    !affinities.get(host_key).is_some_and(|aff| {
                        aff.tested_relay_hosts
                            .iter()
                            .any(|h| normalize_relay_host_key(h) == relay_host_key)
                    })
                })
        })
        .take(CLI_AFFINITY_MAX_CANDIDATE_RELAYS)
        .collect()
}

/// Merge new affinity probe results with an existing DB row before calling
/// `upsert_host_relay_affinity`:
/// - Preserves any previously verified `relay_ids` that still exist in `preaccel_relays`
///   (including temporarily disabled relays so re-enabling them restores affinity cleanly);
/// - Takes the normalized union of existing and newly tested `tested_relay_hosts`.
pub(super) fn merge_host_relay_affinity_for_persist(
    existing: Option<&HostRelayAffinity>,
    new_relay_ids: &[String],
    new_tested_relay_hosts: impl IntoIterator<Item = String>,
    all_existing_relay_ids: &HashSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut merged_relay_ids: Vec<String> = Vec::new();
    let mut seen_relays: HashSet<String> = HashSet::new();
    if let Some(prev) = existing {
        for rid in &prev.relay_ids {
            let trimmed = rid.trim();
            if !trimmed.is_empty()
                && all_existing_relay_ids.contains(trimmed)
                && seen_relays.insert(trimmed.to_string())
            {
                merged_relay_ids.push(trimmed.to_string());
            }
        }
    }
    for rid in new_relay_ids {
        let trimmed = rid.trim();
        if !trimmed.is_empty() && seen_relays.insert(trimmed.to_string()) {
            merged_relay_ids.push(trimmed.to_string());
        }
    }

    let mut tested_set: BTreeSet<String> = BTreeSet::new();
    if let Some(prev) = existing {
        for h in &prev.tested_relay_hosts {
            let norm = normalize_relay_host_key(h);
            if !norm.is_empty() {
                tested_set.insert(norm);
            }
        }
    }
    for h in new_tested_relay_hosts {
        let norm = normalize_relay_host_key(&h);
        if !norm.is_empty() {
            tested_set.insert(norm);
        }
    }
    (merged_relay_ids, tested_set.into_iter().collect())
}

fn pick_representative_node_for_host<'a>(
    all_nodes: &'a [ProxyNode],
    host_key: &str,
) -> Option<&'a ProxyNode> {
    let mut best: Option<&'a ProxyNode> = None;
    let mut best_rank: (u8, u8, u8) = (u8::MAX, u8::MAX, u8::MAX);
    for node in all_nodes {
        if !node.enabled
            || node.has_effective_chain_dialer()
            || node.is_udp_only_transport()
            || node.preaccel_override == Some(false)
        {
            continue;
        }
        if normalize_affinity_host_key(&node.server) != host_key {
            continue;
        }
        let rank = (
            u8::from(!node.entry_direct_verified),
            u8::from(is_ipv6_only_node(node)),
            u8::from(is_info_placeholder_node(node)),
        );
        if rank < best_rank {
            best_rank = rank;
            best = Some(node);
        }
    }
    best
}

fn inspect_host_443_and_overseas_flags(all_nodes: &[ProxyNode], host_key: &str) -> (bool, bool) {
    let mut has_native_443 = false;
    let mut saw_any = false;
    let mut all_confirmed_overseas = true;
    for node in all_nodes {
        if !node.enabled
            || node.has_effective_chain_dialer()
            || node.is_udp_only_transport()
            || node.preaccel_override == Some(false)
        {
            continue;
        }
        if normalize_affinity_host_key(&node.server) != host_key {
            continue;
        }
        saw_any = true;
        if node.is_443_native {
            has_native_443 = true;
        }
        if node.entry_direct_verified || node.entry_is_cn != Some(false) {
            all_confirmed_overseas = false;
        }
    }
    (has_native_443, saw_any && all_confirmed_overseas)
}

fn can_unlock_host_to_global_pool_cli(
    distinct_enabled_physical_hosts: usize,
    healthy_physical_hosts_count: usize,
    passed_physical_hosts_count: usize,
    host_has_native_443: bool,
    host_confirmed_overseas: bool,
) -> bool {
    if distinct_enabled_physical_hosts == 0
        || healthy_physical_hosts_count < distinct_enabled_physical_hosts
        || passed_physical_hosts_count < distinct_enabled_physical_hosts
    {
        return false;
    }
    if distinct_enabled_physical_hosts >= 2 {
        true
    } else {
        !host_has_native_443 || host_confirmed_overseas
    }
}

/// Merge partial-pass `--force` unlock probe results back into `host_relay_affinity`:
/// drops enabled relays belonging to tested physical hosts that failed this probe while retaining
/// still-existing disabled/untested relay IDs and appending all newly verified passing `relay_ids`.
fn merge_partial_unlock_affinity_for_persist(
    existing: Option<&HostRelayAffinity>,
    passed_relay_ids: &[String],
    tested_physical_hosts: &HashSet<String>,
    enabled_relay_host_by_id: &HashMap<&str, String>,
    all_existing_relay_ids: &HashSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut merged_relay_ids: Vec<String> = Vec::new();
    let mut seen_relays: HashSet<String> = HashSet::new();
    if let Some(prev) = existing {
        for rid in &prev.relay_ids {
            let trimmed = rid.trim();
            if trimmed.is_empty() || !all_existing_relay_ids.contains(trimmed) {
                continue;
            }
            let covered_by_probe = enabled_relay_host_by_id
                .get(trimmed)
                .is_some_and(|hk| tested_physical_hosts.contains(hk));
            if !covered_by_probe && seen_relays.insert(trimmed.to_string()) {
                merged_relay_ids.push(trimmed.to_string());
            }
        }
    }
    for rid in passed_relay_ids {
        let trimmed = rid.trim();
        if !trimmed.is_empty() && seen_relays.insert(trimmed.to_string()) {
            merged_relay_ids.push(trimmed.to_string());
        }
    }

    let mut tested_set: BTreeSet<String> = BTreeSet::new();
    if let Some(prev) = existing {
        for h in &prev.tested_relay_hosts {
            let norm = normalize_relay_host_key(h);
            if !norm.is_empty() {
                tested_set.insert(norm);
            }
        }
    }
    for h in tested_physical_hosts {
        let norm = normalize_relay_host_key(h);
        if !norm.is_empty() {
            tested_set.insert(norm);
        }
    }
    (merged_relay_ids, tested_set.into_iter().collect())
}

async fn execute_preaccel_probe_affinity(
    paths: &AppPaths,
    as_json: bool,
    force: bool,
) -> Result<()> {
    let cfg = config::load_or_default(paths)?;
    let db = open_storage(paths)?;
    let direct_hosts = db.list_direct_verified_node_hosts()?;
    let affinities: HashMap<String, HostRelayAffinity> = db.list_host_relay_affinities()?;
    let all_relays = db.list_preaccel_relays(false)?;
    let all_existing_relay_ids: HashSet<String> =
        all_relays.iter().map(|r| r.id.clone()).collect();
    let enabled_relays: Vec<PreAccelRelay> =
        all_relays.into_iter().filter(|r| r.enabled).collect();
    let all_nodes = db.list_nodes()?;

    let enabled_relay_ids: HashSet<&str> = enabled_relays
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.id.as_str())
        .collect();
    let enabled_relay_host_by_id: HashMap<&str, String> = enabled_relays
        .iter()
        .filter(|r| r.enabled)
        .map(|r| (r.id.as_str(), normalize_relay_host_key(&r.server)))
        .collect();

    let target_hosts: Vec<String> = if force {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for raw_host in &direct_hosts {
            let host_key = normalize_affinity_host_key(raw_host);
            if host_key.is_empty() || !seen.insert(host_key.clone()) {
                continue;
            }
            let has_active_affinity = affinities.get(&host_key).is_some_and(|aff| {
                aff.relay_ids
                    .iter()
                    .any(|rid| enabled_relay_ids.contains(rid.as_str()))
            });
            if !has_active_affinity {
                out.push(host_key);
            }
        }
        out
    } else {
        list_direct_hosts_eligible_for_relay_reprobe(&direct_hosts, &affinities, &enabled_relays)
    };

    // When `--force` is requested, re-check EVERY host currently bound to an active narrow
    // affinity (including `entry_is_cn == 2` hosts) so hosts that now pass the full healthy
    // global relay pool can atomically unlock (`DELETE host_relay_affinity` + clear `entry_is_cn = 2`).
    let narrow_unlock_hosts: Vec<String> = if force {
        let mut out: Vec<String> = affinities
            .iter()
            .filter_map(|(hk, aff)| {
                let norm = normalize_affinity_host_key(hk);
                if norm.is_empty() {
                    return None;
                }
                let has_active = aff
                    .relay_ids
                    .iter()
                    .any(|rid| enabled_relay_ids.contains(rid.as_str()));
                if has_active { Some(norm) } else { None }
            })
            .collect();
        out.sort();
        out.dedup();
        out
    } else {
        Vec::new()
    };

    let host_sel = select_physical_host_relays(&enabled_relays);
    let distinct_enabled_physical_hosts = host_sel.distinct_host_count;
    let healthy_physical_relays: Vec<PreAccelRelay> = {
        let healthy: Vec<PreAccelRelay> = enabled_relays
            .iter()
            .filter(|r| !is_relay_degraded_in_pool(r, &enabled_relays))
            .cloned()
            .collect();
        select_physical_host_relays(&healthy).primary_host_relays
    };
    let unlock_check_relays: Vec<PreAccelRelay> = healthy_physical_relays.clone();

    let candidate_relays = if force {
        healthy_physical_relays.clone()
    } else {
        select_candidate_relays_for_affinity_reprobe(
            &enabled_relays,
            &target_hosts,
            &affinities,
            false,
        )
    };

    let has_direct_work = !target_hosts.is_empty() && !candidate_relays.is_empty();
    let has_unlock_work = force && !narrow_unlock_hosts.is_empty() && !unlock_check_relays.is_empty();

    if !has_direct_work && !has_unlock_work {
        let message = if target_hosts.is_empty() && narrow_unlock_hosts.is_empty() {
            if force {
                "当前没有需要重新匹配的直连降级主机或待复核解锁的窄亲和主机。"
                    .to_string()
            } else {
                "当前没有待按新中转重判的直连主机（全部直连主机均已测试过现有健康中转物理机）。"
                    .to_string()
            }
        } else {
            "当前没有可用的健康国内提速中转，无法执行亲和探测。".to_string()
        };
        let mut out = json!({
            "ok": true,
            "sanitized": true,
            "force": force,
            "checked_hosts": 0usize,
            "matched_hosts": [],
            "still_direct_hosts": [],
            "unlocked_hosts": [],
            "bindings": [],
            "reloaded": false,
            "message": &message,
        });
        sanitize_json_value(&mut out);
        return emit_output(as_json, &out, &message);
    }

    let bin_res = resolve_mihomo_binary(&cfg, paths, &[], false)?;
    let Some(mihomo_bin) = bin_res.path else {
        let checked_candidates = format_paths_with_reveal(&bin_res.checked_candidates, false);
        let download_guidance = bin_res
            .download_guidance
            .as_ref()
            .map(redact_download_guidance);
        let human = match &download_guidance {
            Some(g) => format!("亲和探测失败：未找到 Mihomo 核心。{}", g.instructions),
            None => "亲和探测失败：未找到 Mihomo 核心。".to_string(),
        };
        let out = json!({
            "ok": false,
            "sanitized": true,
            "reason": "mihomo binary not found",
            "checked_candidates": checked_candidates,
            "download_guidance": download_guidance,
            "error": &human,
        });
        if as_json {
            emit_output(true, &out, "")?;
            return Err(AlreadyEmittedJsonError(human).into());
        }
        anyhow::bail!("{human}");
    };

    let mut rep_by_host: HashMap<String, ProxyNode> = HashMap::new();
    let mut ordered_check_hosts: Vec<String> = Vec::new();
    if has_direct_work {
        for host_key in target_hosts {
            if let Some(rep) = pick_representative_node_for_host(&all_nodes, &host_key) {
                rep_by_host.insert(host_key.clone(), rep.clone());
                ordered_check_hosts.push(host_key);
            }
        }
    }

    let mut unlock_rep_by_host: HashMap<String, ProxyNode> = HashMap::new();
    let mut ordered_unlock_hosts: Vec<String> = Vec::new();
    if has_unlock_work {
        for host_key in narrow_unlock_hosts {
            if let Some(rep) = pick_representative_node_for_host(&all_nodes, &host_key) {
                unlock_rep_by_host.insert(host_key.clone(), rep.clone());
                ordered_unlock_hosts.push(host_key);
            }
        }
    }

    if ordered_check_hosts.is_empty() && ordered_unlock_hosts.is_empty() {
        let message = "待检测主机均无可用代表节点（已跳过停用/纯 UDP/强制直连节点）。".to_string();
        let mut out = json!({
            "ok": true,
            "sanitized": true,
            "force": force,
            "checked_hosts": 0usize,
            "matched_hosts": [],
            "still_direct_hosts": [],
            "unlocked_hosts": [],
            "bindings": [],
            "reloaded": false,
            "message": &message,
        });
        sanitize_json_value(&mut out);
        return emit_output(as_json, &out, &message);
    }

    let job_guard = JobGuard::new()?;
    let probe_temp_dir = paths.runtime_dir.join("probe-tmp");
    std::fs::create_dir_all(&probe_temp_dir)?;

    let mut matched_relays_by_host: HashMap<String, Vec<PreAccelRelay>> = HashMap::new();
    let mut newly_tested_relay_hosts: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut actually_checked_hosts: HashSet<String> = HashSet::new();

    for relay in &candidate_relays {
        let relay_host_key = normalize_relay_host_key(&relay.server);
        if relay_host_key.is_empty() {
            continue;
        }
        let hosts_for_relay: Vec<String> = ordered_check_hosts
            .iter()
            .filter(|host_key| {
                if !force && matched_relays_by_host.contains_key(*host_key) {
                    return false;
                }
                let Some(rep) = rep_by_host.get(*host_key) else {
                    return false;
                };
                if is_ipv6_only_node(rep) && !relay.supports_ipv6 {
                    return false;
                }
                if !force {
                    let already_tested = affinities.get(*host_key).is_some_and(|aff| {
                        aff.tested_relay_hosts
                            .iter()
                            .any(|h| normalize_relay_host_key(h) == relay_host_key)
                    });
                    if already_tested {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        if hosts_for_relay.is_empty() {
            continue;
        }

        for chunk in hosts_for_relay.chunks(CLI_AFFINITY_BATCH_SIZE) {
            let mut batch_reps: Vec<ProxyNode> = Vec::with_capacity(chunk.len());
            let mut host_by_node_id: HashMap<String, String> = HashMap::with_capacity(chunk.len());
            for host_key in chunk {
                if let Some(rep) = rep_by_host.get(host_key) {
                    batch_reps.push(rep.clone());
                    host_by_node_id.insert(rep.id.clone(), host_key.clone());
                    actually_checked_hosts.insert(host_key.clone());
                    newly_tested_relay_hosts
                        .entry(host_key.clone())
                        .or_default()
                        .insert(relay_host_key.clone());
                }
            }

            let passed_ids = Box::pin(probe_nodes_l0_via_relay(
                &mihomo_bin,
                &probe_temp_dir,
                &job_guard,
                &batch_reps,
                relay,
                cfg.preaccel.skip_443_native,
            ))
            .await?;

            for node_id in passed_ids {
                if let Some(host_key) = host_by_node_id.get(&node_id) {
                    let entry = matched_relays_by_host.entry(host_key.clone()).or_default();
                    if !entry.iter().any(|r| r.id == relay.id) {
                        entry.push(relay.clone());
                    }
                }
            }
        }
    }

    // Re-check narrow-affinity hosts (including `entry_is_cn == 2`) under `--force`:
    // - Unlock atomically (`DELETE host_relay_affinity` + clear `entry_is_cn = 2 -> NULL`) ONLY
    //   when the strict global pool unlock gate passes;
    // - On partial pass, persist the actually reachable `relay_ids` back into `host_relay_affinity`
    //   while strictly preserving `entry_is_cn = 2`.
    let mut unlocked_hosts: Vec<String> = Vec::new();
    let mut unlock_updated_bindings: Vec<(String, PreAccelRelay)> = Vec::new();
    if !ordered_unlock_hosts.is_empty() && !unlock_check_relays.is_empty() {
        let mut unlock_passed_relays: HashMap<String, Vec<PreAccelRelay>> = HashMap::new();
        let mut unlock_tested_hosts: HashMap<String, HashSet<String>> = HashMap::new();
        for relay in &unlock_check_relays {
            let relay_host_key = normalize_relay_host_key(&relay.server);
            if relay_host_key.is_empty() {
                continue;
            }
            let hosts_for_relay: Vec<String> = ordered_unlock_hosts
                .iter()
                .filter(|host_key| {
                    unlock_rep_by_host
                        .get(*host_key)
                        .is_some_and(|rep| !(is_ipv6_only_node(rep) && !relay.supports_ipv6))
                })
                .cloned()
                .collect();
            for chunk in hosts_for_relay.chunks(CLI_AFFINITY_BATCH_SIZE) {
                let mut batch_reps: Vec<ProxyNode> = Vec::with_capacity(chunk.len());
                let mut host_by_node_id: HashMap<String, String> = HashMap::with_capacity(chunk.len());
                for host_key in chunk {
                    if let Some(rep) = unlock_rep_by_host.get(host_key) {
                        batch_reps.push(rep.clone());
                        host_by_node_id.insert(rep.id.clone(), host_key.clone());
                        unlock_tested_hosts
                            .entry(host_key.clone())
                            .or_default()
                            .insert(relay_host_key.clone());
                    }
                }
                if batch_reps.is_empty() {
                    continue;
                }
                if let Ok(passed_ids) = Box::pin(probe_nodes_l0_via_relay(
                    &mihomo_bin,
                    &probe_temp_dir,
                    &job_guard,
                    &batch_reps,
                    relay,
                    cfg.preaccel.skip_443_native,
                ))
                .await
                {
                    for node_id in passed_ids {
                        if let Some(host_key) = host_by_node_id.get(&node_id) {
                            let entry = unlock_passed_relays.entry(host_key.clone()).or_default();
                            if !entry.iter().any(|r| r.id == relay.id) {
                                entry.push(relay.clone());
                            }
                        }
                    }
                }
            }
        }
        for host_key in &ordered_unlock_hosts {
            let passed_relays = unlock_passed_relays
                .get(host_key)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let passed_phys: HashSet<String> = passed_relays
                .iter()
                .map(|r| normalize_relay_host_key(&r.server))
                .filter(|h| !h.is_empty())
                .collect();
            let (host_has_native_443, host_confirmed_overseas) =
                inspect_host_443_and_overseas_flags(&all_nodes, host_key);
            if can_unlock_host_to_global_pool_cli(
                distinct_enabled_physical_hosts,
                healthy_physical_relays.len(),
                passed_phys.len(),
                host_has_native_443,
                host_confirmed_overseas,
            ) {
                let (deleted, cleared) = db
                    .unlock_host_affinity_and_clear_direct_verified(host_key)
                    .unwrap_or((false, 0));
                if deleted || cleared > 0 {
                    unlocked_hosts.push(host_key.clone());
                }
            } else if !passed_relays.is_empty() {
                let passed_ids: Vec<String> = passed_relays.iter().map(|r| r.id.clone()).collect();
                let tested_hosts = unlock_tested_hosts
                    .get(host_key)
                    .cloned()
                    .unwrap_or_default();
                let (updated_ids, updated_tested) = merge_partial_unlock_affinity_for_persist(
                    affinities.get(host_key),
                    &passed_ids,
                    &tested_hosts,
                    &enabled_relay_host_by_id,
                    &all_existing_relay_ids,
                );
                let prev = affinities.get(host_key);
                let changed = prev.is_none_or(|p| {
                    p.relay_ids != updated_ids || p.tested_relay_hosts != updated_tested
                });
                if changed {
                    db.upsert_host_relay_affinity(host_key, &updated_ids, &updated_tested)?;
                    unlock_updated_bindings.push((host_key.clone(), passed_relays[0].clone()));
                }
            }
        }
    }

    let _ = std::fs::remove_dir(&probe_temp_dir);

    let mut matched_hosts: Vec<String> = Vec::new();
    let mut still_direct_hosts: Vec<String> = Vec::new();
    let mut bindings: Vec<Value> = Vec::new();

    for (host_key, rep_relay) in &unlock_updated_bindings {
        matched_hosts.push(host_key.clone());
        bindings.push(json!({
            "host": redact_ip_or_host(host_key),
            "relay_id": &rep_relay.id,
            "relay_name": &rep_relay.name,
        }));
    }

    for host_key in &ordered_check_hosts {
        if !actually_checked_hosts.contains(host_key) {
            continue;
        }
        let new_tested_hosts = newly_tested_relay_hosts.remove(host_key).unwrap_or_default();
        let passed_relays = matched_relays_by_host
            .get(host_key)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let passed_phys: HashSet<String> = passed_relays
            .iter()
            .map(|r| normalize_relay_host_key(&r.server))
            .filter(|h| !h.is_empty())
            .collect();
        let (host_has_native_443, host_confirmed_overseas) =
            inspect_host_443_and_overseas_flags(&all_nodes, host_key);

        if force
            && can_unlock_host_to_global_pool_cli(
                distinct_enabled_physical_hosts,
                healthy_physical_relays.len(),
                passed_phys.len(),
                host_has_native_443,
                host_confirmed_overseas,
            )
        {
            let (deleted, cleared) = db
                .unlock_host_affinity_and_clear_direct_verified(host_key)
                .unwrap_or((false, 0));
            if deleted || cleared > 0 {
                unlocked_hosts.push(host_key.clone());
                continue;
            }
        }

        let new_relays: Vec<String> = passed_relays.iter().map(|r| r.id.clone()).collect();
        // Retain previously verified affinity relay IDs still present in `preaccel_relays`
        // (including temporarily disabled relays) plus newly verified passing IDs, and NEVER
        // wipe `entry_is_cn = 2` on partial pass so disabling relays cleanly falls back to direct.
        let (merged_relay_ids, merged_tested) = merge_host_relay_affinity_for_persist(
            affinities.get(host_key),
            &new_relays,
            new_tested_hosts,
            &all_existing_relay_ids,
        );
        db.upsert_host_relay_affinity(host_key, &merged_relay_ids, &merged_tested)?;

        if let Some(matched_relay) = passed_relays.first() {
            matched_hosts.push(host_key.clone());
            bindings.push(json!({
                "host": redact_ip_or_host(host_key),
                "relay_id": &matched_relay.id,
                "relay_name": &matched_relay.name,
            }));
        } else {
            still_direct_hosts.push(host_key.clone());
        }
    }
    drop(db);

    // Synchronously backfill GeoIP `entry_is_cn` (`0`/`1`) for unlocked hosts before hot reload.
    if !unlocked_hosts.is_empty() {
        let mmdb_path = ["Country.mmdb", "country.mmdb"]
            .iter()
            .map(|name| paths.runtime_dir.join(name))
            .find(|p| p.is_file());
        let classified = classify_443_hosts_is_cn(&unlocked_hosts, mmdb_path.as_deref()).await;
        if !classified.is_empty() {
            if let Ok(geo_db) = open_storage(paths) {
                let _ = geo_db.update_nodes_entry_is_cn_by_server(&classified);
            }
        }
    }

    let mut reloaded = false;
    let mut reload_warning: Option<String> = None;
    if !matched_hosts.is_empty() || !unlocked_hosts.is_empty() {
        let reload_args = ReloadArgs {
            dry_run: false,
            force: true,
            allow_restart: false,
        };
        match Box::pin(run_config_reload_with_desktop_handoff(
            paths,
            &reload_args,
            DESKTOP_RELOAD_DEFAULT_TIMEOUT,
            None,
            true,
        ))
        .await
        {
            Ok((true, reload_detail, _)) => {
                reloaded = reload_detail
                    .get("applied")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || reload_detail
                        .get("hot_reloaded")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
            }
            Ok((false, _, human)) => {
                reload_warning = Some(sanitize_log_line(&human));
            }
            Err(err) => {
                reload_warning = Some(sanitize_log_line(&err.to_string()));
            }
        }
    }

    let checked_hosts = matched_hosts.len() + still_direct_hosts.len() + ordered_unlock_hosts.len();
    let redacted_matched: Vec<String> = matched_hosts.iter().map(|h| redact_ip_or_host(h)).collect();
    let redacted_still_direct: Vec<String> = still_direct_hosts
        .iter()
        .map(|h| redact_ip_or_host(h))
        .collect();
    let redacted_unlocked: Vec<String> =
        unlocked_hosts.iter().map(|h| redact_ip_or_host(h)).collect();

    let message = if matched_hosts.is_empty() && unlocked_hosts.is_empty() {
        format!(
            "已探测 {checked_hosts} 台主机（覆盖 {} 台候选物理主机中转），暂未找到新可达提速中转或可解锁历史窄亲和。",
            candidate_relays.len().max(unlock_check_relays.len())
        )
    } else if reloaded {
        format!(
            "已探测 {checked_hosts} 台主机：{} 台新绑定亲和提速中转，{} 台解锁历史窄亲和回归全局双活，已完成平滑 L2 热重载（{} 台保持直连）。",
            matched_hosts.len(),
            unlocked_hosts.len(),
            still_direct_hosts.len()
        )
    } else {
        format!(
            "已探测 {checked_hosts} 台主机：{} 台新绑定亲和提速中转，{} 台解锁历史窄亲和回归全局双活（已写入数据库，待主核运行或重载生效；{} 台保持直连）。",
            matched_hosts.len(),
            unlocked_hosts.len(),
            still_direct_hosts.len()
        )
    };

    let mut out = json!({
        "ok": true,
        "sanitized": true,
        "force": force,
        "checked_hosts": checked_hosts,
        "matched_hosts": redacted_matched,
        "still_direct_hosts": redacted_still_direct,
        "unlocked_hosts": redacted_unlocked,
        "bindings": bindings,
        "reloaded": reloaded,
        "reload_warning": reload_warning,
        "message": &message,
    });
    sanitize_json_value(&mut out);

    let mut lines = vec![message];
    for host_key in &matched_hosts {
        let matched_opt = matched_relays_by_host
            .get(host_key)
            .and_then(|list| list.first())
            .or_else(|| {
                unlock_updated_bindings
                    .iter()
                    .find(|(hk, _)| hk == host_key)
                    .map(|(_, r)| r)
            });
        if let Some(relay) = matched_opt {
            lines.push(format!(
                "- {} -> {} ({})",
                redact_ip_or_host(host_key),
                relay.name,
                relay.id
            ));
        }
    }
    emit_output(as_json, &out, &lines.join("\n"))
}

#[cfg(test)]
pub(super) fn select_preaccel_speed_reference_node(
    cfg: &AppConfig,
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    requested_node_id: Option<&str>,
    relay_supports_ipv6: bool,
) -> Result<(Option<ProxyNode>, Option<String>)> {
    let empty_snaps = HashMap::new();
    select_preaccel_speed_reference_node_with_snapshots(
        cfg,
        groups,
        nodes,
        &empty_snaps,
        requested_node_id,
        relay_supports_ipv6,
    )
}

pub(super) fn select_preaccel_speed_reference_node_with_snapshots(
    cfg: &AppConfig,
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    requested_node_id: Option<&str>,
    relay_supports_ipv6: bool,
) -> Result<(Option<ProxyNode>, Option<String>)> {
    if let Some(nid) = requested_node_id.map(str::trim).filter(|s| !s.is_empty()) {
        let node = nodes
            .iter()
            .find(|n| n.id == nid)
            .cloned()
            .with_context(|| format!("reference node `{nid}` not found"))?;
        if node.is_udp_only_transport() {
            anyhow::bail!(
                "reference node `{nid}` uses UDP-only transport (`{}`) and cannot chain through domestic TCP relays",
                node.protocol
            );
        }
        if node.has_effective_chain_dialer() {
            anyhow::bail!(
                "reference node `{nid}` has an upstream chain dialer and cannot be used as a direct domestic relay speed reference"
            );
        }
        return Ok((Some(node), None));
    }

    let is_ipv6_incompatible = |n: &ProxyNode| -> bool {
        !relay_supports_ipv6 && is_ipv6_only_node(n) && n.preaccel_override != Some(true)
    };

    let primary_group = cfg
        .active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|gid| groups.iter().find(|g| g.id == gid))
        .or_else(|| groups.first());

    let homepage_node = if cfg.route_mode == RouteTargetMode::Single {
        cfg.active_single_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|nid| nodes.iter().find(|n| n.id == nid))
            .or_else(|| primary_group.and_then(|g| resolve_valid_group_active_node(g, nodes)))
    } else {
        match primary_group {
            Some(g) => resolve_valid_group_active_node(g, nodes),
            None => nodes.iter().find(|n| n.enabled).or_else(|| nodes.first()),
        }
    };

    let is_domestic_entry = |n: &ProxyNode| -> bool {
        if n.preaccel_override == Some(true) {
            return false;
        }
        if n.is_443_native {
            n.entry_is_cn == Some(true) || n.entry_direct_verified
        } else {
            n.entry_direct_verified
        }
    };
    let is_known_slow_or_broken = |n: &ProxyNode| -> bool {
        snaps.get(&n.id).is_some_and(|s| {
            !s.ok
                || s.per_probe_ok.get("builtin_upload") == Some(&false)
                || s.per_probe_ok.get("builtin_download") == Some(&false)
                || s.up_mbps.is_some_and(|u| !u.is_finite() || u < 4.0)
                || s.down_mbps.is_some_and(|d| !d.is_finite() || d < 4.0)
        })
    };

    if let Some(home) = homepage_node {
        if home.enabled
            && !home.has_effective_chain_dialer()
            && !home.is_udp_only_transport()
            && !is_ipv6_incompatible(home)
            && !is_domestic_entry(home)
            && !is_known_slow_or_broken(home)
        {
            return Ok((Some(home.clone()), None));
        }
    }

    let mut seen: HashSet<&str> = HashSet::with_capacity(nodes.len());
    let mut ordered: Vec<&ProxyNode> = Vec::with_capacity(nodes.len());
    if let Some(group) = primary_group {
        if let Some(ref aid) = group.active_node_id {
            let in_group = group.member_node_ids.is_empty()
                || group.member_node_ids.iter().any(|m| m == aid);
            if in_group {
                if let Some(n) = nodes.iter().find(|n| &n.id == aid) {
                    if seen.insert(n.id.as_str()) {
                        ordered.push(n);
                    }
                }
            }
        }
        for mid in &group.member_node_ids {
            if let Some(n) = nodes.iter().find(|n| &n.id == mid) {
                if seen.insert(n.id.as_str()) {
                    ordered.push(n);
                }
            }
        }
    }
    for n in nodes {
        if seen.insert(n.id.as_str()) {
            ordered.push(n);
        }
    }

    let tcp_enabled: Vec<&ProxyNode> = ordered
        .into_iter()
        .filter(|n| {
            n.enabled
                && !n.has_effective_chain_dialer()
                && !n.is_udp_only_transport()
                && !is_ipv6_incompatible(n)
        })
        .collect();

    // When probe snapshots are available, prefer a fresh (<= 24h) proven fast bidirectional
    // overseas reference node (`up >= 6.0 && down >= 4.0`) over a known slow/throttled homepage
    // node, applying a modest non-AnyTLS tie-break bonus only to genuinely fast nodes so a 6 Mbps
    // non-AnyTLS node never beats a 100 Mbps AnyTLS node.
    const CLI_REF_MAX_SNAPSHOT_AGE_SECS: i64 = 24 * 3600;
    let now_utc = Utc::now();
    let best_proven_fast = if !snaps.is_empty() {
        tcp_enabled
            .iter()
            .copied()
            .filter(|n| !is_domestic_entry(n) && !is_info_placeholder_node(n))
            .filter_map(|n| {
                let s = snaps.get(&n.id)?;
                if !s.ok
                    || s.per_probe_ok.get("builtin_upload") == Some(&false)
                    || s.per_probe_ok.get("builtin_download") == Some(&false)
                    || s.google_clean == Some(false)
                    || s.ip_risk_level.as_deref() == Some("proxy_risk")
                {
                    return None;
                }
                let raw_ts = s
                    .per_probe_tested_at
                    .get("builtin_upload")
                    .or_else(|| s.per_probe_tested_at.get("builtin_download"))
                    .map(String::as_str)
                    .filter(|t| !t.trim().is_empty())
                    .or_else(|| {
                        let t = s.tested_at.trim();
                        (!t.is_empty()).then_some(t)
                    });
                if let Some(ts_str) = raw_ts {
                    if let Ok(dt) = DateTime::parse_from_rfc3339(ts_str) {
                        let age_secs = now_utc
                            .signed_duration_since(dt.with_timezone(&Utc))
                            .num_seconds()
                            .max(0);
                        if age_secs > CLI_REF_MAX_SNAPSHOT_AGE_SECS {
                            return None;
                        }
                    }
                }
                let up = s.up_mbps.filter(|v| v.is_finite() && *v >= 6.0)?;
                let down = s.down_mbps.filter(|v| v.is_finite() && *v >= 4.0)?;
                let non_anytls_bonus =
                    if !n.protocol.eq_ignore_ascii_case("anytls") && up >= 15.0 && down >= 10.0 {
                        25.0
                    } else {
                        0.0
                    };
                let score = non_anytls_bonus + up.min(100.0) + down.min(100.0) * 0.5;
                Some((score, n))
            })
            .max_by(|a, b| a.0.total_cmp(&b.0).then_with(|| b.1.id.cmp(&a.1.id)))
            .map(|(_, n)| n.clone())
    } else {
        None
    };

    let picked = best_proven_fast.or_else(|| {
        tcp_enabled
            .iter()
            .find(|n| {
                !is_domestic_entry(n)
                    && !n.is_443_native
                    && !is_info_placeholder_node(n)
                    && !is_known_slow_or_broken(n)
            })
            .or_else(|| {
                tcp_enabled
                    .iter()
                    .find(|n| !is_domestic_entry(n) && !n.is_443_native && !is_info_placeholder_node(n))
            })
            .or_else(|| tcp_enabled.iter().find(|n| !is_domestic_entry(n) && !is_info_placeholder_node(n)))
            .or_else(|| tcp_enabled.iter().find(|n| !is_domestic_entry(n)))
            .or_else(|| tcp_enabled.iter().find(|n| !n.is_443_native && !is_info_placeholder_node(n)))
            .or_else(|| tcp_enabled.iter().find(|n| !n.is_443_native))
            .or_else(|| tcp_enabled.iter().find(|n| !is_info_placeholder_node(n)))
            .or_else(|| tcp_enabled.first())
            .copied()
            .cloned()
    });

    match picked {
        Some(node) => {
            let note = match homepage_node {
                Some(home) if home.id != node.id && is_known_slow_or_broken(home) => Some(format!(
                    "homepage node `{}` recently measured slow/failed; auto-selected healthier `{}` as reference node",
                    home.name, node.name
                )),
                Some(home) if home.has_effective_chain_dialer() => Some(format!(
                    "homepage node `{}` uses an upstream chain dialer; auto-selected `{}` as reference node",
                    home.name, node.name
                )),
                Some(home) if home.is_udp_only_transport() => Some(format!(
                    "homepage node `{}` uses UDP-only transport; auto-selected `{}` as reference node",
                    home.name, node.name
                )),
                Some(home) if is_ipv6_incompatible(home) => Some(format!(
                    "homepage node `{}` is IPv6-only while domestic relay does not support IPv6; auto-selected `{}` as reference node",
                    home.name, node.name
                )),
                Some(home) if is_domestic_entry(home) => Some(format!(
                    "homepage node `{}` uses a domestic/direct-optimized entrance; auto-selected `{}` as reference node",
                    home.name, node.name
                )),
                Some(home) if !home.enabled => Some(format!(
                    "homepage node `{}` is disabled; auto-selected `{}` as reference node",
                    home.name, node.name
                )),
                _ => None,
            };
            Ok((Some(node), note))
        }
        None => Ok((
            None,
            Some(if !relay_supports_ipv6
                && nodes.iter().any(|n| {
                    n.enabled
                        && !n.has_effective_chain_dialer()
                        && !n.is_udp_only_transport()
                        && is_ipv6_incompatible(n)
                })
            {
                "no enabled non-UDP IPv4/dual-stack overseas node available for IPv4-only relay; running single-hop direct relay speed test"
                    .to_string()
            } else {
                "no enabled non-UDP non-chained overseas node available; running single-hop direct relay speed test"
                    .to_string()
            }),
        )),
    }
}

struct PreAccelRelaySpeedOutcome {
    ok: bool,
    /// Overseas two-hop chain latency measured via `cp.cloudflare.com/generate_204`.
    /// Must NEVER overwrite domestic direct `last_probe_ms`.
    chain_latency_ms: Option<f64>,
    up_mbps: Option<f64>,
    down_mbps: Option<f64>,
    error: Option<String>,
}

fn summarize_relay_throughput_error(direction: &str, detail: Option<&str>) -> String {
    let raw = detail.unwrap_or("").trim();
    if raw.is_empty() {
        return format!("{direction} returned no valid throughput");
    }
    let clean = sanitize_multiline_text(raw);
    let lower = clean.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        format!("{direction} timed out")
    } else if lower.contains("fast_fuse_triggered") {
        format!("{direction} aborted by fast fuse (<0.2 Mbps)")
    } else if lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
    {
        format!("{direction} connection closed by peer")
    } else {
        format!("{direction} failed ({clean})")
    }
}

async fn measure_single_preaccel_relay_speed(
    proxy_port: u16,
    relay_id: &str,
) -> PreAccelRelaySpeedOutcome {
    let measured_chain_latency: Arc<std::sync::Mutex<Option<f64>>> =
        Arc::new(std::sync::Mutex::new(None));
    let measured_up: Arc<std::sync::Mutex<Option<f64>>> = Arc::new(std::sync::Mutex::new(None));
    let measured_down: Arc<std::sync::Mutex<Option<f64>>> = Arc::new(std::sync::Mutex::new(None));
    let lat_ref = Arc::clone(&measured_chain_latency);
    let up_ref = Arc::clone(&measured_up);
    let down_ref = Arc::clone(&measured_down);
    let relay_id_owned = relay_id.to_string();

    let speed_fut = async move {
        let client = match build_isolated_http_client(proxy_port, Duration::from_secs(12)) {
            Ok(c) => c,
            Err(err) => {
                return PreAccelRelaySpeedOutcome {
                    ok: false,
                    chain_latency_ms: None,
                    up_mbps: None,
                    down_mbps: None,
                    error: Some(sanitize_multiline_text(&format!(
                        "failed to build isolated probe HTTP client: {err}"
                    ))),
                };
            }
        };

        let latency_def = ProbeDefinition {
            id: "preaccel_relay_speed_latency".to_string(),
            name: "PreAccel Relay Chain Latency".to_string(),
            kind: ProbeKind::Latency,
            target_url: "https://cp.cloudflare.com/generate_204".to_string(),
            method: "GET".to_string(),
            expected_status: Some(204),
            body_regex: None,
            payload_bytes: None,
            timeout_ms: 3500,
            builtin: false,
        };
        let lat_rec = match tokio::time::timeout(
            Duration::from_secs(6),
            run_latency_probe(&client, &relay_id_owned, &latency_def, 2),
        )
        .await
        {
            Ok(rec) => rec,
            Err(_) => {
                return PreAccelRelaySpeedOutcome {
                    ok: false,
                    chain_latency_ms: None,
                    up_mbps: None,
                    down_mbps: None,
                    error: Some("chain connectivity probe timed out (6s)".to_string()),
                };
            }
        };
        if let Some(lat_ms) = lat_rec.latency_ms.filter(|v| v.is_finite() && *v > 0.0) {
            if let Ok(mut guard) = lat_ref.lock() {
                *guard = Some(lat_ms);
            }
        }
        if !lat_rec.ok {
            let reason = lat_rec
                .detail
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|d| format!("connectivity probe failed: {}", sanitize_multiline_text(d)))
                .unwrap_or_else(|| "connectivity probe failed".to_string());
            return PreAccelRelaySpeedOutcome {
                ok: false,
                chain_latency_ms: lat_rec.latency_ms,
                up_mbps: None,
                down_mbps: None,
                error: Some(reason),
            };
        }

        // Keep-Alive TLS warmup against speed.cloudflare.com before measuring throughput.
        let _ = tokio::time::timeout(Duration::from_secs(4), async {
            if let Ok(resp) = client
                .get("https://speed.cloudflare.com/__down?bytes=1")
                .timeout(Duration::from_secs(4))
                .send()
                .await
            {
                let _ = resp.bytes().await;
            }
        })
        .await;

        let tp_cfg = ThroughputProbeConfig {
            fuse_bytes: 512 * 1024,
            fuse_min_mbps: 0.2,
            max_payload_bytes: 2 * 1024 * 1024,
        };

        let upload_def = ProbeDefinition {
            id: "preaccel_relay_speed_upload".to_string(),
            name: "PreAccel Relay Upload".to_string(),
            kind: ProbeKind::Upload,
            target_url: "https://speed.cloudflare.com/__up".to_string(),
            method: "POST".to_string(),
            expected_status: Some(200),
            body_regex: None,
            payload_bytes: Some(2 * 1024 * 1024),
            timeout_ms: 9000,
            builtin: false,
        };
        let (up_mbps, up_err): (Option<f64>, Option<String>) = match tokio::time::timeout(
            Duration::from_secs(20),
            run_upload_probe_with_config(&client, &relay_id_owned, &upload_def, &tp_cfg),
        )
        .await
        {
            Ok(rec) => {
                let speed = rec.up_mbps.filter(|v| v.is_finite() && *v > 0.0);
                if speed.is_some() {
                    (speed, None)
                } else {
                    (
                        None,
                        Some(summarize_relay_throughput_error(
                            "upload",
                            rec.detail.as_deref(),
                        )),
                    )
                }
            }
            Err(_) => (None, Some("upload timed out (20s)".to_string())),
        };
        if let Some(speed) = up_mbps {
            if let Ok(mut guard) = up_ref.lock() {
                *guard = Some(speed);
            }
        }

        let download_def = ProbeDefinition {
            id: "preaccel_relay_speed_download".to_string(),
            name: "PreAccel Relay Download".to_string(),
            kind: ProbeKind::Download,
            target_url: "https://speed.cloudflare.com/__down?bytes=2097152".to_string(),
            method: "GET".to_string(),
            expected_status: Some(200),
            body_regex: None,
            payload_bytes: Some(2 * 1024 * 1024),
            timeout_ms: 8000,
            builtin: false,
        };
        let (down_mbps, down_err): (Option<f64>, Option<String>) = match tokio::time::timeout(
            Duration::from_secs(18),
            run_download_probe_with_config(&client, &relay_id_owned, &download_def, &tp_cfg),
        )
        .await
        {
            Ok(rec) => {
                let speed = rec.down_mbps.filter(|v| v.is_finite() && *v > 0.0);
                if speed.is_some() {
                    (speed, None)
                } else {
                    (
                        None,
                        Some(summarize_relay_throughput_error(
                            "download",
                            rec.detail.as_deref(),
                        )),
                    )
                }
            }
            Err(_) => (None, Some("download timed out (18s)".to_string())),
        };
        if let Some(speed) = down_mbps {
            if let Ok(mut guard) = down_ref.lock() {
                *guard = Some(speed);
            }
        }

        let ok = up_mbps.is_some() || down_mbps.is_some();
        let error = match (up_mbps.is_some(), down_mbps.is_some()) {
            (true, true) => None,
            (true, false) => Some(down_err.unwrap_or_else(|| "download failed".to_string())),
            (false, true) => Some(up_err.unwrap_or_else(|| "upload failed".to_string())),
            (false, false) => Some(format!(
                "{}; {}",
                up_err.unwrap_or_else(|| "upload failed".to_string()),
                down_err.unwrap_or_else(|| "download failed".to_string())
            )),
        };

        PreAccelRelaySpeedOutcome {
            ok,
            chain_latency_ms: lat_rec.latency_ms,
            up_mbps,
            down_mbps,
            error,
        }
    };

    match tokio::time::timeout(Duration::from_secs(45), speed_fut).await {
        Ok(outcome) => outcome,
        Err(_) => {
            let preserved_lat = measured_chain_latency.lock().ok().and_then(|g| *g);
            let preserved_up = measured_up.lock().ok().and_then(|g| *g);
            let preserved_down = measured_down.lock().ok().and_then(|g| *g);
            PreAccelRelaySpeedOutcome {
                ok: preserved_up.is_some() || preserved_down.is_some(),
                chain_latency_ms: preserved_lat,
                up_mbps: preserved_up,
                down_mbps: preserved_down,
                error: Some("relay speed test exceeded 45s budget and aborted".to_string()),
            }
        }
    }
}

pub(super) fn verify_managed_pid_with_start_time(
    candidate_pid: u32,
    candidate_name: &str,
    expected_pid: Option<u32>,
    expected_start_time: Option<u64>,
    actual_start_time: Option<u64>,
) -> bool {
    let Some(exp_pid) = expected_pid.filter(|&p| is_valid_managed_pid(p)) else {
        return false;
    };
    if candidate_pid != exp_pid || !is_valid_managed_pid(candidate_pid) {
        return false;
    }
    if !is_mihomo_like_process_name(candidate_name) {
        return false;
    }
    pid_start_time_matches_fail_closed(expected_start_time, actual_start_time)
}

fn is_mihomo_global_preaccel_process_name(name: Option<&str>) -> bool {
    name.is_some_and(|raw| raw.trim().to_ascii_lowercase().contains("mihomo"))
}

pub(super) fn evaluate_live_global_preaccel_pid(
    meta: &GlobalPreAccelRuntimeMeta,
    actual_start_time: Option<u64>,
    non_windows_process_name: Option<Option<&str>>,
    listening_owners: Option<&[PortListenerOwner]>,
) -> bool {
    if !meta.running {
        return false;
    }
    let Some(pid) = meta.pid.filter(|&p| is_valid_managed_pid(p)) else {
        return false;
    };
    let Some(actual_ts) = actual_start_time else {
        return false;
    };
    if !pid_start_time_matches_fail_closed(meta.process_start_time_unix, Some(actual_ts)) {
        return false;
    }
    if let Some(proc_name) = non_windows_process_name {
        if !is_mihomo_global_preaccel_process_name(proc_name) {
            return false;
        }
    }
    if let Some(owners) = listening_owners {
        if !owners.is_empty()
            && !owners.iter().any(|o| {
                o.pid == pid
                    && is_valid_managed_pid(o.pid)
                    && pid_start_time_matches_fail_closed(
                        meta.process_start_time_unix,
                        o.process_start_time_unix,
                    )
            })
        {
            return false;
        }
    }
    true
}

pub(super) fn is_live_global_preaccel_pid(meta: &GlobalPreAccelRuntimeMeta) -> bool {
    if !meta.running {
        return false;
    }
    let Some(pid) = meta.pid.filter(|&p| is_valid_managed_pid(p)) else {
        return false;
    };
    let actual_ts = get_process_start_time_unix(pid);
    #[cfg(not(target_os = "windows"))]
    let non_windows_proc_name_owned: Option<String> = catcloud_core::subscription::process_attach::list_process_candidates(false)
        .into_iter()
        .find(|c| c.pid == pid)
        .map(|c| c.name);
    #[cfg(not(target_os = "windows"))]
    let non_windows_proc_name = Some(non_windows_proc_name_owned.as_deref());
    #[cfg(target_os = "windows")]
    let non_windows_proc_name: Option<Option<&str>> = None;

    let owners = meta
        .socks_port
        .filter(|&p| p > 0)
        .map(|socks_port| list_listening_port_owners(&[socks_port]));

    evaluate_live_global_preaccel_pid(
        meta,
        actual_ts,
        non_windows_proc_name,
        owners.as_deref(),
    )
}

pub(super) fn resolve_effective_preaccel_carrier(
    cfg: &AppConfig,
    has_enabled_relays: bool,
    is_direct_mode: bool,
    core_running: bool,
    live_tun_enabled: bool,
    runtime_meta: Option<&GlobalPreAccelRuntimeMeta>,
    standalone_pid_alive: bool,
) -> (&'static str, bool, bool, &'static str) {
    // Returns (effective_carrier, standalone_tunnel_running, standalone_tunnel_suspended_for_tun, runtime_mode)
    // Strictly aligned with Desktop `resolve_preaccel_effective_carrier` 5-state contract.
    if standalone_pid_alive {
        if let Some(meta) = runtime_meta {
            if meta.mode == "windivert" {
                return ("standalone_windivert", true, false, "windivert");
            }
            return ("standalone_socks5", true, false, "local_socks5");
        }
    }

    if !cfg.preaccel.enabled || !has_enabled_relays || is_direct_mode {
        return ("off", false, false, "off");
    }

    if core_running && live_tun_enabled {
        return (
            "main_core_tun_suspended_standalone",
            false,
            true,
            "suspended_for_tun",
        );
    }

    if core_running {
        return ("main_core_proxy_only", false, false, "off");
    }

    ("off", false, false, "off")
}

#[derive(Debug, Clone)]
pub(super) struct CliPreAccelTransportSnapshot {
    pub(super) diagnostics: PreAccelTransportDiagnostics,
    pub(super) active_relay_selected: Option<String>,
    pub(super) active_exit_selected: Option<String>,
    pub(super) runtime_config_sha256: Option<String>,
}

pub(super) fn read_tun_mtu_from_runtime_yaml(runtime_yaml_path: &Path) -> Option<u16> {
    catcloud_core::core_adapter::hot_reload::read_runtime_yaml_tun_mtu(runtime_yaml_path)
}

fn estimate_effective_tun_mtu(
    cfg: &AppConfig,
    relays: &[PreAccelRelay],
    nodes: &[ProxyNode],
) -> u16 {
    let enabled_relays: Vec<PreAccelRelay> =
        relays.iter().filter(|r| r.enabled).cloned().collect();
    if !cfg.preaccel.enabled || enabled_relays.is_empty() {
        return cfg.tun.mtu;
    }
    let has_dialer_wrapped = nodes.iter().any(|node| {
        !matches!(
            resolve_node_preaccel_target(node, cfg.preaccel.skip_443_native, &enabled_relays, None),
            NodePreAccelTarget::None { .. }
        )
    });
    if has_dialer_wrapped {
        cfg.tun.mtu.min(1400)
    } else {
        cfg.tun.mtu
    }
}

fn decode_http_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let rel_crlf = raw[cursor..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&raw[cursor..cursor + rel_crlf]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        cursor += rel_crlf + 2;
        if chunk_len == 0 {
            return Some(out);
        }
        if cursor.checked_add(chunk_len)?.checked_add(2)? > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[cursor..cursor + chunk_len]);
        cursor += chunk_len + 2;
    }
    Some(out)
}

fn resolve_proxy_chain_now(
    proxies: &serde_json::Map<String, Value>,
    start_group: &str,
) -> Option<String> {
    let mut current = start_group.trim();
    if current.is_empty() {
        return None;
    }
    let mut visited: HashSet<String> = HashSet::new();
    let mut selected: Option<String> = None;

    for _ in 0..8 {
        if !visited.insert(current.to_string()) {
            break;
        }
        let Some(entry) = proxies.get(current) else {
            break;
        };
        let Some(next) = entry
            .get("now")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            break;
        };
        selected = Some(next.to_string());
        let next_has_now = proxies
            .get(next)
            .and_then(|v| v.get("now"))
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if next_has_now {
            current = next;
        } else {
            break;
        }
    }

    selected
}

async fn query_live_controller_selected_proxies(
    ep: &ResolvedControllerEndpoint,
    cfg: &AppConfig,
    groups: &[MultiGroup],
    live_mode: Option<&str>,
) -> (Option<String>, Option<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const MAX_PROXIES_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
    let connect_host = match ep.host.trim() {
        "" | "0.0.0.0" | "*" => "127.0.0.1",
        "::" | "[::]" => "::1",
        other => other.trim_start_matches('[').trim_end_matches(']'),
    };
    let host_header = format_host_port(connect_host, ep.port);
    let auth_header = if ep.secret.trim().is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {}\r\n", ep.secret.trim())
    };
    let request = format!(
        "GET /proxies HTTP/1.1\r\nHost: {host_header}\r\n{auth_header}Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );

    let raw_resp = tokio::time::timeout(Duration::from_secs(2), async {
        let mut stream = TcpStream::connect((connect_host, ep.port)).await.ok()?;
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_PROXIES_RESPONSE_BYTES {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Some(buf)
    })
    .await
    .ok()
    .flatten();

    let Some(raw) = raw_resp else {
        return (None, None);
    };
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return (None, None);
    };
    let headers_str = String::from_utf8_lossy(&raw[..header_end]);
    let status_ok = headers_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code));
    if !status_ok {
        return (None, None);
    }

    let is_chunked = headers_str.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let raw_body = &raw[header_end + 4..];
    let decoded_body;
    let body_bytes: &[u8] = if is_chunked {
        let Some(decoded) = decode_http_chunked_body(raw_body) else {
            return (None, None);
        };
        decoded_body = decoded;
        &decoded_body
    } else {
        raw_body
    };

    let Ok(parsed) = serde_json::from_slice::<Value>(body_bytes) else {
        return (None, None);
    };
    let Some(proxies) = parsed.get("proxies").and_then(Value::as_object) else {
        return (None, None);
    };

    let active_relay_selected = resolve_proxy_chain_now(proxies, PREACCEL_SELECT_GROUP_NAME);

    let is_global_mode = live_mode
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(|m| m.eq_ignore_ascii_case("global"))
        .unwrap_or(cfg.proxy_mode == ProxyMode::Global);

    let mut exit_candidates: Vec<String> = Vec::new();
    if is_global_mode {
        exit_candidates.push("GLOBAL".to_string());
    }
    if cfg.route_mode == RouteTargetMode::Single {
        exit_candidates.push(SINGLE_NODE_GROUP_NAME.to_string());
    }
    if let Some(active_gid) = cfg
        .active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(group) = groups.iter().find(|g| g.id.trim() == active_gid) {
            let gname = if group.name.trim().is_empty() {
                group.id.trim()
            } else {
                group.name.trim()
            };
            if !gname.is_empty() {
                exit_candidates.push(gname.to_string());
            }
        }
    }
    if let Some(first_group) = groups.first() {
        let gname = if first_group.name.trim().is_empty() {
            first_group.id.trim()
        } else {
            first_group.name.trim()
        };
        if !gname.is_empty() && !exit_candidates.iter().any(|c| c == gname) {
            exit_candidates.push(gname.to_string());
        }
    }
    for fallback_name in [
        DEFAULT_FALLBACK_GROUP_NAME,
        SINGLE_NODE_GROUP_NAME,
        "GLOBAL",
    ] {
        if !exit_candidates.iter().any(|c| c == fallback_name) {
            exit_candidates.push(fallback_name.to_string());
        }
    }

    let active_exit_selected = exit_candidates
        .iter()
        .find_map(|group_name| resolve_proxy_chain_now(proxies, group_name));

    (active_relay_selected, active_exit_selected)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn collect_cli_preaccel_transport_snapshot(
    paths: &AppPaths,
    cfg: &AppConfig,
    nodes: &[ProxyNode],
    groups: &[MultiGroup],
    relays: &[PreAccelRelay],
    active_ports: &ActiveCorePortState,
    tun_enabled: bool,
    compiled_effective_tun_mtu: Option<u16>,
) -> CliPreAccelTransportSnapshot {
    let has_enabled_relays = relays.iter().any(|r| r.enabled);
    let live_mode = active_ports
        .live_config
        .as_ref()
        .map(|lc| lc.mode.as_str());
    let is_direct_mode = live_mode
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(|m| m.eq_ignore_ascii_case("direct"))
        .unwrap_or(cfg.proxy_mode == ProxyMode::Direct);
    let raw_meta = read_global_preaccel_runtime_meta(&paths.root_data_dir);
    let standalone_pid_alive = raw_meta.as_ref().is_some_and(is_live_global_preaccel_pid);
    let (effective_carrier, standalone_tunnel_running, _, runtime_mode) =
        resolve_effective_preaccel_carrier(
            cfg,
            has_enabled_relays,
            is_direct_mode,
            active_ports.core_running,
            tun_enabled,
            raw_meta.as_ref(),
            standalone_pid_alive,
        );
    let effective_mode = if standalone_tunnel_running && runtime_mode == "windivert" {
        "windivert"
    } else if standalone_tunnel_running {
        "local_socks5"
    } else if effective_carrier == "main_core_tun_suspended_standalone" {
        "main-tun-core"
    } else if effective_carrier == "main_core_proxy_only" {
        "main-proxy-core"
    } else {
        "off"
    };

    let runtime_yaml_path = paths.runtime_dir.join("runtime.yaml");
    let runtime_config_sha256 = runtime_yaml_path
        .is_file()
        .then(|| compute_file_sha256(&runtime_yaml_path).ok())
        .flatten();

    let effective_tun_mtu = active_ports
        .core_running
        .then(|| read_tun_mtu_from_runtime_yaml(&runtime_yaml_path))
        .flatten()
        .or(compiled_effective_tun_mtu)
        .unwrap_or_else(|| estimate_effective_tun_mtu(cfg, relays, nodes));

    let diagnostics =
        build_preaccel_transport_diagnostics(cfg, effective_tun_mtu, effective_mode);

    let (active_relay_selected, active_exit_selected) = if active_ports.core_running {
        query_live_controller_selected_proxies(&active_ports.endpoint, cfg, groups, live_mode).await
    } else {
        (None, None)
    };

    CliPreAccelTransportSnapshot {
        diagnostics,
        active_relay_selected,
        active_exit_selected,
        runtime_config_sha256,
    }
}

pub(super) async fn build_global_preaccel_status_payload(paths: &AppPaths) -> Result<(Value, String)> {
    let cfg = config::load_or_default(paths)?;
    let db = open_storage(paths)?;
    let plat = default_platform();
    let caps = plat.capabilities();
    let enabled_relays = db.list_preaccel_relays(true)?;
    let active_relay_names: Vec<String> = enabled_relays
        .iter()
        .map(|r| {
            if !r.name.trim().is_empty() {
                r.name.trim().to_string()
            } else {
                r.id.trim().to_string()
            }
        })
        .collect();
    let wd_files = locate_windivert_files(paths, cfg.preaccel.windivert_dir.as_deref());
    let windivert_available = wd_files.is_some();
    let bin_res = resolve_mihomo_binary(&cfg, paths, &[], false)?;
    let recommended_mode = if cfg!(target_os = "windows") && caps.is_elevated && windivert_available
    {
        "windivert"
    } else {
        "local_socks5"
    };

    let active_ports = inspect_active_core_ports(paths, &cfg).await;
    let core_running = active_ports.core_running;
    let live_tun_enabled = if core_running {
        active_ports
            .live_config
            .as_ref()
            .map(|lc| lc.tun_enable)
            .unwrap_or(false)
            || probe_live_tun_connections(&active_ports.endpoint).await
    } else {
        false
    };

    let has_enabled_relays = !enabled_relays.is_empty();
    let is_direct_mode = active_ports
        .live_config
        .as_ref()
        .map(|lc| lc.mode.trim())
        .filter(|m| !m.is_empty())
        .map(|m| m.eq_ignore_ascii_case("direct"))
        .unwrap_or(cfg.proxy_mode == ProxyMode::Direct);
    let raw_meta = read_global_preaccel_runtime_meta(&paths.root_data_dir);
    let standalone_pid_alive = raw_meta.as_ref().is_some_and(is_live_global_preaccel_pid);
    let runtime_meta_stale = raw_meta.as_ref().is_some_and(|m| {
        (m.running && !standalone_pid_alive)
            || (m.mode == "suspended_for_tun"
                && (!core_running || !live_tun_enabled || is_direct_mode || !has_enabled_relays))
    });
    let (
        effective_carrier,
        standalone_tunnel_running,
        standalone_tunnel_suspended_for_tun,
        runtime_mode,
    ) = resolve_effective_preaccel_carrier(
        &cfg,
        has_enabled_relays,
        is_direct_mode,
        core_running,
        live_tun_enabled,
        raw_meta.as_ref(),
        standalone_pid_alive,
    );
    let live_socks_port = if standalone_tunnel_running {
        raw_meta.as_ref().and_then(|m| m.socks_port)
    } else {
        None
    };

    let mut out = json!({
        "ok": true,
        "sanitized": true,
        "os": caps.os,
        "arch": caps.arch,
        "is_elevated": caps.is_elevated,
        "core_running": core_running,
        "live_tun_enabled": live_tun_enabled,
        "global_bypass_enabled": cfg.preaccel.global_bypass_enabled,
        "standalone_windivert_enabled": cfg.preaccel.standalone_windivert_enabled,
        "global_scope": cfg.preaccel.global_scope,
        "dispatch_strategy": cfg.preaccel.dispatch_strategy,
        "lb_strategy": cfg.preaccel.lb_strategy,
        "global_target_processes": cfg.preaccel.global_target_processes,
        "global_excluded_processes": cfg.preaccel.global_excluded_processes,
        "windivert_dir": cfg.preaccel.windivert_dir.as_deref().map(redact_path_for_display),
        "windivert_available": windivert_available,
        "windivert_dll": wd_files.as_ref().map(|(dll, _)| redact_path_for_display(&dll.to_string_lossy())),
        "windivert_sys": wd_files.as_ref().map(|(_, sys)| redact_path_for_display(&sys.to_string_lossy())),
        "mihomo_available": bin_res.found,
        "enabled_relay_count": active_relay_names.len(),
        "active_relays": active_relay_names,
        "recommended_mode": recommended_mode,
        "runtime_mode": runtime_mode,
        "effective_carrier": effective_carrier,
        "standalone_tunnel_running": standalone_tunnel_running,
        "standalone_tunnel_suspended_for_tun": standalone_tunnel_suspended_for_tun,
        "standalone_socks_port": live_socks_port,
        "runtime_meta_stale": runtime_meta_stale,
    });
    sanitize_json_value(&mut out);

    let human = format!(
        "Global Pre-Accel: enabled={} | standalone_windivert={} | carrier={} | standalone_running={} | suspended_for_tun={} | scope={} | excluded={} | dispatch={} | relays={} | windivert_ready={} | elevated={} | recommended_mode={}",
        cfg.preaccel.global_bypass_enabled,
        cfg.preaccel.standalone_windivert_enabled,
        effective_carrier,
        standalone_tunnel_running,
        standalone_tunnel_suspended_for_tun,
        cfg.preaccel.global_scope.as_str(),
        cfg.preaccel.global_excluded_processes.len(),
        cfg.preaccel.dispatch_strategy.as_str(),
        enabled_relays.len(),
        windivert_available,
        caps.is_elevated,
        recommended_mode
    );

    Ok((out, human))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CliSpeedFailoverOutcome {
    pub(super) from_relay_id: String,
    pub(super) to_relay_id: String,
    pub(super) to_relay_name: String,
}

/// After `catcloud preaccel test --speed` persists fresh pass/fail results, automatically switch
/// `cfg.preaccel.active_relay_id` to the best healthy measured relay whenever `passed_count > 0`
/// and the currently pinned `active_relay_id` explicitly failed in this speed test run.
pub(super) fn reconcile_active_relay_after_cli_speed_test(
    cfg: &mut AppConfig,
    refreshed_relays: &[PreAccelRelay],
    failed_relay_ids: &HashSet<String>,
    passed_count: usize,
) -> Option<CliSpeedFailoverOutcome> {
    if passed_count == 0 {
        return None;
    }
    let current_active_id = cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    if !failed_relay_ids.contains(&current_active_id) {
        return None;
    }
    let candidates: Vec<PreAccelRelay> = refreshed_relays
        .iter()
        .filter(|r| !failed_relay_ids.contains(&r.id))
        .cloned()
        .collect();
    let best_id = pick_best_healthy_relay_id(&candidates, None)?;
    if best_id == current_active_id {
        return None;
    }
    let best_name = candidates
        .iter()
        .find(|r| r.id == best_id)
        .map(|r| {
            if r.name.trim().is_empty() {
                r.id.clone()
            } else {
                r.name.trim().to_string()
            }
        })
        .unwrap_or_else(|| best_id.clone());
    cfg.preaccel.active_relay_id = Some(best_id.clone());
    cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Fallback;
    Some(CliSpeedFailoverOutcome {
        from_relay_id: current_active_id,
        to_relay_id: best_id,
        to_relay_name: best_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::preaccel::generator::build_preaccel_compile_plan;
    use catcloud_core::storage::{RELAY_FAILED_SPEED_SENTINEL_MBPS, Storage};

    fn mk_relay(id: &str, name: &str, server: &str, priority: i32) -> PreAccelRelay {
        PreAccelRelay {
            id: id.to_string(),
            name: name.to_string(),
            provider: "aliyun".to_string(),
            region: "CN-HZ".to_string(),
            server: server.to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "relay-password".to_string(),
            priority,
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn cli_speed_test_failure_clears_stale_health_and_switches_active_relay_to_best_healthy() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");

        let mut hz_stale = mk_relay("r-hz", "Ali-HZ-AnyTLS", "203.0.113.10", 10);
        hz_stale.last_probe_ms = Some(19.1);
        hz_stale.last_mbps = Some(31.73);
        hz_stale.last_up_mbps = Some(31.73);
        hz_stale.last_down_mbps = Some(57.23);

        let mut sh_healthy = mk_relay("r-sh", "Ali-SH-AnyTLS", "198.51.100.20", 20);
        sh_healthy.last_probe_ms = Some(24.0);

        let mut gz_slower = mk_relay("r-gz", "Tencent-GZ-AnyTLS", "198.51.100.30", 30);
        gz_slower.last_probe_ms = Some(35.0);

        storage.upsert_preaccel_relay(&hz_stale).unwrap();
        storage.upsert_preaccel_relay(&sh_healthy).unwrap();
        storage.upsert_preaccel_relay(&gz_slower).unwrap();

        // Simulate CLI `preaccel test --speed`: HZ fails (`ok == false`), SH measures 42/68 Mbps,
        // GZ measures 18/25 Mbps.
        storage
            .mark_preaccel_relay_probe_failed("r-hz", None)
            .unwrap();
        storage
            .replace_preaccel_e2e_speed_metrics(
                "r-sh",
                None,
                Some(42.0),
                Some(68.0),
                Some(Some("JP-01")),
            )
            .unwrap();
        storage
            .replace_preaccel_e2e_speed_metrics(
                "r-gz",
                None,
                Some(18.0),
                Some(25.0),
                Some(Some("JP-01")),
            )
            .unwrap();

        let refreshed = storage.list_preaccel_relays(false).unwrap();
        let hz_after = refreshed.iter().find(|r| r.id == "r-hz").unwrap();
        assert_eq!(hz_after.last_probe_ms, None);
        assert_eq!(hz_after.last_up_mbps, Some(RELAY_FAILED_SPEED_SENTINEL_MBPS));
        assert_eq!(
            hz_after.last_down_mbps,
            Some(RELAY_FAILED_SPEED_SENTINEL_MBPS)
        );

        let failed_ids: HashSet<String> = ["r-hz".to_string()].into_iter().collect();
        let mut cfg = AppConfig::default();
        cfg.preaccel.enabled = true;
        cfg.preaccel.auto_failover = true;
        cfg.preaccel.active_relay_id = Some("r-hz".to_string());
        cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Fallback;

        let failover =
            reconcile_active_relay_after_cli_speed_test(&mut cfg, &refreshed, &failed_ids, 2)
                .expect("failed active relay must failover to best healthy relay");
        assert_eq!(failover.from_relay_id, "r-hz");
        assert_eq!(failover.to_relay_id, "r-sh");
        assert_eq!(failover.to_relay_name, "Ali-SH-AnyTLS");
        assert_eq!(cfg.preaccel.active_relay_id.as_deref(), Some("r-sh"));
        assert_eq!(
            cfg.preaccel.dispatch_strategy,
            PreAccelDispatchStrategy::Fallback
        );

        // Reloading config must place SH first and demote dead HZ behind healthy relays.
        let plan = build_preaccel_compile_plan(&cfg.preaccel, &refreshed, &[])
            .expect("compile plan after cli failover");
        let fb_json = serde_json::to_value(&plan.proxy_groups[1]).expect("serialize fallback");
        let fb_proxies: Vec<&str> = fb_json["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(fb_proxies[0], "Ali-SH-AnyTLS");
        assert_eq!(*fb_proxies.last().unwrap(), "DIRECT");

        // When `passed_count == 0` (total outage), active_relay_id stays untouched.
        let mut outage_cfg = AppConfig::default();
        outage_cfg.preaccel.active_relay_id = Some("r-hz".to_string());
        assert_eq!(
            reconcile_active_relay_after_cli_speed_test(&mut outage_cfg, &refreshed, &failed_ids, 0),
            None
        );
        assert_eq!(outage_cfg.preaccel.active_relay_id.as_deref(), Some("r-hz"));

        // When current active relay passed, preserve stickiness (no needless switch).
        let mut sticky_cfg = AppConfig::default();
        sticky_cfg.preaccel.active_relay_id = Some("r-gz".to_string());
        assert_eq!(
            reconcile_active_relay_after_cli_speed_test(&mut sticky_cfg, &refreshed, &failed_ids, 2),
            None
        );
        assert_eq!(sticky_cfg.preaccel.active_relay_id.as_deref(), Some("r-gz"));
    }

    #[test]
    fn cli_preaccel_speed_reference_node_excludes_explicit_and_legacy_chained_nodes() {
        use catcloud_core::models::ChainDialerTarget;

        let explicit_chained = ProxyNode {
            id: "n-explicit-chain".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW Explicit Chain".to_string(),
            protocol: "anytls".to_string(),
            server: "203.0.113.31".to_string(),
            port: 8443,
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Node {
                node_id: "hk-front".to_string(),
            }),
            ..ProxyNode::default()
        };
        let legacy_hyphen = ProxyNode {
            id: "n-legacy-hyphen".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW Legacy Hyphen".to_string(),
            protocol: "trojan".to_string(),
            server: "203.0.113.32".to_string(),
            port: 8443,
            enabled: true,
            raw_config: json!({
                "name": "TW Legacy Hyphen",
                "type": "trojan",
                "server": "203.0.113.32",
                "port": 8443,
                "dialer-proxy": "香港前置"
            }),
            ..ProxyNode::default()
        };
        let legacy_underscore = ProxyNode {
            id: "n-legacy-underscore".to_string(),
            sub_id: "sub-1".to_string(),
            name: "SG Legacy Underscore".to_string(),
            protocol: "vless".to_string(),
            server: "203.0.113.33".to_string(),
            port: 8443,
            enabled: true,
            raw_config: json!({
                "name": "SG Legacy Underscore",
                "type": "vless",
                "server": "203.0.113.33",
                "port": 8443,
                "dialer_proxy": "香港前置"
            }),
            ..ProxyNode::default()
        };
        let plain_overseas = ProxyNode {
            id: "n-plain-jp".to_string(),
            sub_id: "sub-1".to_string(),
            name: "JP Plain Overseas".to_string(),
            protocol: "anytls".to_string(),
            server: "198.51.100.40".to_string(),
            port: 8443,
            enabled: true,
            ..ProxyNode::default()
        };

        let all_nodes = vec![
            explicit_chained.clone(),
            legacy_hyphen.clone(),
            legacy_underscore.clone(),
            plain_overseas.clone(),
        ];

        // 1. Homepage single selection on explicit or legacy chained landing nodes must skip them
        //    and auto-select the non-chained overseas node.
        for chained_id in ["n-explicit-chain", "n-legacy-hyphen", "n-legacy-underscore"] {
            let mut cfg = AppConfig::default();
            cfg.route_mode = RouteTargetMode::Single;
            cfg.active_single_node_id = Some(chained_id.to_string());
            let (picked, note) =
                select_preaccel_speed_reference_node(&cfg, &[], &all_nodes, None, false)
                    .expect("auto-select plain overseas reference node");
            assert_eq!(picked.as_ref().map(|n| n.id.as_str()), Some("n-plain-jp"));
            assert!(
                note.as_deref()
                    .is_some_and(|n| n.contains("chain dialer")),
                "expected chain dialer fallback note for `{chained_id}`, got {note:?}"
            );
        }

        // 2. Explicit `--node-id` referencing any explicit or legacy chained landing node must fail.
        let cfg = AppConfig::default();
        for chained_id in ["n-explicit-chain", "n-legacy-hyphen", "n-legacy-underscore"] {
            assert!(
                select_preaccel_speed_reference_node(
                    &cfg,
                    &[],
                    &all_nodes,
                    Some(chained_id),
                    false
                )
                .is_err(),
                "explicit chained reference node `{chained_id}` must be rejected"
            );
        }

        // 3. When only explicit/legacy chained nodes exist, fall back cleanly to single-hop mode.
        let only_chained = vec![
            explicit_chained,
            legacy_hyphen.clone(),
            legacy_underscore,
        ];
        let (single_hop, single_note) =
            select_preaccel_speed_reference_node(&cfg, &[], &only_chained, None, false)
                .expect("fallback to single-hop when only chained nodes exist");
        assert!(single_hop.is_none());
        assert!(
            single_note
                .as_deref()
                .is_some_and(|n| n.contains("single-hop"))
        );

        // 4. Affinity representative selection also skips explicit & legacy chained nodes.
        assert!(pick_representative_node_for_host(&only_chained, "203.0.113.32").is_none());
        let mut plain_same_host = plain_overseas;
        plain_same_host.server = "203.0.113.32".to_string();
        let mixed = vec![legacy_hyphen, plain_same_host];
        assert_eq!(
            pick_representative_node_for_host(&mixed, "203.0.113.32")
                .map(|n| n.id.as_str()),
            Some("n-plain-jp")
        );
    }

    #[test]
    fn cli_preaccel_speed_reference_node_skips_known_slow_homepage_and_honors_explicit_id() {
        let slow_home = ProxyNode {
            id: "n-tw-slow".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW Slow Homepage".to_string(),
            protocol: "anytls".to_string(),
            server: "198.51.100.10".to_string(),
            port: 8443,
            enabled: true,
            ..ProxyNode::default()
        };
        let fast_anytls = ProxyNode {
            id: "n-sg-anytls".to_string(),
            sub_id: "sub-1".to_string(),
            name: "SG Fast AnyTLS".to_string(),
            protocol: "anytls".to_string(),
            server: "198.51.100.11".to_string(),
            port: 8443,
            enabled: true,
            ..ProxyNode::default()
        };
        let fast_trojan = ProxyNode {
            id: "n-hk-trojan".to_string(),
            sub_id: "sub-1".to_string(),
            name: "HK Fast Trojan".to_string(),
            protocol: "trojan".to_string(),
            server: "198.51.100.12".to_string(),
            port: 8443,
            enabled: true,
            ..ProxyNode::default()
        };

        let group = MultiGroup {
            id: "g-main".to_string(),
            name: "Main".to_string(),
            member_node_ids: vec!["n-tw-slow".to_string()],
            active_node_id: Some("n-tw-slow".to_string()),
            ..MultiGroup::default()
        };
        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.active_group_id = Some("g-main".to_string());

        let mut snaps = HashMap::new();
        snaps.insert(
            "n-tw-slow".to_string(),
            ProbeSnapshot {
                node_id: "n-tw-slow".to_string(),
                ok: true,
                latency_ms: Some(120.0),
                up_mbps: Some(0.82),
                down_mbps: Some(0.95),
                ..ProbeSnapshot::default()
            },
        );
        snaps.insert(
            "n-sg-anytls".to_string(),
            ProbeSnapshot {
                node_id: "n-sg-anytls".to_string(),
                ok: true,
                latency_ms: Some(70.0),
                up_mbps: Some(25.0),
                down_mbps: Some(28.0),
                ..ProbeSnapshot::default()
            },
        );
        snaps.insert(
            "n-hk-trojan".to_string(),
            ProbeSnapshot {
                node_id: "n-hk-trojan".to_string(),
                ok: true,
                latency_ms: Some(60.0),
                up_mbps: Some(22.0),
                down_mbps: Some(24.0),
                ..ProbeSnapshot::default()
            },
        );

        let all_nodes = vec![slow_home, fast_anytls, fast_trojan];
        // Auto selection skips the 0.82M slow homepage node and prefers the fast non-AnyTLS node.
        let (picked, note) = select_preaccel_speed_reference_node_with_snapshots(
            &cfg,
            &[group.clone()],
            &all_nodes,
            &snaps,
            None,
            false,
        )
        .expect("select fast non-AnyTLS overseas reference node");
        assert_eq!(picked.as_ref().map(|n| n.id.as_str()), Some("n-hk-trojan"));
        assert!(note.is_some());

        // Explicit --node-id still respects the caller's choice even if its snapshot was slow.
        let (explicit, explicit_note) = select_preaccel_speed_reference_node_with_snapshots(
            &cfg,
            &[group.clone()],
            &all_nodes,
            &snaps,
            Some("n-tw-slow"),
            false,
        )
        .expect("explicit --node-id honored");
        assert_eq!(explicit.as_ref().map(|n| n.id.as_str()), Some("n-tw-slow"));
        assert!(explicit_note.is_none());

        // A 6M/4M non-AnyTLS node must NEVER outrank a 100M/100M AnyTLS node, and stale (>24h)
        // snapshots must be excluded from `best_proven_fast`.
        let mut snaps_tier = snaps.clone();
        snaps_tier.get_mut("n-sg-anytls").unwrap().up_mbps = Some(100.0);
        snaps_tier.get_mut("n-sg-anytls").unwrap().down_mbps = Some(100.0);
        snaps_tier.get_mut("n-hk-trojan").unwrap().up_mbps = Some(6.0);
        snaps_tier.get_mut("n-hk-trojan").unwrap().down_mbps = Some(4.0);
        let (picked_fast_anytls, _) = select_preaccel_speed_reference_node_with_snapshots(
            &cfg,
            &[group.clone()],
            &all_nodes,
            &snaps_tier,
            None,
            false,
        )
        .expect("select 100M AnyTLS over 6M Trojan");
        assert_eq!(
            picked_fast_anytls.as_ref().map(|n| n.id.as_str()),
            Some("n-sg-anytls")
        );

        let mut snaps_stale = snaps.clone();
        let three_days_ago = (Utc::now() - chrono::Duration::days(3)).to_rfc3339();
        snaps_stale.get_mut("n-hk-trojan").unwrap().tested_at = three_days_ago;
        let (picked_fresh, _) = select_preaccel_speed_reference_node_with_snapshots(
            &cfg,
            &[group],
            &all_nodes,
            &snaps_stale,
            None,
            false,
        )
        .expect("stale non-AnyTLS snapshot excluded in favor of fresh AnyTLS");
        assert_eq!(
            picked_fresh.as_ref().map(|n| n.id.as_str()),
            Some("n-sg-anytls")
        );
    }
}
