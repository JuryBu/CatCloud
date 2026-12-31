pub mod account_guard;
pub mod builtins;
pub mod external;
pub mod isolated_runner;
pub mod registry;

pub use account_guard::{
    AccountGuardNodeCheckReport, AccountGuardProbeConfig, AccountGuardService,
    AccountGuardVerdict, GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH, classify_account_guard_records,
    is_blocked_country, is_gemini_web_sorry_captcha_only,
    is_gemini_web_sorry_captcha_with_unknown_google_clean, is_verdict_gemini_web_sorry_captcha_only,
    run_account_guard_probe_for_node, run_account_guard_probe_for_node_with_config,
};
pub use builtins::{
    DEFAULT_AI_STUDIO_URL, DEFAULT_CF_TRACE_URL, DEFAULT_GOOGLE_204_URL, DEFAULT_GOOGLE_HOME_URL,
    DEFAULT_KEEPALIVE_INTERVALS_MS, DEFAULT_LATENCY_SAMPLES, DEFAULT_YOUTUBE_REGION_URL,
    FAST_FUSE_MIN_MBPS, FAST_FUSE_PROBE_BYTES, GoogleCleanAssessment, GoogleCleanSignals,
    GoogleCnEndpoints, IpPuritySignals, L1SharedProbeContext, LatencyStats, MAX_INSPECT_BODY_BYTES,
    MAX_THROUGHPUT_PAYLOAD_BYTES, ThroughputProbeConfig, WindsurfApiResponseSignals,
    build_download_stage_url, build_google_home_http1_short_conn_client, compute_latency_stats,
    compute_mbps, default_keepalive_intervals, evaluate_chatgpt_codex_semantic_unlock,
    evaluate_claude_code_semantic_unlock, evaluate_gemini_antigravity_semantic_unlock,
    evaluate_google_cleanliness, evaluate_windsurf_semantic_unlock, infer_unlock_site_key,
    is_ai_studio_restricted_location, is_google_cn_location,
    is_google_cn_or_hk_redirect_location, is_google_sorry_or_cn_location,
    parse_cloudflare_trace_loc, parse_youtube_gl, probe_live_google_cleanliness,
    query_ip_purity_signals, run_download_probe, run_download_probe_with_config,
    run_google_cn_probe, run_google_cn_probe_with_home_passes, run_keepalive_probe,
    run_latency_probe, run_unlock_regex_probe, run_unlock_regex_probe_with_context,
    run_upload_probe, run_upload_probe_with_config,
};
pub use external::{
    ExternalProbeInput, ExternalProbeOutput, MAX_EXTERNAL_STDERR_BYTES, MAX_EXTERNAL_STDOUT_BYTES,
    parse_command_tokens, parse_external_probe_output, run_external_probe,
};
pub use isolated_runner::{
    CMP_ACCEL_PROXY_NAME, CMP_DIRECT_PROXY_NAME, CMP_RELAY_PROXY_NAME, DEFAULT_PROBE_NAMESERVERS,
    DEFAULT_READY_TIMEOUT, ISOLATED_BIND_HOST, ISOLATED_CORE_GOGC, ISOLATED_CORE_GOMEMLIMIT,
    IsolatedChainContext, IsolatedProbeCore, IsolatedProxyScheme, NodeProbeBinding,
    PROBE_RELAY_LB_GROUP_NAME, PROBE_RELAY_POOL_GROUP_NAME, PROBE_RELAY_PROXY_NAME,
    RelayDualSpeedPorts, allocate_ephemeral_ports, build_direct_no_proxy_client,
    build_direct_throughput_client, build_isolated_http_client,
    build_isolated_http_client_with_options, build_isolated_probe_yaml,
    build_isolated_probe_yaml_with_preaccel, build_isolated_probe_yaml_with_preaccel_and_chain,
    build_isolated_probe_yaml_with_preaccel_pool,
    build_isolated_probe_yaml_with_preaccel_pool_and_chain, build_isolated_throughput_client,
    generate_controller_secret, generate_preaccel_comparison_yaml,
    generate_preaccel_relay_dual_speed_yaml, generate_preaccel_relay_speed_yaml,
    isolated_proxy_url, resolve_unique_proxy_names,
};
pub use registry::{
    DEFAULT_DOWNLOAD_PAYLOAD_BYTES, DEFAULT_UPLOAD_PAYLOAD_BYTES, FunnelTier, MAX_PAYLOAD_BYTES,
    MAX_PROBE_ID_LEN, MAX_REGEX_LEN, MAX_TIMEOUT_MS, MIN_PAYLOAD_BYTES, MIN_TIMEOUT_MS,
    ProbeRegistry, tier_for_kind, validate_definition,
};

use crate::error::{CatError, CatResult};
use crate::models::{ProbeDefinition, ProbeKind, ProbeResultRecord, ProbeSnapshot};
use crate::process_guard::JobGuard;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use url::Url;

/// Minimum Pass-1 upload speed (Mbps) that triggers a consecutive sustained Pass-2 upload check
/// in manual/CLI funnels to unmask burst-bucket throttling (aligned with background
/// `POOL_MAINT_SUSTAINED_PASS2_TRIGGER_MBPS`).
pub const MANUAL_SUSTAINED_UPLOAD_PASS2_TRIGGER_MBPS: f64 = 6.0;

/// Upload speed floor (Mbps) below which manual sustained upload runs one quick confirmation
/// recheck so momentary single-shot jitter does not under-report a healthy line (without slowing
/// down normal `2.5..6.0 Mbps` low-speed lines).
pub const MANUAL_LOW_UPLOAD_RECHECK_THRESHOLD_MBPS: f64 = 2.5;

/// Execution options for the three-tier traffic-saving probe funnel.
#[derive(Debug, Clone)]
pub struct FunnelOptions {
    /// Highest tier to execute (`L0Connectivity`, `L1CleanAndUnlock`, or `L2ThroughputAndKeepalive`).
    pub max_tier: FunnelTier,
    /// Number of HTTP samples for L0 latency/jitter/loss calculation (default: 3).
    pub latency_samples: usize,
    /// Optional injectable endpoints for L1 Google cleanliness probes.
    pub google_endpoints: Option<GoogleCnEndpoints>,
    /// Number of independent HTTP/1.1 short-connection `www.google.com/` passes during L1 checks
    /// (default: `2`; set to `3` for nodes with recent 24h confirmed Google CN redirect history).
    pub google_home_passes: usize,
    /// Stage-1 fast-fuse and Stage-2 scale-up limits for L2 throughput probes.
    pub throughput: ThroughputProbeConfig,
    /// Silent intervals for L2 Keep-Alive blackhole checks (default: `[20s, 40s, 60s]`).
    pub keepalive_intervals: Vec<Duration>,
    /// Local proxy transport scheme (`Socks5h` default or `HttpConnect`; never `socks5://`).
    pub proxy_scheme: IsolatedProxyScheme,
    /// Stop immediately after L0 when all L0 connectivity checks fail (default: `true`).
    pub short_circuit_on_l0_failure: bool,
    /// Optionally stop before L2 if L1 Google cleanliness check fails (default: `false`).
    pub short_circuit_on_google_dirty: bool,
    /// When `true`, align manual/CLI `builtin_upload` probes with background sustained-upload
    /// verification (Pass-2 burst unmasking when `up1 >= 6.0 Mbps`, plus one quick recheck when
    /// `0 < up1 < 2.5 Mbps` or Pass-2 degrades). Defaults to `false` for unit-test compatibility.
    pub sustained_upload_pass2: bool,
    /// Test-only switch allowing direct `.no_proxy()` requests strictly to loopback (`127.0.0.1`).
    /// Rejected with `CatError::Security` if any target URL is non-loopback.
    pub bypass_proxy_for_loopback_test: bool,
}

impl Default for FunnelOptions {
    fn default() -> Self {
        Self {
            max_tier: FunnelTier::L2ThroughputAndKeepalive,
            latency_samples: DEFAULT_LATENCY_SAMPLES,
            google_endpoints: None,
            google_home_passes: 2,
            throughput: ThroughputProbeConfig::default(),
            keepalive_intervals: default_keepalive_intervals(),
            proxy_scheme: IsolatedProxyScheme::Socks5h,
            short_circuit_on_l0_failure: true,
            short_circuit_on_google_dirty: false,
            sustained_upload_pass2: false,
            bypass_proxy_for_loopback_test: false,
        }
    }
}

/// Complete outcome of running the three-tier probe funnel against a single node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunnelRunReport {
    pub node_id: String,
    pub reached_tier: FunnelTier,
    pub short_circuited: bool,
    pub short_circuit_reason: Option<String>,
    pub records: Vec<ProbeResultRecord>,
    pub snapshot: ProbeSnapshot,
}

/// Execute a single registered probe definition against one node bound on `127.0.0.1:<proxy_port>`.
pub async fn run_single_probe(
    def: &ProbeDefinition,
    node_id: &str,
    proxy_port: u16,
    options: &FunnelOptions,
    job_guard: Option<&JobGuard>,
) -> CatResult<ProbeResultRecord> {
    run_single_probe_with_context(def, node_id, proxy_port, options, job_guard, None).await
}

/// Internal probe runner allowing L1 semantic AI probes to share one per-node
/// `L1SharedProbeContext`, while L2 `Upload`/`Download` probes each construct an isolated
/// HTTP/1.1 zero-decompression zero-pool throughput client.
async fn run_single_probe_with_context(
    def: &ProbeDefinition,
    node_id: &str,
    proxy_port: u16,
    options: &FunnelOptions,
    job_guard: Option<&JobGuard>,
    shared_l1: Option<&L1SharedProbeContext>,
) -> CatResult<ProbeResultRecord> {
    validate_definition(def)?;

    if def.kind == ProbeKind::ExternalCmd {
        return run_external_probe(def, node_id, proxy_port, job_guard).await;
    }

    if options.bypass_proxy_for_loopback_test {
        ensure_loopback_target(&def.target_url)?;
        if def.kind == ProbeKind::GoogleCn {
            if let Some(ref ep) = options.google_endpoints {
                ensure_loopback_target(&ep.google_url)?;
                if let Some(ref u) = ep.google_home_url {
                    ensure_loopback_target(u)?;
                }
                if let Some(ref u) = ep.youtube_url {
                    ensure_loopback_target(u)?;
                }
                if let Some(ref u) = ep.ai_studio_url {
                    ensure_loopback_target(u)?;
                }
                if let Some(ref u) = ep.cf_trace_url {
                    ensure_loopback_target(u)?;
                }
            }
        }
    }

    let timeout = Duration::from_millis(def.timeout_ms.max(MIN_TIMEOUT_MS));

    match def.kind {
        ProbeKind::Latency => {
            let client = build_client_for_mode(proxy_port, timeout, options, true, None)?;
            Ok(run_latency_probe(&client, node_id, def, options.latency_samples).await)
        }
        ProbeKind::GoogleCn => {
            let home_passes = if options.bypass_proxy_for_loopback_test {
                options.google_home_passes.clamp(1, 3)
            } else {
                options.google_home_passes.clamp(2, 3)
            };
            let effective_timeout = if home_passes >= 3 {
                timeout.max(Duration::from_secs(10))
            } else {
                timeout
            };
            let mut effective_def = def.clone();
            if home_passes >= 3 {
                effective_def.timeout_ms = effective_def.timeout_ms.max(10_000);
            }
            // Disable redirects so 302 to google.cn / google.com.hk is captured directly.
            let client = build_client_for_mode(proxy_port, effective_timeout, options, false, None)?;
            let proxy_url_opt = if options.bypass_proxy_for_loopback_test {
                None
            } else {
                Some(isolated_proxy_url(proxy_port, options.proxy_scheme))
            };
            let home_http1_client = build_google_home_http1_short_conn_client(
                proxy_url_opt.as_deref(),
                effective_timeout,
            )
            .ok();
            Ok(run_google_cn_probe_with_home_passes(
                &client,
                home_http1_client.as_ref(),
                node_id,
                &effective_def,
                options.google_endpoints.as_ref(),
                home_passes,
            )
            .await)
        }
        ProbeKind::UnlockRegex => {
            let follow_redirects = def.id.trim() != "builtin_unlock_gemini";
            let client = build_client_for_mode(proxy_port, timeout, options, follow_redirects, None)?;
            Ok(run_unlock_regex_probe_with_context(&client, node_id, def, shared_l1).await)
        }
        ProbeKind::Upload => {
            let client = build_throughput_client_for_mode(proxy_port, timeout, options)?;
            Ok(run_upload_probe_with_config(&client, node_id, def, &options.throughput).await)
        }
        ProbeKind::Download => {
            let client = build_throughput_client_for_mode(proxy_port, timeout, options)?;
            Ok(run_download_probe_with_config(&client, node_id, def, &options.throughput).await)
        }
        ProbeKind::Keepalive => {
            let max_interval = options
                .keepalive_intervals
                .iter()
                .copied()
                .max()
                .unwrap_or(Duration::from_secs(60));
            let idle_timeout = max_interval.saturating_add(Duration::from_secs(15));
            let client =
                build_client_for_mode(proxy_port, timeout, options, true, Some(idle_timeout))?;
            Ok(run_keepalive_probe(&client, node_id, def, &options.keepalive_intervals).await)
        }
        ProbeKind::ExternalCmd => unreachable!("handled above"),
    }
}

fn build_probe_kind_map(registry: &ProbeRegistry) -> HashMap<String, ProbeKind> {
    registry
        .list()
        .into_iter()
        .map(|def| (def.id.clone(), def.kind.clone()))
        .collect()
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

/// Build a lightweight same-origin warmup request `(method, url)` for non-loopback L2 throughput
/// probes. For `speed.cloudflare.com`, uses `GET /__down?bytes=1`; for other non-loopback hosts,
/// uses `HEAD` against the origin root so TCP/TLS sockets enter the shared Keep-Alive pool.
pub(crate) fn build_l2_warmup_request(target_url: &str) -> Option<(reqwest::Method, String, String)> {
    let parsed = Url::parse(target_url.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    if is_loopback_host(host) {
        return None;
    }
    let port_part = parsed
        .port()
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    let origin = format!("{}://{}{}", parsed.scheme(), host, port_part);
    if host.eq_ignore_ascii_case("speed.cloudflare.com") {
        Some((
            reqwest::Method::GET,
            format!("{origin}/__down?bytes=1"),
            origin,
        ))
    } else {
        Some((reqwest::Method::HEAD, format!("{origin}/"), origin))
    }
}

/// Best-effort 3-second Keep-Alive connection warmup helper kept for compatibility.
/// L2 throughput probes now use dedicated HTTP/1.1 zero-pool clients so download anomalies
/// can never poison subsequent upload sockets.
#[allow(dead_code)]
async fn warm_l2_throughput_client(client: &reqwest::Client, l2_defs: &[&ProbeDefinition]) {
    let mut warmed_origins: HashSet<String> = HashSet::new();
    for def in l2_defs {
        if !matches!(def.kind, ProbeKind::Upload | ProbeKind::Download) {
            continue;
        }
        let Some((method, warmup_url, origin_key)) = build_l2_warmup_request(&def.target_url) else {
            continue;
        };
        if !warmed_origins.insert(origin_key) {
            continue;
        }
        let warmup_fut = async {
            if let Ok(mut resp) = client
                .request(method, &warmup_url)
                .timeout(Duration::from_secs(3))
                .send()
                .await
            {
                let mut drained = 0usize;
                while drained < 4096 {
                    match resp.chunk().await {
                        Ok(Some(chunk)) if !chunk.is_empty() => drained += chunk.len(),
                        _ => break,
                    }
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(3), warmup_fut).await;
    }
}

/// Orchestrate the three-tier traffic-saving probe funnel (`L0 -> L1 -> L2`) for a single node
/// bound on an isolated `127.0.0.1:<proxy_port>` listener and produce an aggregated `ProbeSnapshot`.
pub async fn run_funnel_for_node(
    registry: &ProbeRegistry,
    node_id: &str,
    proxy_port: u16,
    options: &FunnelOptions,
    job_guard: Option<&JobGuard>,
    primary_probe_id: Option<&str>,
) -> CatResult<FunnelRunReport> {
    if node_id.trim().is_empty() {
        return Err(CatError::Validation("node_id cannot be empty".into()));
    }
    if !options.bypass_proxy_for_loopback_test && proxy_port == 0 {
        return Err(CatError::Validation(
            "proxy_port must be non-zero when running isolated funnel probes".into(),
        ));
    }

    let probe_kinds = build_probe_kind_map(registry);
    let mut records: Vec<ProbeResultRecord> = Vec::new();
    let mut reached_tier = FunnelTier::L0Connectivity;

    // -------------------------------------------------------------------------
    // Tier L0: Connectivity, latency, jitter, packet loss
    // -------------------------------------------------------------------------
    let l0_defs = registry.select_funnel_tier(FunnelTier::L0Connectivity);
    let mut l0_any_ok = false;
    for def in &l0_defs {
        let rec =
            execute_or_capture_error(def, node_id, proxy_port, options, job_guard, None).await?;
        if rec.ok {
            l0_any_ok = true;
        }
        records.push(rec);
    }

    if !l0_defs.is_empty() && !l0_any_ok && options.short_circuit_on_l0_failure {
        let snapshot =
            ProbeSnapshot::from_results_with_kinds(node_id, &records, primary_probe_id, &probe_kinds);
        return Ok(FunnelRunReport {
            node_id: node_id.to_string(),
            reached_tier,
            short_circuited: true,
            short_circuit_reason: Some("l0_connectivity_failed".to_string()),
            records,
            snapshot,
        });
    }

    if options.max_tier == FunnelTier::L0Connectivity {
        let snapshot =
            ProbeSnapshot::from_results_with_kinds(node_id, &records, primary_probe_id, &probe_kinds);
        return Ok(FunnelRunReport {
            node_id: node_id.to_string(),
            reached_tier,
            short_circuited: false,
            short_circuit_reason: None,
            records,
            snapshot,
        });
    }

    // -------------------------------------------------------------------------
    // Tier L1: Google cleanliness ground-truth & AI semantic unlock (with shared
    // per-node Google cleanliness + multi-source IP purity context)
    // -------------------------------------------------------------------------
    reached_tier = FunnelTier::L1CleanAndUnlock;
    let l1_defs = registry.select_funnel_tier(FunnelTier::L1CleanAndUnlock);
    let mut google_dirty = false;
    let mut shared_l1 = L1SharedProbeContext::default();

    let needs_shared_ip_purity = !options.bypass_proxy_for_loopback_test
        && l1_defs.iter().any(|d| {
            d.kind == ProbeKind::UnlockRegex
                && matches!(
                    d.id.trim(),
                    "builtin_unlock_claude"
                        | "builtin_unlock_chatgpt"
                        | "builtin_unlock_gemini"
                        | "builtin_unlock_windsurf"
                )
        });
    if needs_shared_ip_purity {
        if let Ok(ip_client) =
            build_client_for_mode(proxy_port, Duration::from_secs(4), options, true, None)
        {
            shared_l1.ip_purity = Some(query_ip_purity_signals(&ip_client).await);
        }
    }

    // Run GoogleCn probes first so Gemini/Antigravity always receives live Google cleanliness
    // ground truth (`google_clean`, `yt_gl`, `cf_loc`) regardless of registry ordering.
    for def in l1_defs.iter().filter(|d| d.kind == ProbeKind::GoogleCn) {
        let rec =
            execute_or_capture_error(def, node_id, proxy_port, options, job_guard, None).await?;
        if rec.google_clean == Some(false) {
            google_dirty = true;
        }
        if rec.google_clean.is_some() {
            shared_l1.google_clean = rec.google_clean;
        }
        if rec.yt_gl.is_some() {
            shared_l1.yt_gl = rec.yt_gl.clone();
        }
        if rec.cf_loc.is_some() {
            shared_l1.cf_loc = rec.cf_loc.clone();
        }
        records.push(rec);
    }

    for def in l1_defs.iter().filter(|d| d.kind != ProbeKind::GoogleCn) {
        let rec = execute_or_capture_error(
            def,
            node_id,
            proxy_port,
            options,
            job_guard,
            Some(&shared_l1),
        )
        .await?;
        if rec.google_clean == Some(false) {
            google_dirty = true;
        }
        records.push(rec);
    }

    if google_dirty && options.short_circuit_on_google_dirty {
        let snapshot =
            ProbeSnapshot::from_results_with_kinds(node_id, &records, primary_probe_id, &probe_kinds);
        return Ok(FunnelRunReport {
            node_id: node_id.to_string(),
            reached_tier,
            short_circuited: true,
            short_circuit_reason: Some("l1_google_clean_failed".to_string()),
            records,
            snapshot,
        });
    }

    if options.max_tier == FunnelTier::L1CleanAndUnlock {
        let snapshot =
            ProbeSnapshot::from_results_with_kinds(node_id, &records, primary_probe_id, &probe_kinds);
        return Ok(FunnelRunReport {
            node_id: node_id.to_string(),
            reached_tier,
            short_circuited: false,
            short_circuit_reason: None,
            records,
            snapshot,
        });
    }

    // -------------------------------------------------------------------------
    // Tier L2: Upload/Download throughput (512 KiB fast fuse + independent HTTP/1.1
    // zero-decompression zero-pool client per probe), Keep-Alive, ExternalCmd
    // -------------------------------------------------------------------------
    reached_tier = FunnelTier::L2ThroughputAndKeepalive;
    let l2_defs = registry.select_funnel_tier(FunnelTier::L2ThroughputAndKeepalive);

    for def in &l2_defs {
        let mut rec =
            execute_or_capture_error(def, node_id, proxy_port, options, job_guard, None).await?;
        if options.sustained_upload_pass2
            && def.kind == ProbeKind::Upload
            && def.id.trim() == "builtin_upload"
        {
            rec = refine_manual_sustained_upload(def, node_id, proxy_port, options, rec).await?;
        }
        records.push(rec);
    }

    let snapshot =
        ProbeSnapshot::from_results_with_kinds(node_id, &records, primary_probe_id, &probe_kinds);
    Ok(FunnelRunReport {
        node_id: node_id.to_string(),
        reached_tier,
        short_circuited: false,
        short_circuit_reason: None,
        records,
        snapshot,
    })
}

fn round2_mbps(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

async fn run_one_sustained_upload_step(
    def: &ProbeDefinition,
    node_id: &str,
    proxy_port: u16,
    options: &FunnelOptions,
    step_bytes: usize,
    step_timeout_ms: u64,
) -> CatResult<ProbeResultRecord> {
    let mut step_def = def.clone();
    step_def.payload_bytes = Some(step_bytes as u64);
    step_def.timeout_ms = step_timeout_ms;
    let timeout = Duration::from_millis(step_timeout_ms);
    let step_cfg = ThroughputProbeConfig {
        fuse_bytes: step_bytes,
        fuse_min_mbps: options.throughput.fuse_min_mbps,
        max_payload_bytes: options.throughput.max_payload_bytes,
    };
    let client = build_throughput_client_for_mode(proxy_port, timeout, options)?;
    let guard_timeout = timeout.saturating_add(Duration::from_secs(2));
    match tokio::time::timeout(
        guard_timeout,
        run_upload_probe_with_config(&client, node_id, &step_def, &step_cfg),
    )
    .await
    {
        Ok(rec) => Ok(rec),
        Err(_) => Ok(ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: Utc::now().to_rfc3339(),
            ok: false,
            up_mbps: None,
            detail: Some(format!(
                "sustained_upload_step_timeout({:.1}s)",
                guard_timeout.as_secs_f64()
            )),
            ..Default::default()
        }),
    }
}

async fn refine_manual_sustained_upload(
    def: &ProbeDefinition,
    node_id: &str,
    proxy_port: u16,
    options: &FunnelOptions,
    pass1: ProbeResultRecord,
) -> CatResult<ProbeResultRecord> {
    let up1 = pass1
        .up_mbps
        .filter(|v| pass1.ok && v.is_finite() && *v > 0.0);
    let Some(up1) = up1 else {
        return Ok(pass1);
    };

    let max_cap = options
        .throughput
        .max_payload_bytes
        .clamp(1024, MAX_THROUGHPUT_PAYLOAD_BYTES);
    let target_bytes = def
        .payload_bytes
        .unwrap_or(DEFAULT_UPLOAD_PAYLOAD_BYTES)
        .clamp(1024, max_cap as u64) as usize;
    let step_timeout_ms = def.timeout_ms.clamp(MIN_TIMEOUT_MS, 10_000);

    // High-speed Pass-1 (>= 6.0 Mbps): execute one consecutive sustained Pass-2 upload to unmask
    // burst-bucket throttling and adopt conservative `min(up1, up2)`. If Pass-2 fails or drops
    // below 2.5 Mbps, run one quick confirmation recheck before settling.
    if up1 >= MANUAL_SUSTAINED_UPLOAD_PASS2_TRIGGER_MBPS {
        let pass2 = run_one_sustained_upload_step(
            def,
            node_id,
            proxy_port,
            options,
            target_bytes,
            step_timeout_ms,
        )
        .await?;
        let up2 = pass2
            .up_mbps
            .filter(|v| pass2.ok && v.is_finite() && *v > 0.0);

        if let Some(up2_val) = up2 {
            if up2_val >= MANUAL_LOW_UPLOAD_RECHECK_THRESHOLD_MBPS {
                let effective = round2_mbps(up1.min(up2_val));
                return Ok(ProbeResultRecord {
                    node_id: pass1.node_id,
                    probe_id: pass1.probe_id,
                    tested_at: pass2.tested_at,
                    ok: true,
                    latency_ms: pass2.latency_ms.or(pass1.latency_ms),
                    up_mbps: Some(effective),
                    detail: Some(format!(
                        "sustained_upload_ok: pass1={up1:.2}, pass2={up2_val:.2}, effective={effective:.2}"
                    )),
                    ..Default::default()
                });
            }
        }

        let recheck_bytes = target_bytes.min(options.throughput.fuse_bytes.clamp(1024, max_cap));
        let recheck = run_one_sustained_upload_step(
            def,
            node_id,
            proxy_port,
            options,
            recheck_bytes,
            step_timeout_ms.min(8_000),
        )
        .await?;
        let up3 = recheck
            .up_mbps
            .filter(|v| recheck.ok && v.is_finite() && *v > 0.0);

        return match (up2, up3) {
            (Some(up2_val), Some(up3_val)) => {
                let effective = round2_mbps(up1.min(up2_val.max(up3_val)));
                Ok(ProbeResultRecord {
                    node_id: pass1.node_id,
                    probe_id: pass1.probe_id,
                    tested_at: recheck.tested_at,
                    ok: true,
                    latency_ms: recheck.latency_ms.or(pass2.latency_ms).or(pass1.latency_ms),
                    up_mbps: Some(effective),
                    detail: Some(format!(
                        "sustained_upload_recheck_ok: pass1={up1:.2}, pass2={up2_val:.2}, recheck={up3_val:.2}, effective={effective:.2}"
                    )),
                    ..Default::default()
                })
            }
            (None, Some(up3_val)) => {
                let effective = round2_mbps(up1.min(up3_val));
                Ok(ProbeResultRecord {
                    node_id: pass1.node_id,
                    probe_id: pass1.probe_id,
                    tested_at: recheck.tested_at,
                    ok: true,
                    latency_ms: recheck.latency_ms.or(pass1.latency_ms),
                    up_mbps: Some(effective),
                    detail: Some(format!(
                        "sustained_upload_recheck_ok: pass1={up1:.2}, pass2=failed, recheck={up3_val:.2}, effective={effective:.2}"
                    )),
                    ..Default::default()
                })
            }
            (Some(up2_val), None) => {
                let effective = round2_mbps(up1.min(up2_val));
                let recheck_err = recheck
                    .detail
                    .as_deref()
                    .unwrap_or("recheck_timeout_or_error");
                Ok(ProbeResultRecord {
                    node_id: pass1.node_id,
                    probe_id: pass1.probe_id,
                    tested_at: pass2.tested_at,
                    ok: true,
                    latency_ms: pass2.latency_ms.or(pass1.latency_ms),
                    up_mbps: Some(effective),
                    detail: Some(format!(
                        "sustained_upload_degraded: pass1={up1:.2}, pass2={up2_val:.2}, recheck_failed=({recheck_err}), effective={effective:.2}"
                    )),
                    ..Default::default()
                })
            }
            (None, None) => {
                let p2_err = pass2.detail.as_deref().unwrap_or("pass2_timeout_or_error");
                let r_err = recheck
                    .detail
                    .as_deref()
                    .unwrap_or("recheck_timeout_or_error");
                Ok(ProbeResultRecord {
                    node_id: pass1.node_id,
                    probe_id: pass1.probe_id,
                    tested_at: recheck.tested_at,
                    ok: false,
                    latency_ms: recheck.latency_ms.or(pass2.latency_ms).or(pass1.latency_ms),
                    up_mbps: None,
                    detail: Some(format!(
                        "sustained_pass2_failed(pass1={up1:.2}Mbps): pass2={p2_err}; recheck={r_err}"
                    )),
                    ..Default::default()
                })
            }
        };
    }

    // Low-speed Pass-1 (`0 < up1 < 2.5 Mbps`): run one quick recheck and adopt the better real
    // rate without adding overhead to normal `2.5..6.0 Mbps` lines.
    if up1 < MANUAL_LOW_UPLOAD_RECHECK_THRESHOLD_MBPS {
        let recheck_bytes = target_bytes.min(options.throughput.fuse_bytes.clamp(1024, max_cap));
        let recheck = run_one_sustained_upload_step(
            def,
            node_id,
            proxy_port,
            options,
            recheck_bytes,
            step_timeout_ms.min(8_000),
        )
        .await?;
        if let Some(up_recheck) = recheck
            .up_mbps
            .filter(|v| recheck.ok && v.is_finite() && *v > 0.0)
        {
            let best = round2_mbps(up1.max(up_recheck));
            return Ok(ProbeResultRecord {
                node_id: pass1.node_id,
                probe_id: pass1.probe_id,
                tested_at: recheck.tested_at,
                ok: true,
                latency_ms: recheck.latency_ms.or(pass1.latency_ms),
                up_mbps: Some(best),
                detail: Some(format!(
                    "low_upload_recheck_ok: pass1={up1:.2}, recheck={up_recheck:.2}, effective={best:.2}"
                )),
                ..Default::default()
            });
        }
        let mut kept = pass1;
        let recheck_err = recheck
            .detail
            .as_deref()
            .unwrap_or("recheck_timeout_or_error");
        let prev_detail = kept.detail.take().unwrap_or_default();
        kept.detail = Some(if prev_detail.is_empty() {
            format!("low_upload_recheck_failed: {recheck_err}")
        } else {
            format!("{prev_detail}; low_upload_recheck_failed: {recheck_err}")
        });
        return Ok(kept);
    }

    Ok(pass1)
}

async fn execute_or_capture_error(
    def: &ProbeDefinition,
    node_id: &str,
    proxy_port: u16,
    options: &FunnelOptions,
    job_guard: Option<&JobGuard>,
    shared_l1: Option<&L1SharedProbeContext>,
) -> CatResult<ProbeResultRecord> {
    match run_single_probe_with_context(def, node_id, proxy_port, options, job_guard, shared_l1)
        .await
    {
        Ok(rec) => Ok(rec),
        Err(CatError::Security(msg)) => Err(CatError::Security(msg)),
        Err(err) => Ok(ProbeResultRecord {
            node_id: node_id.to_string(),
            probe_id: def.id.clone(),
            tested_at: Utc::now().to_rfc3339(),
            ok: false,
            detail: Some(err.to_string()),
            ..Default::default()
        }),
    }
}

fn build_throughput_client_for_mode(
    proxy_port: u16,
    connect_timeout: Duration,
    options: &FunnelOptions,
) -> CatResult<reqwest::Client> {
    if options.bypass_proxy_for_loopback_test {
        build_direct_throughput_client(connect_timeout)
    } else {
        build_isolated_throughput_client(proxy_port, connect_timeout, options.proxy_scheme)
    }
}

fn build_client_for_mode(
    proxy_port: u16,
    timeout: Duration,
    options: &FunnelOptions,
    follow_redirects: bool,
    keepalive_idle: Option<Duration>,
) -> CatResult<reqwest::Client> {
    if options.bypass_proxy_for_loopback_test {
        build_direct_no_proxy_client(timeout, follow_redirects, keepalive_idle)
    } else {
        build_isolated_http_client_with_options(
            proxy_port,
            timeout,
            options.proxy_scheme,
            follow_redirects,
            keepalive_idle,
        )
    }
}

fn ensure_loopback_target(raw_url: &str) -> CatResult<()> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| CatError::Validation(format!("invalid probe URL `{raw_url}`: {e}")))?;
    let host = parsed.host_str().unwrap_or("");
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1");
    if !is_loopback {
        return Err(CatError::Security(format!(
            "bypass_proxy_for_loopback_test refused non-loopback target `{raw_url}`"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ProxyNode;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::sleep;

    #[derive(Debug)]
    struct ParsedHttpRequest {
        method: String,
        target: String,
        body_len: usize,
        cookie: Option<String>,
    }

    async fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > 64 * 1024 {
                return None;
            }
        };

        let header_str = String::from_utf8_lossy(&buf[..header_end]);
        let mut lines = header_str.lines();
        let request_line = lines.next()?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?.to_string();

        let mut content_length: usize = 0;
        let mut cookie: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if key.eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                } else if key.eq_ignore_ascii_case("cookie") {
                    cookie = Some(v.trim().to_string());
                }
            }
        }

        let body_start = header_end + 4;
        let mut body_received = buf.len().saturating_sub(body_start);
        while body_received < content_length {
            let remaining = content_length - body_received;
            let to_read = remaining.min(tmp.len());
            let n = stream.read(&mut tmp[..to_read]).await.ok()?;
            if n == 0 {
                break;
            }
            body_received += n;
        }

        Some(ParsedHttpRequest {
            method,
            target,
            body_len: body_received,
            cookie,
        })
    }

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n")
    }

    fn extract_bytes_query(target: &str, default_bytes: usize) -> usize {
        let Some((_, query)) = target.split_once('?') else {
            return default_bytes;
        };
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("bytes") {
                    if let Ok(n) = v.parse::<usize>() {
                        return n;
                    }
                }
            }
        }
        default_bytes
    }

    #[derive(Default)]
    struct MockServerCounters {
        accepted_conns: AtomicUsize,
        total_requests: AtomicUsize,
        flaky_hits: AtomicUsize,
        upload_hits: AtomicUsize,
        upload_bytes_total: AtomicUsize,
        upload_slow_hits: AtomicUsize,
        download_hits: AtomicUsize,
        download_slow_hits: AtomicUsize,
        l1_hits: AtomicUsize,
        keepalive_hits: AtomicUsize,
    }

    async fn spawn_local_probe_mock_server() -> (u16, Arc<MockServerCounters>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock server");
        let port = listener.local_addr().unwrap().port();
        let counters = Arc::new(MockServerCounters::default());
        let counters_bg = Arc::clone(&counters);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let c = Arc::clone(&counters_bg);
                c.accepted_conns.fetch_add(1, Ordering::SeqCst);

                tokio::spawn(async move {
                    let mut conn_req_index = 0usize;
                    while let Some(req) = read_http_request(&mut stream).await {
                        c.total_requests.fetch_add(1, Ordering::SeqCst);
                        conn_req_index += 1;

                        let path = req.target.split('?').next().unwrap_or(&req.target);
                        let response_bytes: Vec<u8> = match (req.method.as_str(), path) {
                            ("GET", "/ping") => {
                                sleep(Duration::from_millis(8)).await;
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                    .to_vec()
                            }
                            ("GET", "/flaky") => {
                                let n = c.flaky_hits.fetch_add(1, Ordering::SeqCst);
                                if n == 1 {
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                        .to_vec()
                                } else {
                                    sleep(Duration::from_millis(6)).await;
                                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                        .to_vec()
                                }
                            }
                            ("GET", "/dead") => {
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                            // Google Cleanliness mock endpoints
                            ("GET", "/google_ok") => {
                                c.l1_hits.fetch_add(1, Ordering::SeqCst);
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                    .to_vec()
                            }
                            ("GET", "/google_cn_302") => {
                                c.l1_hits.fetch_add(1, Ordering::SeqCst);
                                b"HTTP/1.1 302 Found\r\nLocation: https://www.google.cn/generate_204\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                    .to_vec()
                            }
                            ("GET", "/google_home_ok") => {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                                    .to_vec()
                            }
                            ("GET", "/google_home_sorry_302") => {
                                b"HTTP/1.1 302 Found\r\nLocation: https://www.google.com/sorry/index?continue=https://www.google.com/\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                    .to_vec()
                            }
                            ("GET", "/yt_us") => {
                                let body = br#"{"countryCode":"US","ok":true}"#;
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                    body.len(),
                                    std::str::from_utf8(body).unwrap()
                                )
                                .into_bytes()
                            }
                            ("GET", "/yt_hk") => {
                                let body = br#"{"countryCode":"HK","ok":true}"#;
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                    body.len(),
                                    std::str::from_utf8(body).unwrap()
                                )
                                .into_bytes()
                            }
                            ("GET", "/yt_redir_gl") => {
                                let has_socs = req
                                    .cookie
                                    .as_deref()
                                    .is_some_and(|ck| ck.contains("SOCS=CAI"));
                                if has_socs {
                                    b"HTTP/1.1 302 Found\r\nLocation: https://www.youtube.com/premium?gl=JP\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                        .to_vec()
                                } else {
                                    b"HTTP/1.1 302 Found\r\nLocation: https://consent.youtube.com/\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                        .to_vec()
                                }
                            }
                            ("GET", "/yt_redir_hop1") => {
                                let has_socs = req
                                    .cookie
                                    .as_deref()
                                    .is_some_and(|ck| ck.contains("SOCS=CAI"));
                                if has_socs {
                                    b"HTTP/1.1 302 Found\r\nLocation: /yt_us\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                        .to_vec()
                                } else {
                                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                        .to_vec()
                                }
                            }
                            ("GET", "/ai_ok") => {
                                let body = "AI Studio Available";
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                    body.len(),
                                    body
                                )
                                .into_bytes()
                            }
                            ("GET", "/ai_blocked") => {
                                let body = "Gemini is not available in your country.";
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                    body.len(),
                                    body
                                )
                                .into_bytes()
                            }
                            ("GET", "/ai_302_regions") => {
                                b"HTTP/1.1 302 Found\r\nLocation: https://ai.google.dev/available_regions\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                    .to_vec()
                            }
                            ("GET", "/cf_tw") => {
                                let body = "fl=1f\nh=cp.cloudflare.com\nloc=TW\n";
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                    body.len(),
                                    body
                                )
                                .into_bytes()
                            }
                            // Unlock regex mock endpoints
                            ("GET", "/unlock/chatgpt") => {
                                c.l1_hits.fetch_add(1, Ordering::SeqCst);
                                let body = r#"{"service":"chatgpt","status":"chatgpt_web_ready"}"#;
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                    body.len(),
                                    body
                                )
                                .into_bytes()
                            }
                            ("GET", "/unlock/claude_denied") => {
                                let body = "Access restricted";
                                format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                    body.len(),
                                    body
                                )
                                .into_bytes()
                            }
                            // L2 Throughput endpoints
                            ("POST", "/__up") => {
                                c.upload_hits.fetch_add(1, Ordering::SeqCst);
                                c.upload_bytes_total
                                    .fetch_add(req.body_len, Ordering::SeqCst);
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                                    .to_vec()
                            }
                            ("POST", "/__up_slow") => {
                                c.upload_slow_hits.fetch_add(1, Ordering::SeqCst);
                                sleep(Duration::from_millis(120)).await;
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                                    .to_vec()
                            }
                            ("GET", "/__down") => {
                                c.download_hits.fetch_add(1, Ordering::SeqCst);
                                let size = extract_bytes_query(&req.target, 512 * 1024);
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: keep-alive\r\n\r\n"
                                );
                                let mut out = Vec::with_capacity(header.len() + size);
                                out.extend_from_slice(header.as_bytes());
                                out.resize(header.len() + size, b'D');
                                out
                            }
                            ("GET", "/__down_slow") => {
                                c.download_slow_hits.fetch_add(1, Ordering::SeqCst);
                                sleep(Duration::from_millis(120)).await;
                                let size = extract_bytes_query(&req.target, 16 * 1024);
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: keep-alive\r\n\r\n"
                                );
                                let mut out = Vec::with_capacity(header.len() + size);
                                out.extend_from_slice(header.as_bytes());
                                out.resize(header.len() + size, b'S');
                                out
                            }
                            // L2 Keep-Alive endpoints
                            ("GET", "/keepalive_ok") => {
                                c.keepalive_hits.fetch_add(1, Ordering::SeqCst);
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                    .to_vec()
                            }
                            ("GET", "/keepalive_blackhole") => {
                                if conn_req_index == 1 {
                                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                                        .to_vec()
                                } else {
                                    // Simulate silent NAT/middlebox blackhole: swallow packets without replying
                                    sleep(Duration::from_secs(5)).await;
                                    break;
                                }
                            }
                            _ => {
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        };

                        if stream.write_all(&response_bytes).await.is_err() {
                            break;
                        }
                        if path == "/dead" {
                            break;
                        }
                    }
                });
            }
        });

        (port, counters)
    }

    #[test]
    fn isolated_yaml_and_socks5h_invariants_verified() {
        let node = ProxyNode {
            id: "node-jp-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "JP-Tokyo-01".to_string(),
            protocol: "vless".to_string(),
            server: "jp.example.invalid".to_string(),
            port: 443,
            raw_config: serde_json::json!({
                "name": "JP-Tokyo-01",
                "type": "vless",
                "server": "jp.example.invalid",
                "port": 443,
                "uuid": "00000000-0000-0000-0000-000000000000"
            }),
            region_code: "JP".to_string(),
            multiplier: 1.0,
            is_443_native: true,
            ..Default::default()
        };

        let ports = allocate_ephemeral_ports(2).unwrap();
        let yaml = build_isolated_probe_yaml(ports[0], "test-secret-0123456789", &[(ports[1], &node)], &[])
            .expect("build isolated yaml");

        assert!(yaml.contains("mixed-port: 0"));
        assert!(yaml.contains("allow-lan: false"));
        assert!(yaml.contains("geodata-mode: false"));
        assert!(yaml.contains("enhanced-mode: redir-host"));
        assert!(yaml.contains("listen: 127.0.0.1"));
        assert!(yaml.contains("https://223.5.5.5/dns-query"));
        assert!(yaml.contains("https://1.12.12.12/dns-query"));
        assert!(!yaml.contains("119.29.29.29"));

        let s5h = isolated_proxy_url(ports[1], IsolatedProxyScheme::Socks5h);
        assert!(s5h.starts_with("socks5h://127.0.0.1:"));
        assert!(!s5h.starts_with("socks5://"));
    }

    #[tokio::test]
    async fn local_http_google_cleanliness_truth_and_cf_tw_yt_us_preserved() {
        let (port, _counters) = spawn_local_probe_mock_server().await;
        let client_no_redir = build_direct_no_proxy_client(Duration::from_secs(3), false, None).unwrap();

        let def = ProbeDefinition {
            id: "builtin_google_cn".to_string(),
            name: "Google Cleanliness".to_string(),
            kind: ProbeKind::GoogleCn,
            target_url: format!("http://127.0.0.1:{port}/google_ok"),
            method: "GET".to_string(),
            expected_status: Some(204),
            timeout_ms: 3000,
            builtin: true,
            ..Default::default()
        };

        // Case 1: CF=TW while YT=US, Google 204 + home 200, AI Studio 200 -> CLEAN + advisory risk tag only
        let ep_clean_mismatch = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{port}/google_ok"),
            google_home_url: Some(format!("http://127.0.0.1:{port}/google_home_ok")),
            youtube_url: Some(format!("http://127.0.0.1:{port}/yt_us")),
            ai_studio_url: Some(format!("http://127.0.0.1:{port}/ai_ok")),
            cf_trace_url: Some(format!("http://127.0.0.1:{port}/cf_tw")),
        };
        let rec = run_google_cn_probe(&client_no_redir, "n-tw", &def, Some(&ep_clean_mismatch)).await;
        assert!(rec.ok);
        assert_eq!(rec.google_clean, Some(true));
        assert_eq!(rec.cf_loc.as_deref(), Some("TW"));
        assert_eq!(rec.yt_gl.as_deref(), Some("US"));
        assert_eq!(rec.unlocked_map.get("gemini"), Some(&true));
        assert_eq!(rec.unlocked_map.get("gemini_aistudio"), Some(&true));
        let snap = ProbeSnapshot::from_results("n-tw", &[rec], None);
        assert_eq!(snap.google_clean, Some(true));
        assert!(snap.google_risk_mismatch);
        assert_eq!(snap.unlocked_sites.get("gemini"), Some(&true));

        // Case 2: Google 302 -> google.cn must fail hard gate
        let ep_cn_302 = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{port}/google_cn_302"),
            google_home_url: None,
            youtube_url: Some(format!("http://127.0.0.1:{port}/yt_us")),
            ai_studio_url: Some(format!("http://127.0.0.1:{port}/ai_ok")),
            cf_trace_url: Some(format!("http://127.0.0.1:{port}/cf_tw")),
        };
        let rec_302 = run_google_cn_probe(&client_no_redir, "n-cn", &def, Some(&ep_cn_302)).await;
        assert!(!rec_302.ok);
        assert_eq!(rec_302.google_clean, Some(false));

        // Case 3: YouTube GL=HK must fail hard gate
        let ep_yt_hk = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{port}/google_ok"),
            google_home_url: None,
            youtube_url: Some(format!("http://127.0.0.1:{port}/yt_hk")),
            ai_studio_url: Some(format!("http://127.0.0.1:{port}/ai_ok")),
            cf_trace_url: Some(format!("http://127.0.0.1:{port}/cf_tw")),
        };
        let rec_hk = run_google_cn_probe(&client_no_redir, "n-hk", &def, Some(&ep_yt_hk)).await;
        assert!(!rec_hk.ok);
        assert_eq!(rec_hk.google_clean, Some(false));

        // Case 4: AI Studio body region block must fail hard gate and mark both gemini keys false
        let ep_ai_blocked = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{port}/google_ok"),
            google_home_url: None,
            youtube_url: Some(format!("http://127.0.0.1:{port}/yt_us")),
            ai_studio_url: Some(format!("http://127.0.0.1:{port}/ai_blocked")),
            cf_trace_url: Some(format!("http://127.0.0.1:{port}/cf_tw")),
        };
        let rec_ai = run_google_cn_probe(&client_no_redir, "n-ai", &def, Some(&ep_ai_blocked)).await;
        assert!(!rec_ai.ok);
        assert_eq!(rec_ai.google_clean, Some(false));
        assert_eq!(rec_ai.unlocked_map.get("gemini_aistudio"), Some(&false));
        assert_eq!(rec_ai.unlocked_map.get("gemini"), Some(&false));

        // Case 5: Google home 302 -> /sorry/ captcha wall must fail hard gate
        let ep_home_sorry = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{port}/google_ok"),
            google_home_url: Some(format!("http://127.0.0.1:{port}/google_home_sorry_302")),
            youtube_url: Some(format!("http://127.0.0.1:{port}/yt_us")),
            ai_studio_url: Some(format!("http://127.0.0.1:{port}/ai_ok")),
            cf_trace_url: Some(format!("http://127.0.0.1:{port}/cf_tw")),
        };
        let rec_sorry =
            run_google_cn_probe(&client_no_redir, "n-sorry", &def, Some(&ep_home_sorry)).await;
        assert!(!rec_sorry.ok);
        assert_eq!(rec_sorry.google_clean, Some(false));

        // Case 6: AI Studio 302 -> available_regions must fail hard gate and mark gemini false
        let ep_ai_302 = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{port}/google_ok"),
            google_home_url: Some(format!("http://127.0.0.1:{port}/google_home_ok")),
            youtube_url: Some(format!("http://127.0.0.1:{port}/yt_us")),
            ai_studio_url: Some(format!("http://127.0.0.1:{port}/ai_302_regions")),
            cf_trace_url: Some(format!("http://127.0.0.1:{port}/cf_tw")),
        };
        let rec_ai_302 =
            run_google_cn_probe(&client_no_redir, "n-ai-302", &def, Some(&ep_ai_302)).await;
        assert!(!rec_ai_302.ok);
        assert_eq!(rec_ai_302.google_clean, Some(false));
        assert_eq!(rec_ai_302.unlocked_map.get("gemini_aistudio"), Some(&false));
        assert_eq!(rec_ai_302.unlocked_map.get("gemini"), Some(&false));

        // Case 7: YouTube Cookie: SOCS=CAI + 302 Location gl= extraction and manual 1-hop follow
        let ep_yt_redir_gl = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{port}/google_ok"),
            google_home_url: None,
            youtube_url: Some(format!("http://127.0.0.1:{port}/yt_redir_gl")),
            ai_studio_url: Some(format!("http://127.0.0.1:{port}/ai_ok")),
            cf_trace_url: Some(format!("http://127.0.0.1:{port}/cf_tw")),
        };
        let rec_yt_gl =
            run_google_cn_probe(&client_no_redir, "n-yt-gl", &def, Some(&ep_yt_redir_gl)).await;
        assert!(rec_yt_gl.ok);
        assert_eq!(rec_yt_gl.yt_gl.as_deref(), Some("JP"));

        let ep_yt_hop = GoogleCnEndpoints {
            google_url: format!("http://127.0.0.1:{port}/google_ok"),
            google_home_url: None,
            youtube_url: Some(format!("http://127.0.0.1:{port}/yt_redir_hop1")),
            ai_studio_url: Some(format!("http://127.0.0.1:{port}/ai_ok")),
            cf_trace_url: Some(format!("http://127.0.0.1:{port}/cf_tw")),
        };
        let rec_yt_hop =
            run_google_cn_probe(&client_no_redir, "n-yt-hop", &def, Some(&ep_yt_hop)).await;
        assert!(rec_yt_hop.ok);
        assert_eq!(rec_yt_hop.yt_gl.as_deref(), Some("US"));
    }

    #[tokio::test]
    async fn local_http_l0_latency_jitter_and_l1_unlock_regex() {
        let (port, _counters) = spawn_local_probe_mock_server().await;
        let client = build_direct_no_proxy_client(Duration::from_secs(3), true, None).unwrap();

        let l0_ok_def = ProbeDefinition {
            id: "l0_ping".to_string(),
            name: "Local Ping".to_string(),
            kind: ProbeKind::Latency,
            target_url: format!("http://127.0.0.1:{port}/ping"),
            method: "GET".to_string(),
            expected_status: Some(204),
            timeout_ms: 2000,
            ..Default::default()
        };
        let rec_ok = run_latency_probe(&client, "n1", &l0_ok_def, 3).await;
        assert!(rec_ok.ok);
        assert!(rec_ok.latency_ms.unwrap_or(0.0) > 0.0);
        assert!(rec_ok.jitter_ms.is_some());
        assert_eq!(rec_ok.loss_pct, Some(0.0));

        let l0_flaky_def = ProbeDefinition {
            id: "l0_flaky".to_string(),
            target_url: format!("http://127.0.0.1:{port}/flaky"),
            ..l0_ok_def
        };
        let rec_flaky = run_latency_probe(&client, "n1", &l0_flaky_def, 3).await;
        assert!(rec_flaky.ok);
        assert_eq!(rec_flaky.loss_pct, Some(33.33));

        let unlock_chatgpt = ProbeDefinition {
            id: "unlock_chatgpt".to_string(),
            name: "ChatGPT Unlock".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: format!("http://127.0.0.1:{port}/unlock/chatgpt"),
            method: "GET".to_string(),
            expected_status: Some(200),
            body_regex: Some("chatgpt_web_ready".to_string()),
            timeout_ms: 2000,
            ..Default::default()
        };
        let rec_cgpt = run_unlock_regex_probe(&client, "n1", &unlock_chatgpt).await;
        assert!(rec_cgpt.ok);
        assert_eq!(rec_cgpt.unlocked_map.get("chatgpt"), Some(&true));

        let unlock_claude = ProbeDefinition {
            id: "unlock_claude".to_string(),
            name: "Claude Unlock".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: format!("http://127.0.0.1:{port}/unlock/claude_denied"),
            method: "GET".to_string(),
            expected_status: Some(200),
            body_regex: Some("claude_ready".to_string()),
            timeout_ms: 2000,
            ..Default::default()
        };
        let rec_claude = run_unlock_regex_probe(&client, "n1", &unlock_claude).await;
        assert!(!rec_claude.ok);
        assert_eq!(rec_claude.unlocked_map.get("claude"), Some(&false));
    }

    #[tokio::test]
    async fn local_http_l2_throughput_scale_up_and_512kb_fast_fuse() {
        let (port, counters) = spawn_local_probe_mock_server().await;
        let client = build_direct_no_proxy_client(Duration::from_secs(5), true, None).unwrap();

        // Normal upload: 512 KiB Stage-1 passes -> scales up to 1 MiB Stage-2
        let up_def = ProbeDefinition {
            id: "up_test".to_string(),
            name: "Local Upload".to_string(),
            kind: ProbeKind::Upload,
            target_url: format!("http://127.0.0.1:{port}/__up"),
            method: "POST".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(1024 * 1024),
            timeout_ms: 5000,
            ..Default::default()
        };
        let up_rec = run_upload_probe(&client, "n1", &up_def).await;
        assert!(up_rec.ok, "detail={:?}", up_rec.detail);
        assert!(up_rec.up_mbps.unwrap_or(0.0) > FAST_FUSE_MIN_MBPS);
        assert_eq!(counters.upload_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            counters.upload_bytes_total.load(Ordering::SeqCst),
            FAST_FUSE_PROBE_BYTES + 1024 * 1024
        );

        // Normal download: 512 KiB Stage-1 passes -> scales up to 1 MiB Stage-2
        let down_def = ProbeDefinition {
            id: "down_test".to_string(),
            name: "Local Download".to_string(),
            kind: ProbeKind::Download,
            target_url: format!("http://127.0.0.1:{port}/__down?bytes=1048576"),
            method: "GET".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(1024 * 1024),
            timeout_ms: 5000,
            ..Default::default()
        };
        let down_rec = run_download_probe(&client, "n1", &down_def).await;
        assert!(down_rec.ok, "detail={:?}", down_rec.detail);
        assert!(down_rec.down_mbps.unwrap_or(0.0) > FAST_FUSE_MIN_MBPS);
        assert_eq!(counters.download_hits.load(Ordering::SeqCst), 2);

        // Fast-fuse abort: slow server yields throughput below threshold -> stops at Stage-1 (1 request only)
        let strict_cfg = ThroughputProbeConfig {
            fuse_bytes: 16 * 1024,
            fuse_min_mbps: 50.0, // 16 KiB over 120ms is ~1.09 Mbps < 50 Mbps -> immediate fuse
            max_payload_bytes: 1024 * 1024,
        };
        let slow_up = ProbeDefinition {
            id: "up_slow".to_string(),
            target_url: format!("http://127.0.0.1:{port}/__up_slow"),
            ..up_def
        };
        let fused_up = run_upload_probe_with_config(&client, "n1", &slow_up, &strict_cfg).await;
        assert!(!fused_up.ok);
        assert!(
            fused_up.up_mbps.is_none(),
            "fast_fuse upload must clear up_mbps to None, got {:?}",
            fused_up.up_mbps
        );
        assert!(
            fused_up
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("fast_fuse_triggered")
        );
        assert_eq!(counters.upload_slow_hits.load(Ordering::SeqCst), 1);

        let slow_down = ProbeDefinition {
            id: "down_slow".to_string(),
            target_url: format!("http://127.0.0.1:{port}/__down_slow?bytes=1048576"),
            ..down_def
        };
        let fused_down =
            run_download_probe_with_config(&client, "n1", &slow_down, &strict_cfg).await;
        assert!(!fused_down.ok);
        assert!(
            fused_down.down_mbps.is_none(),
            "fast_fuse download must clear down_mbps to None, got {:?}",
            fused_down.down_mbps
        );
        assert!(
            fused_down
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("fast_fuse_triggered")
        );
        assert_eq!(counters.download_slow_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn local_http_l2_keepalive_reuse_and_silent_blackhole_detection() {
        let (port, counters) = spawn_local_probe_mock_server().await;
        let short_intervals = vec![Duration::from_millis(50), Duration::from_millis(100)];

        let ka_client = build_direct_no_proxy_client(
            Duration::from_secs(2),
            true,
            Some(Duration::from_secs(10)),
        )
        .unwrap();

        let ka_ok_def = ProbeDefinition {
            id: "ka_ok".to_string(),
            name: "KeepAlive OK".to_string(),
            kind: ProbeKind::Keepalive,
            target_url: format!("http://127.0.0.1:{port}/keepalive_ok"),
            method: "GET".to_string(),
            expected_status: Some(204),
            timeout_ms: 1000,
            ..Default::default()
        };
        let before_conns = counters.accepted_conns.load(Ordering::SeqCst);
        let rec_ok = run_keepalive_probe(&ka_client, "n1", &ka_ok_def, &short_intervals).await;
        assert!(rec_ok.ok, "detail={:?}", rec_ok.detail);
        assert_eq!(rec_ok.keepalive_60s_ok, Some(true));
        assert_eq!(counters.keepalive_hits.load(Ordering::SeqCst), 3);
        assert_eq!(
            counters.accepted_conns.load(Ordering::SeqCst) - before_conns,
            1,
            "keep-alive probe should reuse a single persistent TCP connection"
        );

        // Silent blackhole: warmup succeeds, post-idle probe stalls past step timeout
        let bh_client = build_direct_no_proxy_client(
            Duration::from_secs(2),
            true,
            Some(Duration::from_secs(10)),
        )
        .unwrap();
        let ka_bh_def = ProbeDefinition {
            id: "ka_bh".to_string(),
            name: "KeepAlive Blackhole".to_string(),
            kind: ProbeKind::Keepalive,
            target_url: format!("http://127.0.0.1:{port}/keepalive_blackhole"),
            method: "GET".to_string(),
            expected_status: Some(204),
            timeout_ms: 250,
            ..Default::default()
        };
        let rec_bh = run_keepalive_probe(&bh_client, "n1", &ka_bh_def, &short_intervals).await;
        assert!(!rec_bh.ok);
        assert_eq!(rec_bh.keepalive_60s_ok, Some(false));
        assert!(
            rec_bh
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("keepalive_blackhole")
        );
    }

    #[tokio::test]
    async fn funnel_orchestrator_executes_full_pipeline_and_short_circuits_dead_l0() {
        let (port, counters) = spawn_local_probe_mock_server().await;

        let mut reg = ProbeRegistry::new();
        reg.register(ProbeDefinition {
            id: "l0_ping".to_string(),
            name: "L0 Ping".to_string(),
            kind: ProbeKind::Latency,
            target_url: format!("http://127.0.0.1:{port}/ping"),
            method: "GET".to_string(),
            expected_status: Some(204),
            timeout_ms: 2000,
            ..Default::default()
        })
        .unwrap();
        reg.register(ProbeDefinition {
            id: "l1_google".to_string(),
            name: "L1 Google".to_string(),
            kind: ProbeKind::GoogleCn,
            target_url: format!("http://127.0.0.1:{port}/google_ok"),
            method: "GET".to_string(),
            expected_status: Some(204),
            timeout_ms: 2000,
            ..Default::default()
        })
        .unwrap();
        reg.register(ProbeDefinition {
            id: "l1_chatgpt".to_string(),
            name: "L1 ChatGPT".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: format!("http://127.0.0.1:{port}/unlock/chatgpt"),
            method: "GET".to_string(),
            expected_status: Some(200),
            body_regex: Some("chatgpt_web_ready".to_string()),
            timeout_ms: 2000,
            ..Default::default()
        })
        .unwrap();
        reg.register(ProbeDefinition {
            id: "l2_up".to_string(),
            name: "L2 Upload".to_string(),
            kind: ProbeKind::Upload,
            target_url: format!("http://127.0.0.1:{port}/__up"),
            method: "POST".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(512 * 1024),
            timeout_ms: 4000,
            ..Default::default()
        })
        .unwrap();
        reg.register(ProbeDefinition {
            id: "l2_ka".to_string(),
            name: "L2 KeepAlive".to_string(),
            kind: ProbeKind::Keepalive,
            target_url: format!("http://127.0.0.1:{port}/keepalive_ok"),
            method: "GET".to_string(),
            expected_status: Some(204),
            timeout_ms: 1000,
            ..Default::default()
        })
        .unwrap();

        let opts = FunnelOptions {
            max_tier: FunnelTier::L2ThroughputAndKeepalive,
            latency_samples: 2,
            google_endpoints: Some(GoogleCnEndpoints {
                google_url: format!("http://127.0.0.1:{port}/google_ok"),
                google_home_url: Some(format!("http://127.0.0.1:{port}/google_home_ok")),
                youtube_url: Some(format!("http://127.0.0.1:{port}/yt_us")),
                ai_studio_url: Some(format!("http://127.0.0.1:{port}/ai_ok")),
                cf_trace_url: Some(format!("http://127.0.0.1:{port}/cf_tw")),
            }),
            throughput: ThroughputProbeConfig::default(),
            keepalive_intervals: vec![Duration::from_millis(40), Duration::from_millis(60)],
            proxy_scheme: IsolatedProxyScheme::Socks5h,
            short_circuit_on_l0_failure: true,
            short_circuit_on_google_dirty: false,
            google_home_passes: 2,
            sustained_upload_pass2: false,
            bypass_proxy_for_loopback_test: true,
        };

        let report = run_funnel_for_node(&reg, "node-good", 0, &opts, None, Some("l2_up"))
            .await
            .expect("full funnel run");
        assert!(!report.short_circuited);
        assert_eq!(report.reached_tier, FunnelTier::L2ThroughputAndKeepalive);
        assert_eq!(report.records.len(), 5);
        assert!(report.snapshot.ok);
        assert_eq!(report.snapshot.google_clean, Some(true));
        assert!(report.snapshot.google_risk_mismatch);
        assert_eq!(report.snapshot.keepalive_60s_ok, Some(true));
        assert_eq!(report.snapshot.unlocked_sites.get("l1_chatgpt"), Some(&true));
        assert!(report.snapshot.probe_up("l2_up").unwrap_or(0.0) > 0.2);

        // Short-circuit test: dead L0 must stop immediately and never hit L1/L2
        let mut dead_reg = ProbeRegistry::new();
        dead_reg
            .register(ProbeDefinition {
                id: "l0_dead".to_string(),
                name: "Dead L0".to_string(),
                kind: ProbeKind::Latency,
                target_url: format!("http://127.0.0.1:{port}/dead"),
                method: "GET".to_string(),
                expected_status: Some(204),
                timeout_ms: 1000,
                ..Default::default()
            })
            .unwrap();
        dead_reg
            .register(ProbeDefinition {
                id: "l1_never".to_string(),
                name: "Should Skip".to_string(),
                kind: ProbeKind::UnlockRegex,
                target_url: format!("http://127.0.0.1:{port}/unlock/chatgpt"),
                method: "GET".to_string(),
                expected_status: Some(200),
                timeout_ms: 1000,
                ..Default::default()
            })
            .unwrap();

        let l1_before = counters.l1_hits.load(Ordering::SeqCst);
        let dead_report = run_funnel_for_node(&dead_reg, "node-dead", 0, &opts, None, None)
            .await
            .expect("dead node funnel");
        assert!(dead_report.short_circuited);
        assert_eq!(dead_report.reached_tier, FunnelTier::L0Connectivity);
        assert_eq!(dead_report.records.len(), 1);
        assert!(!dead_report.snapshot.ok);
        assert_eq!(
            counters.l1_hits.load(Ordering::SeqCst),
            l1_before,
            "L1 must not be invoked when L0 short-circuits"
        );
    }

    #[tokio::test]
    async fn l2_throughput_shares_keepalive_client_and_warmup_skips_loopback() {
        // 1. Warmup URL helper maps speed.cloudflare.com -> /__down?bytes=1, custom host -> HEAD /,
        //    and strictly skips loopback addresses.
        let (cf_method, cf_url, _) =
            build_l2_warmup_request("https://speed.cloudflare.com/__up").expect("cf warmup");
        assert_eq!(cf_method, reqwest::Method::GET);
        assert_eq!(cf_url, "https://speed.cloudflare.com/__down?bytes=1");

        let (custom_method, custom_url, _) =
            build_l2_warmup_request("https://speed.example.invalid/upload").expect("custom warmup");
        assert_eq!(custom_method, reqwest::Method::HEAD);
        assert_eq!(custom_url, "https://speed.example.invalid/");

        assert!(build_l2_warmup_request("http://127.0.0.1:8080/__up").is_none());
        assert!(build_l2_warmup_request("http://localhost:8080/__down").is_none());

        // 2. Funnel L2 Upload + Download share a single Keep-Alive TCP connection on local mock.
        let (port, counters) = spawn_local_probe_mock_server().await;
        let mut reg = ProbeRegistry::new();
        reg.register(ProbeDefinition {
            id: "l2_up".to_string(),
            name: "Shared Upload".to_string(),
            kind: ProbeKind::Upload,
            target_url: format!("http://127.0.0.1:{port}/__up"),
            method: "POST".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(512 * 1024),
            timeout_ms: 4000,
            ..Default::default()
        })
        .unwrap();
        reg.register(ProbeDefinition {
            id: "l2_down".to_string(),
            name: "Shared Download".to_string(),
            kind: ProbeKind::Download,
            target_url: format!("http://127.0.0.1:{port}/__down?bytes=524288"),
            method: "GET".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(512 * 1024),
            timeout_ms: 4000,
            ..Default::default()
        })
        .unwrap();

        let opts = FunnelOptions {
            max_tier: FunnelTier::L2ThroughputAndKeepalive,
            bypass_proxy_for_loopback_test: true,
            ..Default::default()
        };

        let conns_before = counters.accepted_conns.load(Ordering::SeqCst);
        let report = run_funnel_for_node(&reg, "node-shared-l2", 0, &opts, None, None)
            .await
            .expect("shared L2 funnel run");
        assert_eq!(report.records.len(), 2);
        assert!(report.snapshot.up_mbps.unwrap_or(0.0) > 0.2);
        assert!(report.snapshot.down_mbps.unwrap_or(0.0) > 0.2);
        assert!(
            report.snapshot.latency_ms.is_none(),
            "L2 throughput probes must NOT populate top-level latency_ms"
        );
        assert!(
            counters.accepted_conns.load(Ordering::SeqCst) - conns_before >= 2,
            "L2 upload and download must use independent fresh HTTP/1.1 zero-pool connections"
        );
    }

    #[tokio::test]
    async fn l2_download_failure_never_poisons_subsequent_upload_probe() {
        let (port, counters) = spawn_local_probe_mock_server().await;
        let mut reg = ProbeRegistry::new();
        // Download hits `/dead` (503 + Connection: close) before Upload hits `/__up`.
        // Because each throughput probe builds its own HTTP/1.1 zero-pool client, the failed
        // download can NEVER poison or abort the subsequent upload request.
        reg.register(ProbeDefinition {
            id: "l2_down_fail".to_string(),
            name: "Broken Download".to_string(),
            kind: ProbeKind::Download,
            target_url: format!("http://127.0.0.1:{port}/dead"),
            method: "GET".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(512 * 1024),
            timeout_ms: 4000,
            ..Default::default()
        })
        .unwrap();
        reg.register(ProbeDefinition {
            id: "l2_up_after_fail".to_string(),
            name: "Upload After Broken Download".to_string(),
            kind: ProbeKind::Upload,
            target_url: format!("http://127.0.0.1:{port}/__up"),
            method: "POST".to_string(),
            expected_status: Some(200),
            payload_bytes: Some(512 * 1024),
            timeout_ms: 4000,
            ..Default::default()
        })
        .unwrap();

        let opts = FunnelOptions {
            max_tier: FunnelTier::L2ThroughputAndKeepalive,
            bypass_proxy_for_loopback_test: true,
            ..Default::default()
        };

        let conns_before = counters.accepted_conns.load(Ordering::SeqCst);
        let report = run_funnel_for_node(&reg, "node-isolated-l2", 0, &opts, None, None)
            .await
            .expect("isolated L2 funnel run");
        assert_eq!(report.records.len(), 2);
        let down_rec = report
            .records
            .iter()
            .find(|r| r.probe_id == "l2_down_fail")
            .expect("download record");
        let up_rec = report
            .records
            .iter()
            .find(|r| r.probe_id == "l2_up_after_fail")
            .expect("upload record");
        assert!(!down_rec.ok);
        assert!(up_rec.ok, "upload must succeed cleanly on isolated HTTP/1.1 client: {:?}", up_rec.detail);
        assert!(up_rec.up_mbps.unwrap_or(0.0) > 0.2);
        assert!(report.snapshot.up_mbps.unwrap_or(0.0) > 0.2);
        assert!(counters.accepted_conns.load(Ordering::SeqCst) - conns_before >= 2);
    }

    #[tokio::test]
    async fn sustained_upload_pass2_unmasks_burst_rechecks_low_and_preserves_default_compat() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let burst_hits = Arc::new(AtomicUsize::new(0));
        let compat_hits = Arc::new(AtomicUsize::new(0));
        let low_hits = Arc::new(AtomicUsize::new(0));
        let fail_hits = Arc::new(AtomicUsize::new(0));

        let c_burst = Arc::clone(&burst_hits);
        let c_compat = Arc::clone(&compat_hits);
        let c_low = Arc::clone(&low_hits);
        let c_fail = Arc::clone(&fail_hits);

        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let c_burst = Arc::clone(&c_burst);
                let c_compat = Arc::clone(&c_compat);
                let c_low = Arc::clone(&c_low);
                let c_fail = Arc::clone(&c_fail);
                tokio::spawn(async move {
                    if let Some(req) = read_http_request(&mut stream).await {
                        let path = req.target.split('?').next().unwrap_or(&req.target);
                        let resp: &[u8] = match path {
                            "/compat_fast" => {
                                c_compat.fetch_add(1, Ordering::SeqCst);
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            }
                            "/burst_then_throttle" => {
                                let idx = c_burst.fetch_add(1, Ordering::SeqCst);
                                if idx == 0 {
                                    // Pass-1: fast burst (> 100 Mbps)
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                } else {
                                    // Pass-2: sustained throttle (~7.5 Mbps for 128 KiB over 140 ms,
                                    // safely above 2.5 Mbps even under CI load so no 3rd recheck fires)
                                    sleep(Duration::from_millis(140)).await;
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                }
                            }
                            "/low_then_recover" => {
                                let idx = c_low.fetch_add(1, Ordering::SeqCst);
                                if idx == 0 {
                                    // Pass-1: 16 KiB over 120 ms (~1.09 Mbps < 2.5 Mbps)
                                    sleep(Duration::from_millis(120)).await;
                                }
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            }
                            "/pass2_and_recheck_fail" => {
                                let idx = c_fail.fetch_add(1, Ordering::SeqCst);
                                if idx == 0 {
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                } else {
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                }
                            }
                            _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        };
                        let _ = stream.write_all(resp).await;
                    }
                });
            }
        });

        let make_reg = |url: String, payload_bytes: u64| {
            let mut reg = ProbeRegistry::new();
            reg.register(ProbeDefinition {
                id: "builtin_upload".to_string(),
                name: "Builtin Upload".to_string(),
                kind: ProbeKind::Upload,
                target_url: url,
                method: "POST".to_string(),
                expected_status: Some(200),
                payload_bytes: Some(payload_bytes),
                timeout_ms: 4000,
                builtin: true,
                ..Default::default()
            })
            .unwrap();
            reg
        };

        // 1. Default (`sustained_upload_pass2: false`) keeps single-pass behavior and exact hit count.
        let opts_default = FunnelOptions {
            max_tier: FunnelTier::L2ThroughputAndKeepalive,
            throughput: ThroughputProbeConfig {
                fuse_bytes: 128 * 1024,
                fuse_min_mbps: 0.2,
                max_payload_bytes: 128 * 1024,
            },
            bypass_proxy_for_loopback_test: true,
            ..Default::default()
        };
        assert!(!opts_default.sustained_upload_pass2);
        let reg_compat = make_reg(format!("http://127.0.0.1:{port}/compat_fast"), 128 * 1024);
        let rep_compat = run_funnel_for_node(&reg_compat, "n-compat", 0, &opts_default, None, None)
            .await
            .expect("compat upload funnel");
        assert_eq!(rep_compat.records.len(), 1);
        assert_eq!(compat_hits.load(Ordering::SeqCst), 1);
        assert!(rep_compat.records[0].ok);

        // 2. `sustained_upload_pass2: true` unmasks Pass-1 burst -> adopts min(up1, up2) into single record.
        let opts_sustained = FunnelOptions {
            sustained_upload_pass2: true,
            ..opts_default.clone()
        };
        let reg_burst = make_reg(
            format!("http://127.0.0.1:{port}/burst_then_throttle"),
            128 * 1024,
        );
        let rep_burst =
            run_funnel_for_node(&reg_burst, "n-burst", 0, &opts_sustained, None, None)
                .await
                .expect("sustained burst upload funnel");
        assert_eq!(
            rep_burst.records.len(),
            1,
            "sustained pass-2 must merge into the single builtin_upload record"
        );
        assert_eq!(rep_burst.records[0].probe_id, "builtin_upload");
        assert!(rep_burst.records[0].ok, "detail={:?}", rep_burst.records[0].detail);
        assert_eq!(burst_hits.load(Ordering::SeqCst), 2);
        let eff_up = rep_burst.records[0].up_mbps.expect("effective up_mbps");
        assert!(
            eff_up < 20.0 && eff_up >= MANUAL_LOW_UPLOAD_RECHECK_THRESHOLD_MBPS,
            "pass-2 throttle must deflate pass-1 burst via min(up1, up2), got {eff_up} Mbps (detail={:?})",
            rep_burst.records[0].detail
        );
        assert!(
            rep_burst.records[0]
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("sustained_upload_ok")
        );

        // 3. Low Pass-1 (< 2.5 Mbps) runs 1 quick recheck and keeps the better real rate in 1 record.
        let opts_low = FunnelOptions {
            throughput: ThroughputProbeConfig {
                fuse_bytes: 16 * 1024,
                fuse_min_mbps: 0.2,
                max_payload_bytes: 16 * 1024,
            },
            sustained_upload_pass2: true,
            ..opts_default.clone()
        };
        let reg_low = make_reg(format!("http://127.0.0.1:{port}/low_then_recover"), 16 * 1024);
        let rep_low = run_funnel_for_node(&reg_low, "n-low", 0, &opts_low, None, None)
            .await
            .expect("low recheck upload funnel");
        assert_eq!(rep_low.records.len(), 1);
        assert_eq!(low_hits.load(Ordering::SeqCst), 2);
        assert!(rep_low.records[0].ok);
        assert!(
            rep_low.records[0].up_mbps.unwrap_or(0.0) > MANUAL_LOW_UPLOAD_RECHECK_THRESHOLD_MBPS,
            "low-upload recheck must adopt recovered rate, detail={:?}",
            rep_low.records[0].detail
        );
        assert!(
            rep_low.records[0]
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("low_upload_recheck_ok")
        );

        // 4. Pass-2 failure followed by recheck failure -> single failed record with up_mbps == None.
        let reg_fail = make_reg(
            format!("http://127.0.0.1:{port}/pass2_and_recheck_fail"),
            64 * 1024,
        );
        let rep_fail = run_funnel_for_node(&reg_fail, "n-fail", 0, &opts_sustained, None, None)
            .await
            .expect("pass2 fail upload funnel");
        assert_eq!(rep_fail.records.len(), 1);
        assert_eq!(fail_hits.load(Ordering::SeqCst), 3);
        assert!(!rep_fail.records[0].ok);
        assert_eq!(rep_fail.records[0].up_mbps, None);
        assert!(
            rep_fail.records[0]
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("sustained_pass2_failed")
        );

        server.abort();
    }
}
